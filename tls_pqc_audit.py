#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Authorized TLS inventory: certificates, trust anchors and TLS 1.3 groups.

Classification applies to observed algorithms, not service compliance.
Observation connections do not send credentials or application requests.
"""

from __future__ import annotations

import argparse
import base64
import csv
import hashlib
import io
import ipaddress
import math
import re
import shutil
import socket
import ssl
import subprocess
import sys
import time
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any

from audit_bom import build_bom, tls_observations

from audit_common import (
    POLICY_ID,
    SOURCES,
    VERSION,
    bounded_map,
    classify,
    normalize,
    overall_priority,
    read_limited,
    run_command,
    write_csv,
    write_json,
)

POLICY = POLICY_ID
MAX_CERT_BYTES = 512 * 1024
MAX_CHAIN_LENGTH = 32
PROBE_GROUPS = (
    "X25519",
    "P-256",
    "P-384",
    "P-521",
    "ffdhe2048",
    "X25519MLKEM768",
    "SecP256r1MLKEM768",
    "SecP384r1MLKEM1024",
    "MLKEM1024",
)
CSV_FIELDS = (
    "has_unknown", "priority", "root_priority", "tls_group", "tls_cipher",
    "pqc_groups_observed", "weak_groups_observed", "reasons", "ip", "port",
    "sni", "status", "tls", "root_status", "root_legacy", "root_subject",
    "root_key", "root_curve", "root_bits", "root_signature", "root_sha256",
    "chain_migration", "chain_legacy", "error",
)


def _field(text: str, pattern: str) -> str:
    match = re.search(pattern, text, re.MULTILINE | re.IGNORECASE)
    return match.group(1).strip() if match else ""


def algorithm(value: str, curve: str = "", bits: str = "") -> str:
    """Algorithm status labels; priorities are calculated by the shared policy."""
    name = normalize(value)
    if name == "mldsa87":
        return "CNSA2_ML_DSA_87"
    if name in {"mldsa44", "mldsa65"} or re.fullmatch(
        r"slhdsa(?:sha2|shake)(?:128|192|256)[sf]", name
    ):
        return "PQC_OTHER"
    if any(token in name for token in ("mldsa", "slhdsa", "hybrid", "composite")):
        return "REVIEW_REQUIRED"
    classical_name = name in {
        "rsa", "rsaencryption", "rsassapss", "idecpublickey", "ecpublickey",
        "ed25519", "ed448", "dsa", "dsapublickey", "dsaencryption", "iddsa",
        "diffiehellman", "dhkeyagreement",
    } or re.fullmatch(
        r"(?:sha(?:1|224|256|384|512)|md5)withrsaencryption|"
        r"rsassapsssha(?:1|224|256|384|512)|"
        r"ecdsawithsha(?:1|224|256|384|512)|"
        r"dsa(?:with)?sha(?:1|224|256|384|512)",
        name,
    )
    if classical_name:
        return "PQC_MIGRATION_REQUIRED"
    return "REVIEW_REQUIRED"


def key_priority(key: str, curve: str = "", bits: str | int | None = None) -> str:
    return classify("key", key, bits=int(bits) if bits else None, curve=curve)


def signature_priority(signature: str) -> str:
    return classify("signature", signature)


def group_priority(group: str) -> str:
    return classify("kex", group)


@lru_cache(maxsize=256)
def _inspect_cached(der: bytes) -> dict[str, Any]:
    if not der or len(der) > MAX_CERT_BYTES:
        raise ValueError("Certificate is empty or larger than 512 KiB")
    result = run_command(
        ["openssl", "x509", "-inform", "DER", "-noout", "-subject", "-issuer",
         "-dates", "-serial", "-pubkey", "-nameopt", "RFC2253", "-text"],
        timeout=10,
        input_data=der,
    )
    if result.returncode:
        raise ValueError("OpenSSL did not recognize a valid DER-encoded X.509 certificate")
    text = result.stdout.decode("utf-8", errors="replace")
    key = _field(text, r"Public Key Algorithm:\s*([^\r\n]+)")
    signature = _field(text, r"Signature Algorithm:\s*([^\r\n]+)")
    if not key or not signature:
        raise ValueError("Incomplete X.509 output: missing key or signature algorithm")
    if normalize(signature) == "rsassapss":
        digest = _field(text, r"Hash Algorithm:\s*([^\r\n]+)")
        if digest:
            signature += " " + digest
    curve = _field(text, r"ASN1 OID:\s*([^\r\n]+)")
    bit_text = _field(text, r"Public-Key:\s*\((\d+) bit\)")
    bits = int(bit_text) if bit_text else None
    normalized_key = normalize(key)
    normalized_sig = normalize(signature)
    public_key = re.search(
        r"-----BEGIN PUBLIC KEY-----\s*(.*?)\s*-----END PUBLIC KEY-----", text, re.DOTALL
    )
    public_key_sha256 = ""
    if public_key:
        spki = base64.b64decode(re.sub(r"\s+", "", public_key[1]), validate=True)
        public_key_sha256 = hashlib.sha256(spki).hexdigest()
    legacy = (
        bool(re.search(r"(?:sha1$|sha1with|^md5|withmd5$)", normalized_sig))
        or ("rsa" in normalized_key and bits is not None and bits < 2048)
        or normalized_key in {"dsa", "dsapublickey", "dsaencryption", "iddsa"}
        or normalize(curve) in {"prime192v1", "secp192r1"}
    )
    return {
        "subject": _field(text, r"^subject\s*=\s*(.*)$"),
        "issuer": _field(text, r"^issuer\s*=\s*(.*)$"),
        "serial_number": _field(text, r"^serial\s*=\s*([^\r\n]+)$"),
        "public_key_sha256": public_key_sha256,
        "public_key_fingerprint_format": "DER/SPKI" if public_key_sha256 else "",
        "not_before": _field(text, r"^notBefore=(.*)$"),
        "not_after": _field(text, r"^notAfter=(.*)$"),
        "key": key,
        "curve": curve,
        "bits": bits,
        "signature": signature,
        "key_status": algorithm(key),
        "signature_status": algorithm(signature),
        "key_priority": classify("key", key, bits=bits, curve=curve),
        # The subject key size is not the signer key size.
        "signature_priority": classify("signature", signature),
        "signature_parameters": "issuer_not_resolved",
        "legacy": legacy,
        "sha256": hashlib.sha256(der).hexdigest(),
    }


def inspect_certificate(der: bytes) -> dict[str, Any]:
    """Inspect a certificate without validating its signature, chain, name or revocation.

    Copy the cached result so annotations for one path cannot change those
    of other endpoints presenting the same certificate.
    """
    return dict(_inspect_cached(bytes(der)))


# Public convenience aliases for certificate inspection and normalization.
inspect = inspect_certificate
norm = normalize


def _temp_key_group(text: str) -> str:
    value = _field(text, r"^(?:Server|Peer) Temp Key:\s*([^\r\n]+)$")
    if value.startswith("ECDH,"):
        return value.split(",", 2)[1].strip()
    return value.split(",", 1)[0].strip() if value else ""


def probe_tls(
    ip: str, port: int, name: str, timeout: float, group: str | None = None
) -> dict[str, Any]:
    """Observe a separate TLS 1.3 handshake without validating the peer."""
    target = f"[{ip}]:{port}" if ":" in ip else f"{ip}:{port}"
    command = ["openssl", "s_client", "-connect", target, "-brief", "-tls1_3"]
    command += ["-servername", name] if name else ["-noservername"]
    if group:
        command += ["-groups", group]
    probe: dict[str, Any] = {
        "offered_group": group or "DEFAULT",
        "success": False,
        "group_priority": "UNKNOWN",
        "trust_verified": False,
    }
    try:
        result = run_command(command, timeout=timeout, input_data=b"")
        text = (result.stdout + result.stderr).decode("utf-8", errors="replace")
        version = _field(text, r"^Protocol version:\s*(.+)$")
        cipher = _field(text, r"^Ciphersuite:\s*(.+)$")
        negotiated = _field(
            text, r"^(?:Negotiated TLS1\.3 group|Negotiated group):\s*(.+)$"
        )
        evidence = "reported" if negotiated else ""
        if not negotiated:
            negotiated = _temp_key_group(text)
            evidence = "temporary_key" if negotiated else ""
        success = result.returncode == 0 and version == "TLSv1.3" and bool(cipher)
        # A new session without a PSK or session ticket that offers one group
        # demonstrates use of that group when the handshake succeeds.
        if success and group and (not negotiated or negotiated == "DH"):
            negotiated = group
            evidence = "single_group_offer"
        probe.update({
            "success": success,
            "version": version,
            "cipher": cipher,
            "group": negotiated,
            "group_evidence": evidence,
            "group_priority": classify("kex", negotiated) if success else "UNKNOWN",
            "peer_signature": _field(text, r"^Signature type:\s*(.+)$"),
            "diagnostic": "" if success else text[-1500:],
        })
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        probe["diagnostic"] = str(exc)
    return probe


def _resolve_verified_signers(chain: list[dict[str, Any]]) -> None:
    for index, certificate in enumerate(chain[:-1]):
        issuer = chain[index + 1]
        certificate["signature_priority"] = classify(
            "signature", certificate["signature"], bits=issuer["bits"],
            curve=issuer["curve"],
        )
        certificate["signature_parameters"] = "verified_issuer_key"
        certificate["issuer_sha256"] = issuer["sha256"]


def assess(record: dict[str, Any]) -> dict[str, Any]:
    """Aggregate results without turning missing evidence into a P4 assessment."""
    chain = record.get("verified_chain") or record.get("presented_chain", [])
    findings: list[dict[str, str]] = []

    def add(priority: str, reason: str) -> None:
        findings.append({"priority": priority, "reason": reason})

    for index, certificate in enumerate(chain):
        role = "LEAF" if index == 0 else "CA"
        if record.get("trust_anchor") and index == len(chain) - 1:
            role = "TRUST_ANCHOR"
        certificate["role"] = role
        for kind in ("key", "signature"):
            add(certificate[f"{kind}_priority"], f"{role}[{index}] {kind}: {certificate[kind]}")
    if not chain:
        add("UNKNOWN", "No certificate is available")
    if record.get("status") != "CHAIN_VERIFIED":
        add("UNKNOWN", "Trust anchor not verified")
    if record.get("tls") and record["tls"] != "TLSv1.3":
        add("P2", "The default Python session negotiated " + record["tls"])

    probes = record.get("tls_probes", [])
    for probe in probes:
        if not probe.get("success"):
            add("UNKNOWN", "Inconclusive probe: " + probe["offered_group"])
            continue
        add(probe["group_priority"], "Observed TLS group: " + probe.get("group", ""))
        signature = probe.get("peer_signature", "")
        if not signature:
            add("UNKNOWN", "TLS peer signature was not reported")
        else:
            # These sessions differ from the session used to collect the chain;
            # do not assign a server key without an established association.
            add(classify("signature", signature), "TLS handshake signature: " + signature)
        if probe.get("cipher") != "TLS_AES_256_GCM_SHA384":
            add("P3", "TLS cipher requires review under the selected profile: " + probe.get("cipher", ""))
    if not probes:
        add("UNKNOWN", "TLS 1.3 group was not observed")

    record["findings"] = findings
    record["priority"] = overall_priority(item["priority"] for item in findings)
    record["has_unknown"] = any(item["priority"] == "UNKNOWN" for item in findings)
    record["reasons"] = " | ".join(
        f"{item['priority']}: {item['reason']}" for item in findings if item["priority"] != "P4"
    )
    anchor = record.get("trust_anchor")
    record["root_priority"] = (
        overall_priority((anchor["key_priority"], anchor["signature_priority"]))
        if anchor else "UNKNOWN"
    )
    record["tls_group"] = probes[0].get("group", "") if probes else ""
    record["tls_cipher"] = probes[0].get("cipher", "") if probes else ""
    for field, priorities in (
        ("pqc_groups_observed", {"P3", "P4"}),
        ("weak_groups_observed", {"P1"}),
    ):
        record[field] = ",".join(dict.fromkeys(
            probe["group"] for probe in probes
            if probe.get("success") and probe.get("group")
            and probe["group_priority"] in priorities
        ))
    return record


class TCPConnectionError(OSError):
    """TCP connection was not established, distinct from a TLS handshake failure."""


def _connect(
    ip: str, port: int, name: str, context: ssl.SSLContext,
    timeout: float, verified: bool,
) -> tuple[list[bytes], str]:
    started = time.monotonic()
    try:
        raw_socket = socket.create_connection((ip, port), timeout=timeout)
    except OSError as exc:
        raise TCPConnectionError(str(exc)) from exc
    with raw_socket:
        remaining = timeout - (time.monotonic() - started)
        if remaining <= 0:
            raise TimeoutError("TLS connection timed out")
        raw_socket.settimeout(remaining)
        with context.wrap_socket(raw_socket, server_hostname=name or None) as connection:
            chain = (
                connection.get_verified_chain() if verified
                else connection.get_unverified_chain()
            )
            if not chain or len(chain) > MAX_CHAIN_LENGTH:
                raise ValueError("Certificate chain is missing or exceeds the limit of 32 certificates")
            return chain, connection.version() or ""


def _save_certificates(chain: list[bytes], directory: Path) -> None:
    for der in chain:
        name = hashlib.sha256(der).hexdigest() + ".pem"
        try:
            with (directory / name).open("x", encoding="ascii") as output:
                output.write(ssl.DER_cert_to_PEM_cert(der))
        except FileExistsError:
            # The filename identifies its content; another worker saved it first.
            continue


def _validate_hostname(value: str) -> str:
    name = value.rstrip(".").encode("idna").decode("ascii").lower()
    if not name or len(name) > 253 or not all(
        re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
        for label in name.split(".")
    ):
        raise ValueError("Invalid SNI DNS name")
    try:
        ipaddress.ip_address(name)
    except ValueError:
        return name
    raise ValueError("SNI requires a DNS name, not an IP address")


def load_names(path: Path | None, network: Any) -> dict[str, set[str]]:
    if path is None:
        return {}
    names: dict[str, set[str]] = {}
    text = read_limited(path, max_bytes=4 * 1024 * 1024).decode("utf-8-sig")
    for line, fields in enumerate(csv.reader(io.StringIO(text)), 1):
        if not fields or not any(field.strip() for field in fields):
            continue
        if fields[0].lstrip().startswith("#"):
            continue
        if len(fields) != 2:
            raise ValueError(f"{path}, line {line}: expected IP,hostname")
        address = ipaddress.ip_address(fields[0].strip())
        if address not in network:
            raise ValueError(f"{path}, line {line}: IP address is outside the subnet")
        hostname = _validate_hostname(fields[1].strip())
        addresses = names.setdefault(str(address), set())
        addresses.add(hostname)
        if len(addresses) > 256:
            raise ValueError("At most 256 DNS names are allowed per IP address")
    return names


@lru_cache(maxsize=4096)
def _reverse_name(ip: str, timeout: float) -> str:
    """Isolate gethostbyaddr in a terminable process because the resolver may block."""
    result = run_command(
        [sys.executable, "-I", "-c",
         "import socket,sys; print(socket.gethostbyaddr(sys.argv[1])[0])", ip],
        timeout=timeout,
        max_output_bytes=8192,
    )
    if result.returncode:
        return ""
    return _validate_hostname(result.stdout.decode("ascii").strip())


def scan_endpoint(
    task: tuple[str, int], *, args: argparse.Namespace,
    names: dict[str, set[str]], observed_context: ssl.SSLContext,
    verified_context: ssl.SSLContext, cert_directory: Path,
) -> list[dict[str, Any]]:
    ip, port = task
    hostnames = set(names.get(ip, ()))
    ptr_error = ""
    if args.ptr:
        try:
            reverse = _reverse_name(ip, args.timeout)
            if reverse:
                hostnames.add(reverse)
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            ptr_error = str(exc)
    records = []
    for hostname in [""] + sorted(hostnames):
        record: dict[str, Any] = {
            "ip": ip, "port": port, "sni": hostname, "status": "TLS_ERROR",
            "root_status": "REVIEW_REQUIRED", "priority": "UNKNOWN", "error": "",
            "hostname_verified": False, "revocation_checked": False,
            "ptr_error": ptr_error,
        }
        try:
            chain, version = _connect(
                ip, port, hostname, observed_context, args.timeout, False
            )
            record["tls"] = version
            record["presented_chain"] = [inspect_certificate(der) for der in chain]
            _save_certificates(chain, cert_directory)
            record["status"] = "TLS_OBSERVED"
            try:
                verified, _ = _connect(
                    ip, port, hostname, verified_context, args.timeout, True
                )
                if verified[0] != chain[0]:
                    raise ValueError("The server certificate changed between the two connections")
                path = [inspect_certificate(der) for der in verified]
                _resolve_verified_signers(path)
                _save_certificates(verified, cert_directory)
                record["verified_chain"] = path
                record["trust_anchor"] = path[-1]
                record["status"] = "CHAIN_VERIFIED"
                anchor = path[-1]
                statuses = {anchor["key_status"], anchor["signature_status"]}
                if "PQC_MIGRATION_REQUIRED" in statuses:
                    record["root_status"] = "PQC_MIGRATION_REQUIRED"
                elif statuses == {"CNSA2_ML_DSA_87"}:
                    record["root_status"] = "CNSA2_ML_DSA_87"
                record["root_legacy"] = anchor["legacy"]
                record["root_self_signature_checked"] = False
            except (OSError, ValueError, subprocess.SubprocessError) as exc:
                record["error"] = str(exc)
            effective_chain = record.get("verified_chain", record["presented_chain"])
            record["chain_migration"] = any(
                "PQC_MIGRATION_REQUIRED" in (item["key_status"], item["signature_status"])
                for item in effective_chain
            )
            record["chain_legacy"] = any(item["legacy"] for item in effective_chain)
            probes = [probe_tls(ip, port, hostname, args.timeout)]
            if args.probe_groups:
                probes += [
                    probe_tls(ip, port, hostname, args.timeout, group)
                    for group in PROBE_GROUPS
                ]
            record["tls_probes"] = probes
        except TCPConnectionError as exc:
            record["status"] = "TCP_UNREACHABLE"
            record["error"] = str(exc)
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            record["error"] = str(exc)
        assess(record)
        records.append(record)
    return records


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("subnet", help="IPv4/IPv6 network in CIDR notation")
    parser.add_argument("--ports", default="443,8443,9443", help="Comma-separated TCP ports")
    parser.add_argument("--workers", type=int, default=16, help="Concurrent workers, from 1 to 64")
    parser.add_argument("--timeout", type=float, default=4, help="Seconds per connection or probe")
    parser.add_argument("--names", type=Path, help="IP,hostname CSV without a header, for SNI")
    parser.add_argument("--ca-file", type=Path, help="PEM bundle containing additional trusted CAs")
    parser.add_argument(
        "--out", type=Path,
        default=Path("tls-audit-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")),
        help="New output directory",
    )
    parser.add_argument("--max-hosts", type=int, default=4096, help="Maximum number of addresses in the subnet")
    parser.add_argument("--ptr", action="store_true", help="Add the reverse DNS name as SNI")
    parser.add_argument("--probe-groups", action="store_true", help="Probe nine TLS 1.3 groups separately")
    parser.add_argument("--validate-bom", action="store_true", help="Validate cbom.json against the local CycloneDX 1.7 schemas")
    parser.add_argument("--version", action="version", version=f"{VERSION}; {POLICY_ID}")
    return parser


def _write_reports(
    directory: Path, records: list[dict[str, Any]], metadata: dict[str, Any]
) -> None:
    write_json(directory / "inventory.json", records)
    flattened = []
    for record in records:
        anchor = record.get("trust_anchor", {})
        flattened.append({
            **record,
            **{f"root_{field}": anchor.get(field, "")
               for field in ("subject", "key", "curve", "bits", "signature", "sha256")},
        })
    selections = {
        "inventory": lambda row: True,
        "root_migration": lambda row: row.get("root_status") == "PQC_MIGRATION_REQUIRED",
        "chain_migration": lambda row: row.get("chain_migration", False),
        "review": lambda row: row.get("status") != "TCP_UNREACHABLE" and (
            row.get("has_unknown") or row.get("chain_legacy") or row.get("priority") == "P3"
        ),
        "root_priority_p1": lambda row: row.get("root_priority") == "P1",
        "unknown": lambda row: row.get("has_unknown", False),
        "target_observed": lambda row: row.get("priority") == "P4",
    }
    for priority in ("P1", "P2", "P3"):
        selections[f"priority_{priority.lower()}"] = lambda row, value=priority: row.get("priority") == value
    for name, select in selections.items():
        write_csv(directory / f"{name}.csv", (row for row in flattened if select(row)), CSV_FIELDS)
    metadata["bom"] = {
        "format": "CycloneDX", "spec_version": "1.7", "file": "cbom.json",
        "schema_validation": "requested" if metadata.get("validate_bom") else "not_requested",
    }
    write_json(directory / "policy.json", metadata)
    try:
        document = build_bom(
            tls_observations(records), timestamp=metadata["created_at"],
            scope={"subnet": metadata["scope"], "modules": ["tls"], "ports": metadata["ports"]},
        )
        if metadata.get("validate_bom"):
            from validate_bom import validate_bom

            errors = validate_bom(document)
            if errors:
                raise ValueError("Non-conforming TLS CycloneDX BOM: " + "; ".join(errors[:10]))
            metadata["bom"]["schema_validation"] = "passed"
        write_json(directory / "cbom.json", document)
        metadata["bom"]["serial_number"] = document["serialNumber"]
    except (ValueError, RuntimeError) as exc:
        metadata["bom"]["schema_validation"] = "failed" if metadata.get("validate_bom") else "not_requested"
        metadata["bom"]["export_error"] = str(exc)
        write_json(directory / "policy.json", metadata)
        raise
    write_json(directory / "policy.json", metadata)


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.validate_bom:
            from validate_bom import ensure_validation_available

            ensure_validation_available()
        network = ipaddress.ip_network(args.subnet, strict=True)
        ports = sorted(set(int(value) for value in args.ports.split(",")))
        if not ports or len(ports) > 64 or any(not 1 <= port <= 65535 for port in ports):
            raise ValueError("Specify 1 to 64 valid ports")
        if not 1 <= args.workers <= 64 or not math.isfinite(args.timeout) or not 0 < args.timeout <= 60:
            raise ValueError("Workers: 1..64; timeout: greater than 0 and at most 60 seconds")
        if args.max_hosts < 1 or network.num_addresses > args.max_hosts:
            raise ValueError("The subnet exceeds --max-hosts")
        names = load_names(args.names, network)
        if not hasattr(ssl.SSLSocket, "get_verified_chain"):
            raise ValueError("The TLS module requires Python 3.13+ with get_verified_chain()")
        if not shutil.which("openssl"):
            raise ValueError("OpenSSL is unavailable in PATH")
        observed_context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        observed_context.check_hostname = False
        observed_context.verify_mode = ssl.CERT_NONE
        observed_context.set_ciphers("DEFAULT:@SECLEVEL=0")
        verified_context = ssl.create_default_context()
        verified_context.check_hostname = False
        verified_context.verify_flags &= ~ssl.VERIFY_X509_PARTIAL_CHAIN
        if args.ca_file:
            pem_bundle = read_limited(args.ca_file).decode("ascii")
            verified_context.load_verify_locations(cadata=pem_bundle)
        openssl_version = run_command(["openssl", "version"], timeout=5).stdout.decode().strip()
        args.out.mkdir(mode=0o700, parents=True, exist_ok=False)
        cert_directory = args.out / "certs"
        cert_directory.mkdir(mode=0o700)
    except (OSError, ValueError, RuntimeError, UnicodeError, csv.Error, subprocess.SubprocessError) as exc:
        parser.error(str(exc))

    def scan(task: tuple[str, int]) -> list[dict[str, Any]]:
        return scan_endpoint(
            task, args=args, names=names, observed_context=observed_context,
            verified_context=verified_context, cert_directory=cert_directory,
        )

    records: list[dict[str, Any]] = []
    complete = True
    try:
        tasks = ((str(address), port) for address in network.hosts() for port in ports)
        for group in bounded_map(scan, tasks, args.workers):
            records.extend(group)
    except KeyboardInterrupt:
        complete = False
        print("Scan interrupted: saving the observations already collected.", file=sys.stderr)
    records.sort(key=lambda row: (ipaddress.ip_address(row["ip"]), row["port"], row["sni"]))
    metadata = {
        "version": VERSION, "policy": POLICY_ID, "sources": SOURCES,
        "created_at": datetime.now(timezone.utc).isoformat(), "complete": complete,
        "python": sys.version, "python_ssl": ssl.OPENSSL_VERSION,
        "openssl_cli": openssl_version, "scope": str(network), "ports": ports,
        "probe_groups": args.probe_groups, "workers": args.workers,
        "timeout_per_connection": args.timeout,
        "validate_bom": args.validate_bom,
        "limitations": [
            "No DNS hostname, revocation, OCSP or CRL checks are performed.",
            "No AIA retrieval is performed; the chain depends on the local trust store.",
            "OpenSSL probes are separate from the Python connection; enumeration is not exhaustive.",
            "P4 applies to observed algorithms and does not certify service compliance.",
            "The trust anchor signature is not verified separately.",
        ],
    }
    try:
        _write_reports(args.out, records, metadata)
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"Could not complete the reports: {exc}", file=sys.stderr)
        return 1
    findings = sum(row.get("root_status") == "PQC_MIGRATION_REQUIRED" for row in records)
    print(f"{len(records)} observations; {findings} trust anchors require migration; reports: {args.out}")
    return 0 if complete else 130


if __name__ == "__main__":
    raise SystemExit(main())
