# SPDX-License-Identifier: MIT
"""Bounded, read-only collectors for the non-TLS audit modules.

An advertised or imported algorithm is never reported as a verified signature,
an authenticated peer, or a negotiated VPN proposal.
"""

from __future__ import annotations

import base64
import codecs
import hashlib
import ipaddress
import json
import re
import shutil
import socket
import struct
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any
from xml.etree.ElementTree import Element, ParseError

from audit_common import (
    VERSION,
    classify,
    endpoint,
    observation,
    read_limited,
    run_command,
)
from tls_pqc_audit import inspect_certificate

MAX_ARTIFACT_BYTES = 32 * 1024 * 1024
MAX_METADATA_BYTES = 8 * 1024 * 1024
MAX_CERTIFICATES = 256
MAX_KEYS = 512
MAX_EVIDENCE_RECORDS = 10000
MAX_SSH_PACKET = 35000
XMLDSIG = "{http://www.w3.org/2000/09/xmldsig#}"
SAML_METADATA = "{urn:oasis:names:tc:SAML:2.0:metadata}"
CERTIFICATE_PEM = re.compile(
    rb"-----BEGIN CERTIFICATE-----\s*(.*?)\s*-----END CERTIFICATE-----", re.S
)


class SSHConnectionError(OSError):
    """The TCP connection failed before any SSH protocol exchange."""


def _failure(module: str, asset: str, message: str, **extra: Any) -> dict:
    return observation(
        module, asset, "coverage", detail=message, status="ERROR", **extra
    )


def _not_assessed(module: str, asset: str, message: str, **extra: Any) -> dict:
    return observation(
        module, asset, "coverage", detail=message, status="NOT_ASSESSED", **extra
    )


def _strict_base64(value: str | bytes) -> bytes:
    compact = re.sub(rb"\s+", b"", value.encode("ascii") if isinstance(value, str) else value)
    if not compact:
        raise ValueError("Empty base64 value")
    return base64.b64decode(compact, validate=True)


def _json_object(pairs: list[tuple[str, Any]]) -> dict:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"Duplicate JSON field: {key}")
        result[key] = value
    return result


def _load_json(path: Path) -> Any:
    def reject_constant(value: str) -> None:
        raise ValueError(f"Non-finite JSON value is not permitted: {value}")

    try:
        return json.loads(
            read_limited(path, MAX_METADATA_BYTES).decode("utf-8-sig"),
            object_pairs_hook=_json_object,
            parse_constant=reject_constant,
        )
    except RecursionError as error:
        raise ValueError("JSON nesting exceeds the supported depth") from error


def _receive(sock: socket.socket, size: int, deadline: float) -> bytes:
    chunks = bytearray()
    while len(chunks) < size:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("SSH handshake deadline exceeded")
        sock.settimeout(remaining)
        chunk = sock.recv(size - len(chunks))
        if not chunk:
            raise EOFError("SSH peer closed the connection")
        chunks.extend(chunk)
    return bytes(chunks)


def parse_kexinit(payload: bytes) -> list[list[str]]:
    """Parse one unencrypted SSH_MSG_KEXINIT payload (RFC 4253)."""
    if len(payload) < 62 or payload[0] != 20:
        raise ValueError("Invalid or truncated SSH KEXINIT payload")
    offset = 17  # message number and 16-byte cookie
    lists: list[list[str]] = []
    for index in range(10):
        if offset + 4 > len(payload):
            raise ValueError("Truncated SSH algorithm list length")
        size = struct.unpack_from("!I", payload, offset)[0]
        offset += 4
        if size > 16384 or offset + size > len(payload):
            raise ValueError("Invalid SSH algorithm list length")
        raw = payload[offset : offset + size]
        offset += size
        if raw and not re.fullmatch(rb"[\x21-\x7e]+", raw):
            raise ValueError("SSH algorithm list contains non-printable characters")
        names = raw.decode("ascii").split(",") if raw else []
        if len(names) > 256 or any(not name for name in names):
            raise ValueError("Invalid SSH algorithm names")
        if index < 8 and not names:
            raise ValueError("Required SSH algorithm list is empty")
        lists.append(names)
    if len(payload) != offset + 5:
        raise ValueError("Invalid SSH KEXINIT trailer length")
    if payload[offset] not in (0, 1) or payload[offset + 1 :] != b"\x00" * 4:
        raise ValueError("Invalid SSH KEXINIT trailer")
    return lists


def ssh_offer(ip: str, port: int, timeout: float) -> tuple[str, list[list[str]]]:
    deadline = time.monotonic() + timeout
    try:
        connection = socket.create_connection((ip, port), timeout=timeout)
    except OSError as error:
        raise SSHConnectionError(str(error)) from error
    with connection as sock:
        banner = b""
        total_bytes = 0
        for _ in range(50):
            line = bytearray()
            while len(line) < 1024:
                character = _receive(sock, 1, deadline)
                line.extend(character)
                total_bytes += 1
                if total_bytes > 8192:
                    raise ValueError("SSH pre-banner exceeds 8192 bytes")
                if character == b"\n":
                    break
            else:
                raise ValueError("SSH banner line exceeds limit")
            if line.startswith(b"SSH-"):
                banner = bytes(line)
                break
        if not banner.startswith((b"SSH-2.0-", b"SSH-1.99-")) or len(banner) > 255:
            raise ValueError("No valid SSH2 identification string")
        if b"\x00" in banner:
            raise ValueError("NUL in SSH identification string")
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("SSH handshake deadline exceeded")
        sock.settimeout(remaining)
        sock.sendall(f"SSH-2.0-CryptoAudit_{VERSION}\r\n".encode("ascii"))
        for _ in range(8):
            length = struct.unpack("!I", _receive(sock, 4, deadline))[0]
            if not 12 <= length <= MAX_SSH_PACKET or (length + 4) % 8:
                raise ValueError("Invalid SSH packet length or alignment")
            packet = _receive(sock, length, deadline)
            padding = packet[0]
            if padding < 4 or padding >= length - 1:
                raise ValueError("Invalid SSH packet padding")
            payload = packet[1:-padding]
            if payload[0] == 20:
                return banner.decode("ascii", errors="replace").strip(), parse_kexinit(payload)
            if payload[0] == 1:
                raise ValueError("SSH peer sent a disconnect before KEXINIT")
            if payload[0] not in (2, 4):  # IGNORE or DEBUG before key exchange
                raise ValueError("Unexpected SSH message before KEXINIT")
    raise ValueError("SSH KEXINIT was not received")


def ssh_scan(task: tuple[str, int, float]) -> list[dict]:
    ip, port, timeout = task
    asset = endpoint(ip, port)
    try:
        banner, lists = ssh_offer(ip, port, timeout)
        rows: list[dict] = []
        fields = (
            ("kex", "bidirectional"),
            ("signature", "host_authentication"),
            ("symmetric", "client_to_server_cipher"),
            ("symmetric", "server_to_client_cipher"),
            ("symmetric", "client_to_server_mac"),
            ("symmetric", "server_to_client_mac"),
        )
        for algorithms, (kind, direction) in zip(lists, fields):
            for algorithm in dict.fromkeys(algorithms):
                if algorithm.startswith(("ext-info-", "kex-strict-")):
                    continue
                rows.append(
                    observation(
                        "ssh", asset, kind, algorithm, classify(kind, algorithm),
                        "advertised", "SSH KEXINIT offer; no key exchange, host-key validation or login performed",
                        banner=banner, direction=direction, status="OBSERVED",
                        verification="not_verified",
                    )
                )
        return rows
    except SSHConnectionError as error:
        return [
            observation(
                "ssh", asset, "coverage", detail=str(error), status="TCP_UNREACHABLE"
            )
        ]
    except (OSError, ValueError, EOFError) as error:
        return [_failure("ssh", asset, str(error))]


def certificate_blocks(data: bytes) -> list[bytes]:
    """Return DER certificate bytes, rejecting mixed private-key PEM bundles."""
    markers = re.findall(rb"-----BEGIN ([A-Z0-9 ]+)-----", data)
    if any(marker != b"CERTIFICATE" for marker in markers):
        raise ValueError("Provide certificate-only PEM bundles; other PEM objects are not accepted")
    if not markers:
        if b"-----" in data:
            raise ValueError("Malformed certificate PEM markers")
        return [data]
    matches = CERTIFICATE_PEM.findall(data)
    if len(matches) != len(markers) or len(matches) > MAX_CERTIFICATES:
        raise ValueError("Incomplete PEM certificate or too many certificates")
    return [_strict_base64(block) for block in matches]


def _certificate_rows(
    data: bytes, asset: str, module: str, detail: str, **metadata: Any
) -> list[dict]:
    rows = []
    for index, der in enumerate(certificate_blocks(data)):
        try:
            certificate = inspect_certificate(der)
            for kind in ("key", "signature"):
                rows.append(
                    observation(
                        module, asset, kind, certificate[kind], certificate[kind + "_priority"],
                        "artifact", detail, certificate=certificate, certificate_index=index,
                        status="PARSED", verification="not_verified", **metadata,
                    )
                )
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            rows.append(_failure(module, asset, f"Certificate {index + 1}: {error}"))
    return rows


def cert_rows(path: Path, module: str = "pki") -> list[dict]:
    try:
        return _certificate_rows(
            read_limited(path, MAX_ARTIFACT_BYTES), str(path), module,
            "Certificate parsed; local certificate chain, signature, purpose and revocation not validated",
        )
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        return [_failure(module, str(path), str(error))]


# Registry names, not an assertion that the corresponding DNSSEC signature verified.
DNS_ALGORITHMS = {
    1: "RSA-MD5", 3: "DSA", 5: "RSA-SHA1", 6: "DSA-NSEC3-SHA1",
    7: "RSA-SHA1-NSEC3", 8: "RSA-SHA256", 10: "RSA-SHA512",
    12: "ECC-GOST", 13: "ECDSA-P256", 14: "ECDSA-P384",
    15: "Ed25519", 16: "Ed448", 17: "SM2SM3", 18: "ML-DSA-44",
    19: "MTL-ML-DSA-44", 23: "ECC-GOST12",
}
DS_DIGESTS = {1: ("SHA-1", 20), 2: ("SHA-256", 32), 3: ("GOST-R-34.11-94", 32), 4: ("SHA-384", 48)}


def _integer(value: str, minimum: int, maximum: int, label: str) -> int:
    if not value.isascii() or not value.isdecimal():
        raise ValueError(f"Invalid {label}")
    number = int(value)
    if not minimum <= number <= maximum:
        raise ValueError(f"{label} outside allowed range")
    return number


def dns_rsa_bits(raw: bytes) -> int:
    if not raw:
        raise ValueError("Empty RSA DNSKEY")
    if raw[0]:
        exponent_size, offset = raw[0], 1
    else:
        if len(raw) < 3:
            raise ValueError("Truncated RSA DNSKEY exponent length")
        exponent_size, offset = int.from_bytes(raw[1:3], "big"), 3
    if exponent_size < 1 or offset + exponent_size >= len(raw):
        raise ValueError("Invalid RSA DNSKEY exponent or missing modulus")
    exponent = int.from_bytes(raw[offset : offset + exponent_size], "big")
    modulus = int.from_bytes(raw[offset + exponent_size :], "big")
    if exponent < 3 or not exponent % 2 or modulus <= exponent or not modulus % 2:
        raise ValueError("Invalid RSA DNSKEY public parameters")
    return modulus.bit_length()


def _dns_priority(number: int, bits: int | None = None) -> str:
    if number in (1, 3, 5, 6, 7, 13, 15, 16):
        return "P1"
    if number == 14:
        return "P2"
    if number in (8, 10):
        return classify("key", "RSA", bits)
    if number == 18:
        return "P3"
    return "UNKNOWN"


def parse_dns_records(text: str, zone: str) -> list[dict]:
    """Extract exact-owner records from dig's single-line answer format."""
    rows = []
    owner_expected = zone.rstrip(".").lower()
    for line in text.splitlines():
        fields = line.split()
        if len(fields) < 5 or line.lstrip().startswith(";"):
            continue
        owner, ttl, record_class, record_type = fields[:4]
        if owner.rstrip(".").lower() != owner_expected or record_class.upper() != "IN":
            continue
        if record_type not in ("DNSKEY", "DS", "RRSIG"):
            continue
        _integer(ttl, 0, 2**32 - 1, "DNS TTL")
        data = fields[4:]
        bits = None
        extra: dict[str, Any] = {"owner": owner, "record_type": record_type}
        if record_type == "DNSKEY":
            if len(data) < 4:
                raise ValueError("Truncated DNSKEY record")
            extra["flags"] = _integer(data[0], 0, 65535, "DNSKEY flags")
            if data[1] != "3":
                raise ValueError("DNSKEY protocol is not 3")
            number = _integer(data[2], 0, 255, "DNSKEY algorithm")
            key = _strict_base64("".join(data[3:]))
            if len(key) > 16384:
                raise ValueError("DNSKEY exceeds supported size")
            if number in (1, 5, 7, 8, 10):
                bits = dns_rsa_bits(key)
            expected_size = {13: 64, 14: 96, 15: 32, 16: 57}.get(number)
            if expected_size is not None and len(key) != expected_size:
                raise ValueError("DNSKEY public-key length does not match algorithm")
            extra["key_sha256"] = hashlib.sha256(key).hexdigest()
        elif record_type == "DS":
            if len(data) != 4:
                raise ValueError("Invalid DS record field count")
            extra["key_tag"] = _integer(data[0], 0, 65535, "DS key tag")
            number = _integer(data[1], 0, 255, "DS algorithm")
            digest_id = _integer(data[2], 0, 255, "DS digest type")
            if not re.fullmatch(r"(?:[0-9a-fA-F]{2})+", data[3]):
                raise ValueError("Invalid DS digest encoding")
            digest_name, expected_size = DS_DIGESTS.get(digest_id, (f"DNSSEC-DIGEST-{digest_id}", None))
            if expected_size is not None and len(data[3]) != expected_size * 2:
                raise ValueError("DS digest length does not match digest type")
            extra.update(digest_id=digest_id, digest=data[3].upper())
            rows.append(
                observation(
                    "dnssec", zone, "digest", digest_name, classify("digest", digest_name),
                    "advertised", "DS digest identifier observed; DS-to-DNSKEY relationship not validated",
                    status="OBSERVED", verification="not_verified", **extra,
                )
            )
        else:
            if len(data) < 9:
                raise ValueError("Truncated RRSIG record")
            number = _integer(data[1], 0, 255, "RRSIG algorithm")
            _integer(data[2], 0, 255, "RRSIG label count")
            _integer(data[3], 0, 2**32 - 1, "RRSIG original TTL")
            if not all(re.fullmatch(r"\d{14}|\d{1,10}", value) for value in data[4:6]):
                raise ValueError("Invalid RRSIG validity encoding")
            extra.update(
                covered_type=data[0], expires=data[4], inception=data[5],
                key_tag=_integer(data[6], 0, 65535, "RRSIG key tag"), signer_name=data[7],
            )
            _strict_base64("".join(data[8:]))
        rows.append(
            observation(
                "dnssec", zone, record_type, DNS_ALGORITHMS.get(number, f"DNSSEC-{number}"),
                _dns_priority(number, bits), "advertised",
                "DNS record observed; cryptographic signature and DNSSEC trust chain not validated",
                algorithm_id=number, bits=bits, rdata=" ".join(data), status="OBSERVED",
                verification="not_verified", **extra,
            )
        )
    return rows


def dns_scan(zone: str, resolver: str | None, timeout: float) -> list[dict]:
    if not shutil.which("dig"):
        return [_not_assessed("dnssec", zone, "dig unavailable; install the BIND DNS utilities")]
    rows: list[dict] = []
    observed_types: set[str] = set()
    seen: set[str] = set()
    successful_queries: set[str] = set()
    for record_type in ("DNSKEY", "DS", "RRSIG"):
        command = [
            "dig", "+dnssec", "+noall", "+answer", "+comments", "+nomultiline",
            "+tries=1", f"+time={max(1, int(timeout))}",
        ]
        if resolver:
            command.append("@" + str(ipaddress.ip_address(resolver)))
        command.extend(["-q", zone, "-t", record_type])
        try:
            result = run_command(command, timeout=timeout + 3)
            if result.returncode:
                raise ValueError(f"dig exited with status {result.returncode}")
            output = result.stdout.decode("utf-8", errors="replace")
            status_match = re.search(r"status:\s*([A-Z]+)", output)
            if not status_match or status_match.group(1) != "NOERROR":
                status = status_match.group(1) if status_match else "MISSING_HEADER"
                raise ValueError(f"DNS response status {status}")
            query_rows = parse_dns_records(output, zone)
            successful_queries.add(record_type)
            flags = re.search(r"flags:\s*([^;]*);", output)
            ad_flag = bool(flags and "ad" in flags.group(1).split())
            for item in query_rows:
                marker = json.dumps(item, sort_keys=True)
                if marker in seen:
                    continue
                seen.add(marker)
                item["resolver_ad_asserted"] = ad_flag
                observed_types.add(item["record_type"])
                rows.append(item)
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            rows.append(_failure("dnssec", zone, f"{record_type}: {error}", query_type=record_type))
    for record_type in sorted(successful_queries - observed_types):
        rows.append(
            _not_assessed(
                "dnssec", zone, f"No {record_type} record observed; this does not prove that the zone is unsigned",
                query_type=record_type,
            )
        )
    return rows


def parse_cms_signers(text: str, asset: str, module: str) -> list[dict]:
    marker = re.search(r"(?m)^    signerInfos:\s*$", text)
    if not marker:
        return []
    section = text[marker.end() :]
    signers = re.split(r"(?m)^        version:\s*\d+\s*$", section)[1:]
    if len(signers) > MAX_CERTIFICATES:
        raise ValueError("Too many CMS signers")
    rows = []
    for index, signer in enumerate(signers):
        for field, kind in (("digestAlgorithm", "digest"), ("signatureAlgorithm", "signature")):
            match = re.search(
                rf"(?m)^        {field}:\s*\n          algorithm:\s*([^\n(]+)", signer
            )
            if not match:
                rows.append(_failure(module, asset, f"CMS signer {index + 1}: {field} not parsed"))
                continue
            algorithm = match.group(1).strip()
            rows.append(
                observation(
                    module, asset, kind, algorithm, classify(kind, algorithm, context=module),
                    "artifact", "CMS signer metadata parsed; signature, content binding, timestamp and trust not validated",
                    signer_index=index, status="PARSED", verification="not_verified",
                )
            )
    return rows


def cms_scan(path: Path, module: str = "software") -> list[dict]:
    try:
        data = read_limited(path, MAX_ARTIFACT_BYTES)
        with tempfile.TemporaryDirectory(prefix="crypto-audit-cms-") as temporary:
            cert_path = Path(temporary) / "certificates.pem"
            for file_format in ("DER", "PEM", "SMIME"):
                cert_path.unlink(missing_ok=True)
                result = run_command(
                    ["openssl", "cms", "-cmsout", "-print", "-inform", file_format, "-certsout", str(cert_path)],
                    timeout=15, input_data=data,
                )
                if result.returncode == 0:
                    break
            else:
                raise ValueError("Unsupported or invalid CMS container")
            rows = parse_cms_signers(result.stdout.decode("utf-8", errors="replace"), str(path), module)
            if cert_path.exists() and cert_path.stat().st_size:
                rows.extend(
                    _certificate_rows(
                        read_limited(cert_path, MAX_ARTIFACT_BYTES), str(path), module,
                        "Embedded CMS certificate; association with a signer and certificate trust not validated",
                        container="CMS",
                    )
                )
            if not any("signer_index" in item for item in rows):
                rows.append(_not_assessed(module, str(path), "No CMS signer algorithm parsed"))
            return rows
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        return [_failure(module, str(path), str(error))]


def _base64url(value: Any, label: str) -> bytes:
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_-]+", value):
        raise ValueError(f"Invalid unpadded base64url {label}")
    if len(value) > 65536 or len(value) % 4 == 1:
        raise ValueError(f"Invalid base64url length for {label}")
    decoded = base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True)
    if base64.urlsafe_b64encode(decoded).rstrip(b"=").decode("ascii") != value:
        raise ValueError(f"Non-canonical base64url {label}")
    return decoded


def _jwk_metadata(key: dict) -> dict:
    metadata = {}
    for field in ("kid", "alg", "use"):
        value = key.get(field, "")
        if not isinstance(value, str) or len(value) > 1024 or any(ord(char) < 32 for char in value):
            raise ValueError(f"Invalid public JWK {field}")
        metadata[field if field != "alg" else "declared_alg"] = value
    if metadata["use"] not in ("", "sig", "enc"):
        raise ValueError("Invalid public JWK use")
    if "key_ops" in key and (
        not isinstance(key["key_ops"], list)
        or len(key["key_ops"]) > 16
        or any(not isinstance(value, str) for value in key["key_ops"])
    ):
        raise ValueError("Invalid public JWK key_ops")
    return metadata


def parse_jwks(data: Any, asset: str) -> list[dict]:
    if not isinstance(data, dict) or not isinstance(data.get("keys"), list):
        raise ValueError("JWKS must be an object with a keys array")
    if len(data["keys"]) > MAX_KEYS:
        raise ValueError("Too many public JWKs")
    rows = []
    private_fields = {"d", "p", "q", "dp", "dq", "qi", "k", "oth"}
    for index, key in enumerate(data["keys"]):
        if not isinstance(key, dict):
            raise ValueError(f"JWK {index + 1} must be an object")
        if private_fields.intersection(key) or key.get("kty") == "oct":
            raise ValueError("Private or symmetric JWK prohibited; provide public keys only")
        metadata = _jwk_metadata(key)
        key_type = key.get("kty")
        bits = None
        if key_type == "RSA":
            modulus_bytes = _base64url(key.get("n"), "RSA modulus")
            exponent_bytes = _base64url(key.get("e"), "RSA exponent")
            modulus, exponent = int.from_bytes(modulus_bytes, "big"), int.from_bytes(exponent_bytes, "big")
            if modulus_bytes[0] == 0 or exponent_bytes[0] == 0:
                raise ValueError("RSA JWK integers must use minimal unsigned encoding")
            if exponent < 3 or not exponent % 2 or modulus <= exponent or not modulus % 2:
                raise ValueError("Invalid RSA JWK public parameters")
            bits = modulus.bit_length()
            algorithm, thumbprint_fields = "RSA", ("e", "kty", "n")
            if metadata["declared_alg"].startswith(("ES", "Ed")):
                raise ValueError("JWK algorithm does not match RSA key type")
        elif key_type == "EC":
            curve = key.get("crv")
            sizes = {"P-256": 32, "P-384": 48, "P-521": 66, "secp256k1": 32}
            if curve not in sizes:
                raise ValueError("Unsupported EC JWK curve; public key not assessed")
            for coordinate in ("x", "y"):
                if len(_base64url(key.get(coordinate), "EC " + coordinate)) != sizes[curve]:
                    raise ValueError("EC JWK coordinate length does not match curve")
            expected_alg = {"P-256": "ES256", "P-384": "ES384", "P-521": "ES512", "secp256k1": "ES256K"}[curve]
            declared = metadata["declared_alg"]
            if declared in ("ES256", "ES384", "ES512", "ES256K") and declared != expected_alg:
                raise ValueError("JWK signature algorithm does not match EC curve")
            if declared.startswith(("RS", "PS")) or declared == "EdDSA":
                raise ValueError("JWK algorithm does not match EC key type")
            algorithm, thumbprint_fields = curve, ("crv", "kty", "x", "y")
        elif key_type == "OKP":
            curve = key.get("crv")
            sizes = {"Ed25519": 32, "Ed448": 57, "X25519": 32, "X448": 56}
            if curve not in sizes or len(_base64url(key.get("x"), "OKP public key")) != sizes[curve]:
                raise ValueError("Unsupported OKP curve or invalid public-key length")
            if curve.startswith("X") and (metadata["use"] == "sig" or metadata["declared_alg"] == "EdDSA"):
                raise ValueError("Agreement-only JWK cannot declare signature use")
            algorithm, thumbprint_fields = curve, ("crv", "kty", "x")
        else:
            raise ValueError("Unsupported JWK key type; public key not assessed")
        canonical = json.dumps({field: key[field] for field in thumbprint_fields}, sort_keys=True, separators=(",", ":"))
        rows.append(
            observation(
                "auth", asset, "key", algorithm, classify("key", algorithm, bits), "artifact",
                "Public JWK parameters parsed; key validity, token signatures and operational use not verified",
                bits=bits, jwk_index=index, public_key_sha256=hashlib.sha256(canonical.encode()).hexdigest(),
                status="PARSED", verification="not_verified", **metadata,
            )
        )
    return rows or [_not_assessed("auth", asset, "JWKS contains no public keys")]


def jwks(path: Path) -> list[dict]:
    try:
        return parse_jwks(_load_json(path), str(path))
    except (OSError, ValueError, TypeError, RecursionError) as error:
        return [_failure("auth", str(path), str(error))]


def parse_safe_xml(data: bytes) -> Element:
    """Parse bounded XML without DTDs, entities, or external references."""
    if len(data) > MAX_METADATA_BYTES:
        raise ValueError("XML input exceeds the 8 MiB metadata limit")
    try:
        from defusedxml.ElementTree import fromstring
        from defusedxml.common import DefusedXmlException
    except ImportError as error:
        raise ValueError("XML parsing requires defusedxml; install requirements-xml.txt") from error
    if data.startswith((codecs.BOM_UTF32_LE, codecs.BOM_UTF32_BE)):
        encoding = "utf-32"
    elif data.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        encoding = "utf-16"
    elif data.startswith(b"<\x00\x00\x00"):
        encoding = "utf-32-le"
    elif data.startswith(b"\x00\x00\x00<"):
        encoding = "utf-32-be"
    elif data.startswith(b"<\x00"):
        encoding = "utf-16-le"
    elif data.startswith(b"\x00<"):
        encoding = "utf-16-be"
    else:
        encoding = "utf-8-sig"
    text = data.decode(encoding)
    if "\x00" in text:
        raise ValueError("Unsupported XML encoding or embedded NUL")
    try:
        return fromstring(text, forbid_dtd=True, forbid_entities=True, forbid_external=True)
    except DefusedXmlException as error:
        raise ValueError("XML DTDs, entity declarations, and external references are not permitted") from error


def saml_scan(path: Path) -> list[dict]:
    try:
        root = parse_safe_xml(read_limited(path, MAX_METADATA_BYTES))
        if root.tag not in (SAML_METADATA + "EntityDescriptor", SAML_METADATA + "EntitiesDescriptor"):
            raise ValueError("Input is not SAML 2.0 metadata")
        rows = []
        count = 0
        for entity in root.iter(SAML_METADATA + "EntityDescriptor"):
            entity_id = entity.get("entityID", "")
            if len(entity_id) > 4096:
                raise ValueError("SAML entityID exceeds limit")
            for descriptor in entity.iter(SAML_METADATA + "KeyDescriptor"):
                declared_use = descriptor.get("use", "unspecified")
                if declared_use not in ("signing", "encryption", "unspecified"):
                    raise ValueError("Invalid SAML KeyDescriptor use")
                for node in descriptor.iter(XMLDSIG + "X509Certificate"):
                    count += 1
                    if count > MAX_CERTIFICATES:
                        raise ValueError("Too many SAML certificates")
                    rows.extend(
                        _certificate_rows(
                            _strict_base64(node.text or ""), str(path), "auth",
                            "SAML KeyDescriptor certificate parsed; metadata trust and SAML signatures not validated",
                            entity_id=entity_id, declared_use=declared_use,
                        )
                    )
        return rows or [_not_assessed("auth", str(path), "No SAML KeyDescriptor certificate found")]
    except (OSError, ValueError, ParseError, subprocess.SubprocessError) as error:
        return [_failure("auth", str(path), str(error))]


EVIDENCE_MODULES = {"ipsec", "firmware", "software", "network", "auth", "wifi", "pki"}
EVIDENCE_KINDS = {"key", "signature", "kex", "symmetric"}
EVIDENCE_REQUIRED = {"module", "asset", "kind", "algorithm"}
EVIDENCE_OPTIONAL = {
    "bits", "curve", "evidence", "owner", "product", "version", "criticality",
    "internet_facing", "long_term",
}


def imports(path: Path) -> list[dict]:
    """Validate all declarations before returning any row. No secret fields accepted."""
    data = _load_json(path)
    if not isinstance(data, list) or len(data) > MAX_EVIDENCE_RECORDS:
        raise ValueError("Evidence must be an array of at most 10000 objects")
    rows = []
    for index, item in enumerate(data):
        prefix = f"Evidence record {index + 1}: "
        if not isinstance(item, dict):
            raise ValueError(prefix + "expected an object")
        if not EVIDENCE_REQUIRED <= item.keys():
            raise ValueError(prefix + "missing required fields")
        if item.keys() - (EVIDENCE_REQUIRED | EVIDENCE_OPTIONAL):
            raise ValueError(prefix + "unexpected fields; include only documented, sanitized evidence")
        limits = {
            "module": 32, "asset": 1024, "kind": 32, "algorithm": 256, "curve": 128,
            "evidence": 4096, "owner": 256, "product": 256, "version": 128, "criticality": 32,
        }
        for field, limit in limits.items():
            value = item.get(field, "")
            if not isinstance(value, str) or len(value) > limit:
                raise ValueError(prefix + f"invalid {field}")
            if field in EVIDENCE_REQUIRED and not value.strip():
                raise ValueError(prefix + f"empty {field}")
            if any(ord(character) < 32 and not (field == "evidence" and character in "\r\n\t") for character in value):
                raise ValueError(prefix + f"control characters in {field}")
        if item["module"] not in EVIDENCE_MODULES or item["kind"] not in EVIDENCE_KINDS:
            raise ValueError(prefix + "unsupported module or kind")
        if item.get("criticality", "") not in ("", "low", "medium", "high", "critical"):
            raise ValueError(prefix + "invalid criticality")
        bits = item.get("bits")
        if bits is not None and (type(bits) is not int or not 1 <= bits <= 100000):
            raise ValueError(prefix + "bits must be an integer from 1 to 100000, or null")
        for field in ("internet_facing", "long_term"):
            if item.get(field) is not None and type(item[field]) is not bool:
                raise ValueError(prefix + f"{field} must be boolean or null")
        module, kind, algorithm = item["module"], item["kind"], item["algorithm"]
        priority = classify(kind, algorithm, bits, curve=item.get("curve", ""), context=module)
        rows.append(
            observation(
                module, item["asset"], kind, algorithm, priority, "declared",
                item.get("evidence") or "Imported declaration; not independently verified",
                bits=bits, curve=item.get("curve", ""), owner=item.get("owner", ""),
                product=item.get("product", ""), version=item.get("version", ""),
                criticality=item.get("criticality", ""), internet_facing=item.get("internet_facing"),
                long_term=item.get("long_term"), status="IMPORTED", verification="not_verified",
                evidence_file=str(path), evidence_index=index,
            )
        )
    return rows


def ike_discovery(task: tuple[str, float]) -> list[dict]:
    ip, timeout = task
    asset = endpoint(ip, 500)
    if not shutil.which("nmap"):
        return [_not_assessed("ipsec", asset, "nmap unavailable; IKE discovery not performed")]
    try:
        seconds = max(10, int(timeout * 4))
        command = [
            "nmap", "-n", "-Pn", "-sU", "-p", "500", "--script", "ike-version",
            "--max-retries", "0", "--script-timeout", f"{seconds}s",
            "--host-timeout", f"{seconds}s", "-oX", "-",
        ]
        if ":" in ip:
            command.append("-6")
        result = run_command(command + [str(ipaddress.ip_address(ip))], timeout=max(15, timeout * 5))
        if result.returncode:
            raise ValueError(f"nmap exited with status {result.returncode}; check local UDP-scan privileges and NSE availability")
        # Nmap emits a harmless <!DOCTYPE nmaprun>; no entity expansion is needed.
        xml = result.stdout
        if len(xml) > MAX_METADATA_BYTES:
            raise ValueError("Nmap XML output exceeds the 8 MiB metadata limit")
        xml = re.sub(
            rb"\A((?:<\?xml[ \t\r\n][^?]*\?>)?[ \t\r\n]*)"
            rb"<!DOCTYPE[ \t\r\n]+nmaprun[ \t\r\n]*>",
            rb"\g<1>", xml, count=1,
        )
        root = parse_safe_xml(xml)
        rows = []
        for host in root.findall("host"):
            addresses = {address.get("addr") for address in host.findall("address")}
            if ip not in addresses:
                continue
            for port in host.findall("./ports/port[@protocol='udp'][@portid='500']"):
                state = port.find("state")
                script = port.find("script[@id='ike-version']")
                udp_state = state.get("state", "unknown") if state is not None else "unknown"
                fingerprint = script.get("output", "")[:4096] if script is not None else ""
                rows.append(
                    observation(
                        "ipsec", asset, "discovery", source="observed",
                        detail="UDP 500 discovery only; accepted IKE transforms, authentication and tunnel negotiation not established",
                        udp_state=udp_state, fingerprint=fingerprint, status="OBSERVED",
                        verification="not_verified",
                    )
                )
        return rows or [_not_assessed("ipsec", asset, "No matching IKE discovery result observed")]
    except (OSError, ValueError, ParseError, subprocess.SubprocessError) as error:
        return [_failure("ipsec", asset, str(error))]
