#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Authorized cryptographic inventory with explicit evidence and limitations."""

from __future__ import annotations

import argparse
import ipaddress
import json
import logging
import math
import re
import shutil
import ssl
import subprocess
import sys
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import audit_modules as modules
import tls_pqc_audit as tls
from audit_bom import build_bom, tls_observations
from audit_common import (
    POLICY_ID,
    SOURCES,
    VERSION,
    bounded_map,
    observation,
    read_limited,
    run_command,
    write_csv,
    write_json,
)

LOGGER = logging.getLogger("crypto_audit")
MODULES = {
    "tls": "TLS certificates and handshakes: network, trust store and optional SNI",
    "ssh": "Advertised SSH2 algorithms, without authentication",
    "ipsec": "Imported IKE/IPsec evidence; optional IKE discovery on UDP port 500",
    "dnssec": "DNSKEY, DS and RRSIG records observed through dig",
    "pki": "Local PEM/DER certificates and imported PKI evidence",
    "software": "CMS signature metadata and imported evidence",
    "firmware": "Certificates, CMS containers and imported firmware evidence",
    "network": "Exported device declarations; use tls/ssh for network observations",
    "auth": "Public JWKS, SAML certificates and authentication evidence",
    "wifi": "Exported declarations; no radio scans or controller access",
}
CSV_FIELDS = (
    "module", "asset", "kind", "algorithm", "priority", "source", "status",
    "detail", "verification", "owner", "product", "version", "criticality",
    "internet_facing", "long_term", "bits", "curve", "direction", "has_unknown",
)
COVERAGE_FIELDS = (
    "module", "status", "observations", "assets", "errors", "not_assessed",
    "unknown_priorities", "unreachable", "detail",
)
FILE_OPTIONS = {
    "cert": "pki", "cms": "software", "jwks": "auth", "saml": "auth",
    "firmware_cert": "firmware", "firmware_cms": "firmware",
}
ERROR_STATUSES = {"ERROR", "TLS_ERROR", "TLS_OBSERVED"}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=__doc__,
        epilog="Full guide: HELP.md. Priorities are local assessments, not compliance attestations.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=f"Crypto Audit {VERSION}")
    parser.add_argument("--list-modules", action="store_true", help="list modules and exit")
    parser.add_argument("--modules", default="tls,ssh", help="comma-separated modules")
    parser.add_argument("--subnet", help="explicit IPv4 or IPv6 subnet in CIDR notation")
    parser.add_argument("--out", type=Path, help="new output directory, required for an audit")
    parser.add_argument("--tls-ports", default="443,8443,9443,636,3269", help="TLS TCP ports")
    parser.add_argument("--ssh-ports", default="22", help="SSH TCP ports")
    parser.add_argument("--workers", type=int, default=8, help="concurrent connections, from 1 to 32")
    parser.add_argument("--timeout", type=float, default=5, help="base timeout in seconds, greater than 0 and at most 30")
    parser.add_argument("--max-hosts", type=int, default=4096, help="maximum addresses in the CIDR subnet, up to 65536")
    parser.add_argument("--names", type=Path, help="IP,hostname CSV without a header, for TLS SNI")
    parser.add_argument("--ca-file", type=Path, help="trusted PEM bundle added to the TLS trust store")
    parser.add_argument("--probe-groups", action="store_true", help="probe nine TLS 1.3 groups separately")
    parser.add_argument("--ike-discovery", action="store_true", help="IKE discovery on UDP port 500 with Nmap")
    parser.add_argument("--zone", action="append", default=[], help="DNS zone; may be repeated")
    parser.add_argument("--resolver", help="DNS resolver IP address")
    parser.add_argument("--cert", type=Path, action="append", default=[], help="PKI certificate or PEM/DER bundle; may be repeated")
    parser.add_argument("--cms", type=Path, action="append", default=[], help="software CMS container; may be repeated")
    parser.add_argument("--firmware-cert", type=Path, action="append", default=[], help="firmware certificate; may be repeated")
    parser.add_argument("--firmware-cms", type=Path, action="append", default=[], help="firmware CMS container; may be repeated")
    parser.add_argument("--jwks", type=Path, action="append", default=[], help="public-key-only JWKS; may be repeated")
    parser.add_argument("--saml", type=Path, action="append", default=[], help="local SAML XML metadata; may be repeated")
    parser.add_argument("--evidence", type=Path, action="append", default=[], help="JSON evidence matching the examples; may be repeated")
    parser.add_argument("--debug", action="store_true", help="technical diagnostics for unexpected errors")
    parser.add_argument("--validate-bom", action="store_true", help="validate CycloneDX BOMs against local schemas; requires optional dependencies")
    return parser


def parse_ports(value: str) -> list[int]:
    try:
        parts = value.split(",")
        ports = list(dict.fromkeys(int(part.strip()) for part in parts))
    except ValueError as exc:
        raise ValueError("Invalid port list: use comma-separated numbers") from exc
    if not ports or len(parts) > 64 or any(not 1 <= port <= 65535 for port in ports):
        raise ValueError("Specify 1 to 64 ports, each between 1 and 65535")
    return ports


def normalize_zone(zone: str) -> str:
    if zone == ".":
        return zone
    try:
        name = zone.rstrip(".").encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ValueError("Invalid DNS zone name") from exc
    if len(name) > 253 or not all(
        re.fullmatch(r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?", label)
        for label in name.split(".")
    ):
        raise ValueError(f"Invalid DNS zone name: {zone!r}")
    return name


def validate_arguments(args: argparse.Namespace) -> list[dict[str, Any]]:
    """Complete non-network validation before creating output or scanning."""
    names = [name.strip() for name in args.modules.split(",")]
    if not names or any(name not in MODULES for name in names):
        raise ValueError("Invalid modules; use --list-modules")
    args.selected = [name for name in MODULES if name in names]
    if args.out is None:
        raise ValueError("--out is required for an audit")
    args.out = args.out.expanduser().absolute()
    if args.out.exists():
        raise ValueError("The --out directory already exists; choose a new directory")
    if args.validate_bom:
        from validate_bom import ensure_validation_available

        try:
            ensure_validation_available()
        except RuntimeError as exc:
            raise ValueError(str(exc)) from exc
    if not 1 <= args.workers <= 32:
        raise ValueError("--workers must be between 1 and 32")
    if not math.isfinite(args.timeout) or not 0 < args.timeout <= 30:
        raise ValueError("--timeout must be finite, greater than 0 and at most 30 seconds")
    if not 1 <= args.max_hosts <= 65536:
        raise ValueError("--max-hosts must be between 1 and 65536")
    args.network = ipaddress.ip_network(args.subnet, strict=True) if args.subnet else None
    if {"tls", "ssh"}.intersection(args.selected) and args.network is None:
        raise ValueError("--subnet is required for the TLS and SSH modules")
    if args.network is not None and args.network.num_addresses > args.max_hosts:
        raise ValueError(f"The CIDR subnet exceeds --max-hosts ({args.max_hosts})")
    if "tls" in args.selected and not hasattr(ssl.SSLSocket, "get_verified_chain"):
        raise ValueError("The TLS module requires Python 3.13 or later")
    args.tls_port_list = parse_ports(args.tls_ports)
    args.ssh_port_list = parse_ports(args.ssh_ports)
    selected_ports = (len(args.tls_port_list) if "tls" in args.selected else 0) + (
        len(args.ssh_port_list) if "ssh" in args.selected else 0
    )
    if selected_ports > 64:
        raise ValueError("At most 64 total TCP ports are allowed per address")
    if args.network is not None and args.network.num_addresses * selected_ports > 262144:
        raise ValueError("At most 262144 TCP attempts are allowed per audit; split the scope")
    if args.ike_discovery and ("ipsec" not in args.selected or args.network is None):
        raise ValueError("--ike-discovery requires --modules ipsec and --subnet")
    if (args.names or args.ca_file or args.probe_groups) and "tls" not in args.selected:
        raise ValueError("--names, --ca-file and --probe-groups require the tls module")
    if (args.zone or args.resolver) and "dnssec" not in args.selected:
        raise ValueError("--zone and --resolver require the dnssec module")
    args.zone = list(dict.fromkeys(normalize_zone(zone) for zone in args.zone))
    if args.resolver:
        args.resolver = str(ipaddress.ip_address(args.resolver))
    for option, module in FILE_OPTIONS.items():
        paths = getattr(args, option)
        if paths and module not in args.selected:
            raise ValueError(f"--{option.replace('_', '-')} requires the {module} module")
        # Preserve supplied order, remove duplicates, and fail before networking
        # for missing, special or oversized inputs.
        checked = list(dict.fromkeys(path.expanduser().absolute() for path in paths))
        for path in checked:
            read_limited(path, max_bytes=8 * 1024 * 1024 if option in {"jwks", "saml"} else 32 * 1024 * 1024)
        setattr(args, option, checked)
    if args.names:
        args.names = args.names.expanduser().absolute()
        tls.load_names(args.names, args.network)
    if args.ca_file:
        args.ca_file = args.ca_file.expanduser().absolute()
        ca_data = read_limited(args.ca_file).decode("ascii")
        ssl.create_default_context(cadata=ca_data)

    imported: list[dict[str, Any]] = []
    for path in dict.fromkeys(args.evidence):
        evidence = modules.imports(path.expanduser().absolute())
        unselected = sorted({item["module"] for item in evidence}.difference(args.selected))
        if unselected:
            raise ValueError(f"{path.name}: evidence contains unselected modules: {', '.join(unselected)}")
        imported.extend(evidence)
    return imported


def _coverage_error(module: str, asset: str, detail: str) -> dict[str, Any]:
    return observation(module, asset, "coverage", detail=detail, status="ERROR")


def _run_tls(args: argparse.Namespace, rows: list[dict[str, Any]]) -> None:
    if not shutil.which("openssl"):
        rows.append(_coverage_error("tls", str(args.network), "OpenSSL is unavailable"))
        return
    command = [
        str(args.network), "--ports", ",".join(map(str, args.tls_port_list)),
        "--timeout", str(args.timeout), "--workers", str(args.workers),
        "--max-hosts", str(args.max_hosts), "--out", str(args.out / "tls"),
    ]
    for flag, value in (("--ca-file", args.ca_file), ("--names", args.names)):
        if value:
            command.extend((flag, str(value)))
    if args.probe_groups:
        command.append("--probe-groups")
    if args.validate_bom:
        command.append("--validate-bom")
    try:
        result = tls.main(command)
    except SystemExit as exc:
        # A late TLS preflight failure must not discard the other modules'
        # observations or bypass the consolidated coverage report.
        rows.append(_coverage_error("tls", str(args.network), f"TLS startup failed: exit code {exc.code}"))
        return
    report = args.out / "tls" / "inventory.json"
    if report.is_file():
        with report.open(encoding="utf-8") as stream:
            rows.extend(tls_observations(json.load(stream)))
    if result == 130:
        raise KeyboardInterrupt
    if result:
        rows.append(_coverage_error("tls", str(args.network), f"TLS module exited with code {result}"))


def collect(args: argparse.Namespace, rows: list[dict[str, Any]]) -> None:
    """Collect available evidence; unsupported adapters remain explicit gaps."""
    for module in args.selected:
        LOGGER.info("Analyzing module %s", module)
        if module == "tls":
            _run_tls(args, rows)
        elif module == "ssh":
            tasks = ((str(ip), port, args.timeout) for ip in args.network.hosts() for port in args.ssh_port_list)
            for group in bounded_map(modules.ssh_scan, tasks, args.workers):
                rows.extend(group)
        elif module == "ipsec" and args.ike_discovery:
            if not shutil.which("nmap"):
                rows.append(_coverage_error("ipsec", str(args.network), "Nmap is unavailable for --ike-discovery"))
            else:
                tasks = ((str(ip), args.timeout) for ip in args.network.hosts())
                for group in bounded_map(modules.ike_discovery, tasks, min(args.workers, 4)):
                    rows.extend(group)
        elif module == "dnssec":
            for zone in args.zone:
                rows.extend(modules.dns_scan(zone, args.resolver, args.timeout))
        elif module == "pki":
            for path in args.cert:
                rows.extend(modules.cert_rows(path, "pki"))
        elif module == "software":
            for path in args.cms:
                rows.extend(modules.cms_scan(path, "software"))
        elif module == "firmware":
            for path in args.firmware_cert:
                rows.extend(modules.cert_rows(path, "firmware"))
            for path in args.firmware_cms:
                rows.extend(modules.cms_scan(path, "firmware"))
        elif module == "auth":
            for path in args.jwks:
                rows.extend(modules.jwks(path))
            for path in args.saml:
                rows.extend(modules.saml_scan(path))


def _row_error(row: dict[str, Any]) -> bool:
    return row.get("status") in ERROR_STATUSES


def coverage(rows: list[dict[str, Any]], selected: list[str]) -> list[dict[str, Any]]:
    result = []
    for module in selected:
        subset = [row for row in rows if row["module"] == module]
        errors = sum(_row_error(row) for row in subset)
        missing = sum(row.get("status") == "NOT_ASSESSED" for row in subset)
        unreachable = sum(row.get("status") == "TCP_UNREACHABLE" for row in subset)
        evidence = [row for row in subset if row["kind"] != "coverage" and row.get("status") != "TCP_UNREACHABLE"]
        status = "PARTIAL" if errors or missing else ("COMPLETED" if evidence else "NO_SERVICE_OBSERVED")
        details = [row["detail"] for row in subset if row.get("status") in ERROR_STATUSES | {"NOT_ASSESSED"}]
        result.append({
            "module": module, "status": status, "observations": len(evidence),
            "assets": len({row["asset"] for row in subset if row["asset"]}),
            "errors": errors, "not_assessed": missing,
            "unknown_priorities": sum(row["priority"] == "UNKNOWN" or row.get("has_unknown", False) for row in evidence),
            "unreachable": unreachable, "detail": " | ".join(dict.fromkeys(details))[:4000],
        })
    return result


def environment_info() -> dict[str, str]:
    info = {"python": sys.version.split()[0], "python_ssl": ssl.OPENSSL_VERSION, "openssl_cli": "unavailable"}
    if shutil.which("openssl"):
        try:
            result = run_command(["openssl", "version"], timeout=5, max_output_bytes=4096)
            if result.returncode == 0:
                info["openssl_cli"] = result.stdout.decode("utf-8", errors="replace").strip()
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            # Environment reporting must not invalidate previously collected data.
            LOGGER.debug("Could not detect the OpenSSL version: %s", exc)
    return info


def save_reports(
    args: argparse.Namespace,
    rows: list[dict[str, Any]],
    started: str,
    elapsed: float,
    interrupted: bool = False,
    fatal_error: str = "",
) -> int:
    for module in args.selected:
        if not any(row["module"] == module for row in rows):
            rows.append(observation(
                module, "", "coverage", status="NOT_ASSESSED",
                detail="Module did not complete" if interrupted or fatal_error else "No input or evidence was provided",
            ))
    rows.sort(key=lambda row: (row["module"], row["asset"], row["kind"], row["algorithm"], str(row.get("direction", ""))))
    module_coverage = coverage(rows, args.selected)
    incomplete = any(row["status"] == "PARTIAL" for row in module_coverage)
    exit_code = 130 if interrupted else (1 if fatal_error else (3 if incomplete else 0))
    summary = {
        "version": VERSION, "policy": POLICY_ID,
        "started_at": started, "finished_at": datetime.now(timezone.utc).isoformat(),
        "elapsed_seconds": round(elapsed, 3), "exit_code": exit_code,
        "interrupted": interrupted, "fatal_error": fatal_error,
        "modules": args.selected, "subnet": str(args.network) if args.network else None,
        "observations": len(rows), "priority_counts": dict(Counter(row["priority"] for row in rows)),
        "coverage": module_coverage, "environment": environment_info(),
    }
    scope = {"subnet": summary["subnet"], "modules": args.selected, "zones": args.zone}
    write_json(args.out / "observations.json", {
        "schema": "crypto-audit-observations/3.3", "version": VERSION,
        "created": summary["finished_at"], "policy": POLICY_ID, "sources": SOURCES,
        "policy_note": "Local priorities for individual algorithms; no attestation of compliance or signature validity.",
        "scope": scope,
        "observations": rows,
    })
    selections = {
        "inventory": rows,
        "priority_p1": [row for row in rows if row["priority"] == "P1"],
        "migration_p2": [row for row in rows if row["priority"] == "P2"],
        "review": [row for row in rows if row["priority"] in {"UNKNOWN", "P3"} or row.get("has_unknown") or _row_error(row)],
    }
    for name, subset in selections.items():
        write_csv(args.out / f"{name}.csv", subset, CSV_FIELDS)
    write_csv(args.out / "coverage.csv", module_coverage, COVERAGE_FIELDS)
    summary["bom"] = {
        "format": "CycloneDX", "spec_version": "1.7", "file": "cbom.json",
        "schema_validation": "requested" if args.validate_bom else "not_requested",
    }
    try:
        document = build_bom(rows, timestamp=summary["finished_at"], scope=scope, coverage=module_coverage)
        if args.validate_bom:
            from validate_bom import validate_bom

            errors = validate_bom(document)
            if errors:
                raise ValueError("Non-conforming CycloneDX BOM: " + "; ".join(errors[:10]))
            summary["bom"]["schema_validation"] = "passed"
        write_json(args.out / "cbom.json", document)
        summary["bom"]["serial_number"] = document["serialNumber"]
    except (ValueError, RuntimeError) as exc:
        summary["bom"]["schema_validation"] = "failed" if args.validate_bom else "not_requested"
        summary["bom"]["export_error"] = str(exc)
        summary["exit_code"] = 1
        write_json(args.out / "summary.json", summary)
        raise ValueError(str(exc)) from exc
    write_json(args.out / "summary.json", summary)
    return exit_code


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.list_modules:
        for name, description in MODULES.items():
            print(f"{name:10} {description}")
        return 0
    logging.basicConfig(level=logging.DEBUG if args.debug else logging.INFO, format="%(levelname)s: %(message)s")
    try:
        rows = validate_arguments(args)
    except (OSError, ValueError, TypeError) as exc:
        parser.error(str(exc))
    started = datetime.now(timezone.utc).isoformat()
    clock = time.monotonic()
    try:
        args.out.mkdir(mode=0o700, parents=True, exist_ok=False)
    except OSError as exc:
        LOGGER.error("Could not create the output directory: %s", exc)
        return 1
    interrupted = False
    fatal_error = ""
    try:
        collect(args, rows)
    except KeyboardInterrupt:
        interrupted = True
        LOGGER.warning("Interrupted: saving the evidence already collected")
    except Exception as exc:
        fatal_error = f"{type(exc).__name__}: {exc}"
        LOGGER.error("Audit did not complete: %s", fatal_error, exc_info=args.debug)
    try:
        result = save_reports(args, rows, started, time.monotonic() - clock, interrupted, fatal_error)
    except (OSError, ValueError, TypeError) as exc:
        LOGGER.error("Could not complete the reports: %s", exc, exc_info=args.debug)
        return 1
    print(f"{len(rows)} observations; reports: {args.out}; exit code: {result}")
    return result


if __name__ == "__main__":
    raise SystemExit(main())
