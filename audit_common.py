# SPDX-License-Identifier: MIT
"""Shared policy and small I/O helpers for the cryptographic inventory.

Priorities are an explicit local triage policy. They do not prove an algorithm
is currently broken or that an endpoint complies with a cryptographic profile.
Only recognized names are classified; missing parameters stay UNKNOWN.
"""

from __future__ import annotations

import csv
import json
import math
import os
import re
import stat
import subprocess
import tempfile
import time
from collections.abc import Callable, Iterable, Iterator, Sequence
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from pathlib import Path
from typing import Any, TypeVar

VERSION = "3.3.1"
POLICY_ID = "local-crypto-triage-3.3"
PRIORITIES = ("P1", "P2", "UNKNOWN", "P3", "P4")
MAX_INPUT_BYTES = 32 * 1024 * 1024
SOURCES = [
    "https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/",
    "https://csrc.nist.gov/pubs/fips/203/final",
    "https://csrc.nist.gov/pubs/fips/204/final",
    "https://csrc.nist.gov/pubs/fips/205/final",
    "https://www.openssh.org/pq.html",
    "https://www.iana.org/assignments/dns-sec-alg-numbers/",
    "https://docs.openssl.org/3.5/man1/openssl-s_client/",
    "https://docs.openssl.org/3.5/man1/openssl-cms/",
    "https://nmap.org/nsedoc/scripts/ike-version.html",
]

T = TypeVar("T")
R = TypeVar("R")


def normalize(value: str) -> str:
    """Normalize known spelling aliases, not an arbitrary algorithm substring."""
    return re.sub(r"[^a-z0-9]", "", value.casefold())


def _curve_priority(curve: str) -> str:
    name = normalize(curve)
    if name in {"secp384r1", "nistp384", "p384", "secp521r1", "nistp521", "p521"}:
        return "P2"
    if name in {
        "prime192v1", "secp192r1", "p192", "secp224r1", "nistp224", "p224",
        "prime256v1", "secp256r1", "nistp256", "p256", "secp256k1",
    } or re.fullmatch(r"brainpoolp(?:160|192|224|256|320|384|512)[rt]1", name):
        return "P1"
    return "UNKNOWN"


def classify(
    kind: str,
    algorithm: str,
    bits: int | None = None,
    curve: str = "",
    context: str = "",
) -> str:
    """Return local priority for one primitive with the available parameters.

    RSA and finite-field DH require their actual modulus size. An ECDSA digest
    name alone does not identify its curve. Unknown/composite algorithm labels
    never inherit a classification just because they contain a known substring.
    """
    if not isinstance(algorithm, str) or not algorithm.strip():
        return "UNKNOWN"
    if bits is not None and (type(bits) is not int or bits < 1):
        return "UNKNOWN"
    name = normalize(algorithm)
    if kind in {"digest", "symmetric"}:
        if name in {"md2", "md4", "md5", "sha", "sha1", "sha224"}:
            return "P1"
        if name in {"sha384", "sha512"}:
            return "P4"
        if name in {"sha256", "sha3256", "sha3384", "sha3512", "shake128", "shake256"}:
            return "P3"
        if kind == "digest":
            return "UNKNOWN"
        if name in {"none", "null", "des", "descbc", "3des", "3descbc", "tripledes", "rc4"}:
            return "P1"
        if re.fullmatch(r"(?:arcfour(?:128|256)?|hmac(?:md5|sha1)(?:96)?(?:etmopensshcom)?)", name):
            return "P1"
        if re.fullmatch(r"aes(?:128|192)(?:cbc|ctr|gcm(?:opensshcom)?)?", name):
            return "P1"
        if name == "tlsaes128gcmsha256":
            return "P1"
        if name in {"aes256", "tlsaes256gcmsha384"}:
            return "P4"
        if re.fullmatch(r"aes256(?:cbc|ctr|gcm(?:opensshcom)?)", name):
            return "P3"
        if name in {"chacha20poly1305", "chacha20poly1305opensshcom", "tlschacha20poly1305sha256"}:
            return "P3"
        if re.fullmatch(r"hmacsha2(?:256|384|512)(?:etmopensshcom)?", name):
            return "P3"
        return "UNKNOWN"

    if kind == "kex":
        if name == "mlkem1024":
            return "P4"
        if name in {
            "mlkem512", "mlkem768", "x25519mlkem768", "secp256r1mlkem768",
            "secp384r1mlkem1024", "mlkem768x25519sha256",
            "sntrup761x25519sha512", "sntrup761x25519sha512opensshcom",
        }:
            return "P3"
        if name in {"x25519", "x448", "curve25519sha256", "curve25519sha256libsshorg", "curve448sha512"}:
            return "P1"
        if name.startswith("ecdhsha2"):
            return _curve_priority(name[len("ecdhsha2"):])
        if _curve_priority(name) != "UNKNOWN":
            return _curve_priority(name)
        group = re.fullmatch(r"diffiehellmangroup(1|2|5|14|15|16|17|18)(sha(?:1|256|384|512))?", name)
        if group:
            if group[2] == "sha1":
                return "P1"
            return "P2" if int(group[1]) >= 15 else "P1"
        ffdhe = re.fullmatch(r"ffdhe(2048|3072|4096|6144|8192)", name)
        if ffdhe:
            return "P2" if int(ffdhe[1]) >= 3072 else "P1"
        if name in {"dh", "diffiehellman", "dhkeyagreement", "diffiehellmangroupexchangesha256"}:
            return ("P2" if bits >= 3072 else "P1") if bits else "UNKNOWN"
        if name == "diffiehellmangroupexchangesha1":
            return "P1"
        return "UNKNOWN"

    if kind not in {"key", "signature"}:
        return "UNKNOWN"
    if name == "mldsa87":
        return "P4"
    if name in {"mldsa44", "mldsa65"} or re.fullmatch(r"slhdsa(?:sha2|shake)(?:128|192|256)[sf]", name):
        return "P3"
    if name in {"lms", "xmss"} and context in {"software", "firmware"}:
        return "P3"  # Parameters and state management need a separate assessment.
    if name in {"ed25519", "ed448", "sshed25519", "sshsked25519opensshcom", "sksshed25519opensshcom"}:
        return "P1"
    if kind == "key" and name in {"x25519", "x448"}:
        return "P1"
    if name in {"dsa", "sshdss", "iddsa", "dsaencryption", "dsapublickey"} or re.fullmatch(r"dsa(?:with)?sha(?:1|224|256|384|512)", name):
        return "P1"

    # Strip only the known OpenSSH certificate wrapper; this is still the key
    # type, not evidence about the CA which signed an SSH certificate.
    if name.endswith("certv01opensshcom"):
        return classify(kind, name.removesuffix("certv01opensshcom"), bits, curve, context)
    if name == "sshrsa":
        return "P1" if kind == "signature" else (("P2" if bits >= 3072 else "P1") if bits else "UNKNOWN")
    rsa = (
        name in {"rsa", "rsaencryption", "rsassapss", "rsapss"}
        or re.fullmatch(r"(?:sha(?:1|224|256|384|512)|md5)withrsaencryption", name)
        or re.fullmatch(r"rsa(?:sha(?:1|224|256|384|512)|sha2(?:256|512)|pss(?:rsae|pss)?sha(?:256|384|512))", name)
        or re.fullmatch(r"rsassapsssha(?:1|224|256|384|512)", name)
    )
    if rsa:
        if kind == "signature" and ("md5" in name or re.search(r"sha1(?:withrsaencryption)?$", name) or name.startswith("sha1with")):
            return "P1"
        return ("P2" if bits >= 3072 else "P1") if bits else "UNKNOWN"
    ec = name in {"ec", "ecdsa", "idecpublickey", "ecpublickey"} or re.fullmatch(
        r"(?:ecdsawithsha(?:1|224|256|384|512)|ecdsasha2nistp(?:256|384|521)|ecdsasecp(?:256|384|521)r1sha(?:256|384|512)|skecdsasha2nistp256opensshcom)", name
    )
    if ec:
        if kind == "signature" and name.endswith("sha1"):
            return "P1"
        if curve:
            return _curve_priority(curve)
        embedded_curve = re.search(r"(nistp(?:256|384|521)|secp(?:256|384|521)r1)", name)
        return _curve_priority(embedded_curve[1]) if embedded_curve else "UNKNOWN"
    return _curve_priority(name)


def overall_priority(priorities: Iterable[str]) -> str:
    """Keep uncertainty visible; an empty assessment cannot be P4."""
    values = set(priorities)
    if not values or not values.issubset(PRIORITIES):
        return "UNKNOWN"
    return next(level for level in PRIORITIES if level in values)


def observation(
    module: str,
    asset: str,
    kind: str,
    algorithm: str = "",
    priority: str = "UNKNOWN",
    source: str = "observed",
    detail: str = "",
    **extra: Any,
) -> dict[str, Any]:
    """Create the shared record without implying signature/trust validation."""
    return {
        "module": module, "asset": asset, "kind": kind,
        "algorithm": algorithm, "priority": priority, "source": source,
        "detail": detail, **extra,
    }


def endpoint(ip: str, port: int) -> str:
    return f"[{ip}]:{port}" if ":" in ip else f"{ip}:{port}"


def read_limited(path: Path | str, max_bytes: int = MAX_INPUT_BYTES) -> bytes:
    """Read a bounded regular file; do not block on FIFOs or device files."""
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
    with os.fdopen(descriptor, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise ValueError(f"Not a regular file: {path}")
        if info.st_size > max_bytes:
            raise ValueError(f"Input exceeds {max_bytes} bytes: {path}")
        result = stream.read(max_bytes + 1)
    if len(result) > max_bytes:
        raise ValueError(f"Input exceeds {max_bytes} bytes: {path}")
    return result


def run_command(
    args: Sequence[str | os.PathLike[str]],
    timeout: float = 15,
    input_data: bytes | None = None,
    max_output_bytes: int = 4 * 1024 * 1024,
) -> subprocess.CompletedProcess[bytes]:
    """Run without a shell, bounding elapsed time and captured stdout+stderr.

    Temporary files prevent pipe deadlocks and large in-memory captures. Their
    combined size is checked every 0.1 seconds; excess output is never returned.
    Child processes are killed and reaped on timeout, output excess or cancel.
    """
    if not args or not math.isfinite(timeout) or timeout <= 0 or max_output_bytes < 1:
        raise ValueError("Invalid subprocess limits")
    command = [os.fspath(arg) for arg in args]
    with tempfile.TemporaryFile() as output, tempfile.TemporaryFile() as errors, tempfile.TemporaryFile() as source:
        if input_data is not None:
            source.write(input_data)
            source.seek(0)
        process = subprocess.Popen(
            command,
            stdin=source,
            stdout=output,
            stderr=errors,
            env={**os.environ, "LC_ALL": "C"},
        )
        deadline = time.monotonic() + timeout
        try:
            while True:
                size = os.fstat(output.fileno()).st_size + os.fstat(errors.fileno()).st_size
                if size > max_output_bytes:
                    raise ValueError(f"{Path(command[0]).name} output exceeds {max_output_bytes} bytes")
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise subprocess.TimeoutExpired(command, timeout)
                try:
                    process.wait(timeout=min(remaining, 0.1))
                    break
                except subprocess.TimeoutExpired:
                    continue
            size = os.fstat(output.fileno()).st_size + os.fstat(errors.fileno()).st_size
            if size > max_output_bytes:
                raise ValueError(f"{Path(command[0]).name} output exceeds {max_output_bytes} bytes")
            output.seek(0)
            errors.seek(0)
            return subprocess.CompletedProcess(command, process.returncode, output.read(), errors.read())
        finally:
            if process.poll() is None:
                process.kill()
            process.wait()


def bounded_map(function: Callable[[T], R], items: Iterable[T], workers: int) -> Iterator[R]:
    """Keep at most twice the worker count queued, including large subnets."""
    if not 1 <= workers <= 64:
        raise ValueError("Workers must be between 1 and 64")
    iterator = iter(items)
    executor = ThreadPoolExecutor(max_workers=workers)
    pending: set[Future[R]] = set()
    try:
        for _ in range(workers * 2):
            try:
                pending.add(executor.submit(function, next(iterator)))
            except StopIteration:
                break
        while pending:
            finished, pending = wait(pending, return_when=FIRST_COMPLETED)
            for future in finished:
                yield future.result()
                try:
                    pending.add(executor.submit(function, next(iterator)))
                except StopIteration:
                    pass
    finally:
        for future in pending:
            future.cancel()
        executor.shutdown(wait=True, cancel_futures=True)


def _csv_value(value: Any) -> Any:
    if isinstance(value, (dict, list, tuple)):
        value = json.dumps(value, ensure_ascii=False, sort_keys=True)
    if isinstance(value, str):
        candidate = value.lstrip(" \t\r\n\v\f\ufeff")
        if candidate.startswith(("=", "+", "-", "@")) or value.startswith(("\t", "\r", "\n")):
            return "'" + value
    return value


def write_csv(path: Path, rows: Iterable[dict[str, Any]], fields: Sequence[str]) -> None:
    """Write Excel-readable UTF-8 CSV without executable spreadsheet cells."""
    with path.open("w", encoding="utf-8-sig", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields, extrasaction="ignore", delimiter=";")
        writer.writeheader()
        for row in rows:
            writer.writerow({field: _csv_value(row.get(field, "")) for field in fields})


def write_json(path: Path, data: Any) -> None:
    """Write JSON through a temporary sibling so a report is never half JSON."""
    temporary: str | None = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False) as stream:
            temporary = stream.name
            json.dump(data, stream, indent=2, ensure_ascii=False, allow_nan=False)
            stream.write("\n")
        os.replace(temporary, path)
        temporary = None
    finally:
        if temporary is not None:
            Path(temporary).unlink(missing_ok=True)
