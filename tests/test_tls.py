# SPDX-License-Identifier: MIT
"""TLS regressions with temporary certificates and loopback-only servers."""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from contextlib import redirect_stderr
from unittest.mock import patch

import tls_pqc_audit as tls


@unittest.skipUnless(shutil.which("openssl"), "OpenSSL is not installed")
class CertificateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.temporary = tempfile.TemporaryDirectory()
        cls.directory = Path(cls.temporary.name)
        cls.root = cls.directory / "root.pem"
        cls.root_key = cls.directory / "root.key"
        cls.leaf = cls.directory / "leaf.pem"
        cls.leaf_key = cls.directory / "leaf.key"
        cls.request = cls.directory / "leaf.csr"
        cls.extensions = cls.directory / "leaf.ext"
        cls.extensions.write_text(
            "basicConstraints=critical,CA:FALSE\n"
            "keyUsage=critical,digitalSignature\n"
            "extendedKeyUsage=serverAuth\n"
            "subjectAltName=DNS:localhost\n"
            "authorityKeyIdentifier=keyid,issuer\n"
            "subjectKeyIdentifier=hash\n",
            encoding="ascii",
        )
        cls.command([
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-noenc",
            "-subj", "/CN=Crypto Audit Test Root", "-days", "1",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
            "-keyout", str(cls.root_key), "-out", str(cls.root),
        ])
        cls.command([
            "openssl", "req", "-new", "-newkey", "ec", "-pkeyopt",
            "ec_paramgen_curve:prime256v1", "-noenc", "-subj", "/CN=localhost",
            "-keyout", str(cls.leaf_key), "-out", str(cls.request),
        ])
        cls.command([
            "openssl", "x509", "-req", "-in", str(cls.request),
            "-CA", str(cls.root), "-CAkey", str(cls.root_key), "-CAcreateserial",
            "-days", "1", "-sha256", "-extfile", str(cls.extensions),
            "-out", str(cls.leaf),
        ])
        cls.root_der = ssl.PEM_cert_to_DER_cert(cls.root.read_text())
        cls.leaf_der = ssl.PEM_cert_to_DER_cert(cls.leaf.read_text())

    @classmethod
    def tearDownClass(cls) -> None:
        cls.temporary.cleanup()

    @staticmethod
    def command(arguments: list[str]) -> subprocess.CompletedProcess:
        return subprocess.run(arguments, capture_output=True, check=True, timeout=30)

    def test_signer_size_is_not_taken_from_subject(self) -> None:
        leaf = tls.inspect_certificate(self.leaf_der)
        root = tls.inspect_certificate(self.root_der)
        self.assertEqual(leaf["bits"], 256)
        self.assertEqual(root["bits"], 2048)
        self.assertIn("rsa", leaf["signature"].lower())
        self.assertEqual(leaf["signature_priority"], "UNKNOWN")
        tls._resolve_verified_signers([leaf, root])
        self.assertEqual(leaf["signature_priority"], "P1")
        self.assertEqual(leaf["signature_parameters"], "verified_issuer_key")

    def test_parse_cache_does_not_share_mutable_annotations(self) -> None:
        first = tls.inspect_certificate(self.leaf_der)
        first["role"] = "TRUST_ANCHOR"
        second = tls.inspect_certificate(self.leaf_der)
        self.assertNotIn("role", second)
        self.assertEqual(second["curve"], "prime256v1")

    def test_public_key_fingerprint_is_actual_spki_and_serial_is_available(self) -> None:
        leaf = tls.inspect_certificate(self.leaf_der)
        public_pem = self.command(["openssl", "x509", "-in", str(self.leaf), "-pubkey", "-noout"]).stdout
        public_der = subprocess.run(
            ["openssl", "pkey", "-pubin", "-outform", "DER"], input=public_pem,
            capture_output=True, check=True, timeout=10,
        ).stdout
        self.assertEqual(leaf["public_key_sha256"], hashlib.sha256(public_der).hexdigest())
        self.assertNotEqual(leaf["public_key_sha256"], leaf["sha256"])
        self.assertEqual(leaf["public_key_fingerprint_format"], "DER/SPKI")
        self.assertRegex(leaf["serial_number"], r"^[0-9A-Fa-f]+$")

    def test_invalid_or_oversized_certificates_are_rejected(self) -> None:
        with self.assertRaises(ValueError):
            tls.inspect_certificate(b"not a certificate")
        with self.assertRaises(ValueError):
            tls.inspect_certificate(b"x" * (tls.MAX_CERT_BYTES + 1))

    @unittest.skipUnless(hasattr(ssl.SSLSocket, "get_verified_chain"), "TLS requires Python 3.13+")
    def test_real_tls_path_reconstructs_root_not_sent_by_server(self) -> None:
        from validate_bom import ensure_validation_available, validate_bom
        try:
            ensure_validation_available()
            validation_flags = ["--validate-bom"]
        except RuntimeError:
            validation_flags = []
        with socket.socket() as reservation:
            reservation.bind(("127.0.0.1", 0))
            port = reservation.getsockname()[1]
        report_directory = self.directory / "tls-report"
        with (self.directory / "server.log").open("wb") as log:
            server = subprocess.Popen(
                ["openssl", "s_server", "-accept", f"127.0.0.1:{port}",
                 "-cert", str(self.leaf), "-key", str(self.leaf_key), "-www", "-quiet"],
                stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
            )
            try:
                deadline = time.monotonic() + 5
                while True:
                    if server.poll() is not None:
                        self.fail("The local TLS server exited prematurely")
                    try:
                        with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                            break
                    except OSError:
                        if time.monotonic() > deadline:
                            self.fail("The local TLS server is not ready")
                        time.sleep(0.02)
                result = self.command([
                    sys.executable, str(Path(tls.__file__).resolve()), "127.0.0.1/32",
                    "--ports", str(port), "--ca-file", str(self.root),
                    "--out", str(report_directory), "--timeout", "3",
                    *validation_flags,
                ])
                self.assertEqual(result.returncode, 0)
                self.command([
                    sys.executable, str(Path(tls.__file__).resolve()), "127.0.0.1/32",
                    "--ports", str(port), "--out", str(self.directory / "untrusted-report"),
                    "--timeout", "3",
                    *validation_flags,
                ])
                self.command([
                    sys.executable, str(Path(tls.__file__).resolve().with_name("crypto_audit.py")),
                    "--subnet", "127.0.0.1/32", "--modules", "tls", "--tls-ports", str(port),
                    "--ca-file", str(self.root), "--out", str(self.directory / "orchestrator-report"),
                    "--timeout", "3", *validation_flags,
                ])
            finally:
                server.terminate()
                try:
                    server.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    server.kill()
                    server.wait(timeout=3)
        records = json.loads((report_directory / "inventory.json").read_text())
        self.assertEqual(len(records), 1)
        record = records[0]
        self.assertEqual(record["status"], "CHAIN_VERIFIED")
        self.assertEqual(len(record["presented_chain"]), 1)
        self.assertEqual(len(record["verified_chain"]), 2)
        self.assertEqual(record["root_priority"], "P1")
        self.assertEqual(record["priority"], "P1")
        self.assertFalse(record["hostname_verified"])
        self.assertTrue((report_directory / "root_priority_p1.csv").exists())
        untrusted = json.loads(
            (self.directory / "untrusted-report" / "inventory.json").read_text()
        )[0]
        self.assertEqual(untrusted["status"], "TLS_OBSERVED")
        self.assertNotIn("trust_anchor", untrusted)
        self.assertEqual(untrusted["root_priority"], "UNKNOWN")
        self.assertTrue(untrusted["has_unknown"])
        for bom_file in (
            report_directory / "cbom.json",
            self.directory / "untrusted-report" / "cbom.json",
            self.directory / "orchestrator-report" / "cbom.json",
            self.directory / "orchestrator-report" / "tls" / "cbom.json",
        ):
            bom = json.loads(bom_file.read_text())
            self.assertEqual(bom["bomFormat"], "CycloneDX")
            self.assertEqual(bom["specVersion"], "1.7")
            if validation_flags:
                self.assertEqual(validate_bom(bom), [])
        if validation_flags:
            policy = json.loads((report_directory / "policy.json").read_text())
            summary = json.loads((self.directory / "orchestrator-report" / "summary.json").read_text())
            self.assertEqual(policy["bom"]["schema_validation"], "passed")
            self.assertEqual(summary["bom"]["schema_validation"], "passed")


class TLSBehaviourTests(unittest.TestCase):
    def test_empty_assessment_is_unknown(self) -> None:
        result = tls.assess({})
        self.assertEqual(result["priority"], "UNKNOWN")
        self.assertTrue(result["has_unknown"])

    def test_unknown_probe_does_not_mean_server_lacks_support(self) -> None:
        completed = subprocess.CompletedProcess(
            ["openssl"], 1, b"", b"Error setting groups list: group unavailable locally"
        )
        with patch.object(tls, "run_command", return_value=completed):
            result = tls.probe_tls("127.0.0.1", 443, "", 1, "MLKEM1024")
        self.assertFalse(result["success"])
        self.assertEqual(result["group_priority"], "UNKNOWN")
        self.assertIn("locally", result["diagnostic"])

    def test_classic_group_output_variant_is_recognized(self) -> None:
        completed = subprocess.CompletedProcess(["openssl"], 0, b"", (
            b"Protocol version: TLSv1.3\nCiphersuite: TLS_AES_256_GCM_SHA384\n"
            b"Peer Temp Key: ECDH, prime256v1, 256 bits\n"
            b"Signature type: ecdsa_secp256r1_sha256\n"
        ))
        with patch.object(tls, "run_command", return_value=completed):
            result = tls.probe_tls("127.0.0.1", 443, "", 1)
        self.assertTrue(result["success"])
        self.assertEqual(result["group"], "prime256v1")
        self.assertEqual(result["group_priority"], "P1")

    def test_scan_failure_is_reported_without_false_success(self) -> None:
        args = argparse.Namespace(ptr=False, timeout=1, probe_groups=False)
        with tempfile.TemporaryDirectory() as temporary, patch.object(
            tls, "_connect", side_effect=tls.TCPConnectionError("connection refused")
        ):
            records = tls.scan_endpoint(
                ("127.0.0.1", 9), args=args, names={}, observed_context=None,
                verified_context=None, cert_directory=Path(temporary),
            )
        self.assertEqual(records[0]["status"], "TCP_UNREACHABLE")
        self.assertEqual(records[0]["priority"], "UNKNOWN")

    def test_mapping_outside_subnet_rejected(self) -> None:
        import ipaddress
        with tempfile.TemporaryDirectory() as temporary:
            names = Path(temporary) / "names.csv"
            names.write_text("192.0.2.1,example.invalid\n", encoding="ascii")
            with self.assertRaises(ValueError):
                tls.load_names(names, ipaddress.ip_network("127.0.0.1/32"))

    def test_invalid_timeout_and_runtime_fail_before_output_creation(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "should-not-exist"
            with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as failure:
                tls.main(["127.0.0.1/32", "--timeout", "nan", "--out", str(output)])
            self.assertEqual(failure.exception.code, 2)
            self.assertFalse(output.exists())
            with patch.object(tls.ssl, "SSLSocket", object), redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as failure:
                tls.main(["127.0.0.1/32", "--out", str(output)])
            self.assertEqual(failure.exception.code, 2)
            self.assertFalse(output.exists())


if __name__ == "__main__":
    unittest.main()
