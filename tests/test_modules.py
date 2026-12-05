# SPDX-License-Identifier: MIT
"""Regression tests for protocol evidence and malformed local inputs."""

from __future__ import annotations

import base64
import json
import shutil
import socket
import struct
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import audit_modules as modules


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def kex_packet() -> bytes:
    names = [
        "mlkem768x25519-sha256,curve25519-sha256,ext-info-s",
        "ssh-ed25519,rsa-sha2-512", "aes256-ctr", "aes256-ctr",
        "hmac-sha2-512", "hmac-sha2-512", "none", "none", "", "",
    ]
    payload = b"\x14" + bytes(16)
    for item in names:
        payload += struct.pack("!I", len(item)) + item.encode("ascii")
    return payload + bytes(5)


class ProtocolTests(unittest.TestCase):
    def test_refused_tcp_connection_is_not_a_protocol_error(self):
        with patch("audit_modules.socket.create_connection", side_effect=ConnectionRefusedError("fixture")):
            rows = modules.ssh_scan(("127.0.0.1", 1, 1))
        self.assertEqual(rows[0]["status"], "TCP_UNREACHABLE")
        self.assertEqual(rows[0]["priority"], "UNKNOWN")

    def test_kexinit_valid_and_invalid_trailer(self):
        packet = kex_packet()
        self.assertIn("mlkem768x25519-sha256", modules.parse_kexinit(packet)[0])
        for invalid in (packet[:-1], packet + b"x", packet[:-1] + b"\x01", b"\x14"):
            with self.subTest(length=len(invalid)), self.assertRaises(ValueError):
                modules.parse_kexinit(invalid)

    def test_kexinit_rejects_non_ascii_and_overlong_lists(self):
        packet = bytearray(kex_packet())
        packet[21] = 0xff
        with self.assertRaises(ValueError):
            modules.parse_kexinit(bytes(packet))
        packet = bytearray(kex_packet())
        struct.pack_into("!I", packet, 17, 0xffffffff)
        with self.assertRaises(ValueError):
            modules.parse_kexinit(bytes(packet))

    def test_local_ssh_offer_is_advertised_not_verified(self):
        server = socket.socket()
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        port = server.getsockname()[1]
        errors = []

        def serve():
            try:
                connection, _ = server.accept()
                with connection:
                    connection.settimeout(3)
                    connection.sendall(b"SSH-2.0-TestFixture\r\n")
                    connection.recv(1024)
                    payload = kex_packet()
                    padding = 8 - (len(payload) + 5) % 8
                    if padding < 4:
                        padding += 8
                    packet = struct.pack("!I", len(payload) + padding + 1)
                    packet += bytes([padding]) + payload + bytes(padding)
                    connection.sendall(packet)
            except Exception as error:  # transfer fixture failures to the test thread
                errors.append(error)
            finally:
                server.close()

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        rows = modules.ssh_scan(("127.0.0.1", port, 3))
        thread.join(timeout=4)
        self.assertFalse(errors)
        self.assertFalse(thread.is_alive())
        self.assertTrue(all(row["source"] == "advertised" for row in rows))
        self.assertTrue(all(row["verification"] == "not_verified" for row in rows))
        priorities = {row["algorithm"]: row["priority"] for row in rows}
        self.assertEqual(priorities["mlkem768x25519-sha256"], "P3")
        self.assertEqual(priorities["rsa-sha2-512"], "UNKNOWN")
        self.assertNotIn("ext-info-s", priorities)

    def test_dns_filters_owner_and_separates_ds_digest(self):
        digest = "11" * 32
        output = (
            f"example.test. 3600 IN DS 123 13 2 {digest}\n"
            f"elsewhere.test. 3600 IN DS 123 13 2 {digest}\n"
        )
        rows = modules.parse_dns_records(output, "example.test")
        self.assertEqual([row["kind"] for row in rows], ["digest", "DS"])
        self.assertEqual(rows[0]["algorithm"], "SHA-256")
        self.assertEqual(rows[1]["algorithm"], "ECDSA-P256")
        self.assertEqual(rows[1]["priority"], "P1")

    def test_dns_rsa_requires_complete_exponent_and_modulus(self):
        raw = b"\x03\x01\x00\x01" + b"\x80" + bytes(254) + b"\x01"
        record = "example.test. 600 IN DNSKEY 257 3 8 " + base64.b64encode(raw).decode()
        rows = modules.parse_dns_records(record, "example.test")
        self.assertEqual(rows[0]["bits"], 2048)
        self.assertEqual(rows[0]["priority"], "P1")
        for bad in (b"", b"\x00", b"\x03\x01", b"\x01\x02\xff"):
            with self.subTest(value=bad), self.assertRaises(ValueError):
                modules.dns_rsa_bits(bad)

    def test_dns_rejects_invalid_lengths_and_protocol(self):
        bad_records = (
            "example.test. 600 IN DS 1 13 2 abcd",
            "example.test. 600 IN DNSKEY 257 2 13 AAAA",
            "example.test. 600 IN DNSKEY 257 3 13 AAAA",
            "example.test. 600 IN RRSIG DNSKEY 13",
        )
        for record in bad_records:
            with self.subTest(record=record), self.assertRaises(ValueError):
                modules.parse_dns_records(record, "example.test")

    @patch("audit_modules.shutil.which", return_value=None)
    def test_missing_dig_is_not_assessed(self, _which):
        rows = modules.dns_scan("example.test", None, 1)
        self.assertEqual(rows[0]["priority"], "UNKNOWN")
        self.assertEqual(rows[0]["status"], "NOT_ASSESSED")

    @patch("audit_modules.shutil.which", return_value="/usr/bin/dig")
    @patch("audit_modules.run_command")
    def test_dns_error_response_cannot_be_a_success(self, command, _which):
        command.return_value = subprocess.CompletedProcess([], 0, b";; ->>HEADER<<- status: SERVFAIL", b"")
        rows = modules.dns_scan("example.test", None, 1)
        self.assertEqual(len(rows), 3)
        self.assertTrue(all(row["status"] == "ERROR" for row in rows))

    @patch("audit_modules.shutil.which", return_value="/usr/bin/nmap")
    @patch("audit_modules.run_command")
    def test_ike_xml_is_discovery_only(self, command, _which):
        xml = b'''<?xml version="1.0"?><!DOCTYPE nmaprun><nmaprun><host>
        <address addr="127.0.0.1" addrtype="ipv4"/><ports><port protocol="udp" portid="500">
        <state state="open|filtered"/><script id="ike-version" output="Example vendor"/>
        </port></ports></host></nmaprun>'''
        command.return_value = subprocess.CompletedProcess([], 0, xml, b"")
        rows = modules.ike_discovery(("127.0.0.1", 1))
        self.assertEqual(rows[0]["kind"], "discovery")
        self.assertEqual(rows[0]["priority"], "UNKNOWN")
        self.assertEqual(rows[0]["udp_state"], "open|filtered")


class MetadataTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.directory = Path(self.temporary.name)

    def write_json(self, value):
        path = self.directory / "data.json"
        path.write_text(json.dumps(value), encoding="utf-8")
        return path

    def test_jwks_requires_public_key_material(self):
        invalid = [
            {"kty": "EC", "crv": "P-256"},
            {"kty": "RSA", "n": "AQAB"},
            {"kty": "EC", "crv": "P-256", "x": None, "y": "bad"},
            {"kty": "OKP", "crv": "Ed25519", "x": "bad!"},
            {"kty": "EC", "crv": "P-256", "x": "AA", "y": "AA"},
        ]
        for key in invalid:
            with self.subTest(key=key):
                rows = modules.jwks(self.write_json({"keys": [key]}))
                self.assertEqual(rows[0]["kind"], "coverage")
                self.assertEqual(rows[0]["status"], "ERROR")

    def test_jwks_valid_parameters_report_metadata_not_token_verification(self):
        # Standard P-256 base-point coordinates, used only as a public test fixture.
        x = bytes.fromhex("6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296")
        y = bytes.fromhex("4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5")
        key = {"kty": "EC", "crv": "P-256", "x": b64url(x), "y": b64url(y), "alg": "ES256"}
        rows = modules.jwks(self.write_json({"keys": [key]}))
        self.assertEqual(rows[0]["priority"], "P1")
        self.assertEqual(rows[0]["verification"], "not_verified")
        self.assertNotIn("x", rows[0])
        self.assertEqual(len(rows[0]["public_key_sha256"]), 64)

    def test_jwks_private_fields_reject_entire_file_without_echo(self):
        secret = "private_material_must_not_appear"
        keys = [{"kty": "OKP", "crv": "Ed25519", "x": b64url(bytes(32))}, {"kty": "RSA", "d": secret}]
        rows = modules.jwks(self.write_json({"keys": keys}))
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["kind"], "coverage")
        self.assertNotIn(secret, json.dumps(rows))

    def test_base64url_padding_and_noncanonical_encodings_rejected(self):
        for value in ("AQ==", "AA+_", "A", "AB", "", None):
            with self.subTest(value=value), self.assertRaises(ValueError):
                modules._base64url(value, "fixture")

    def test_evidence_validates_entire_array_and_types(self):
        item = {"module": "ipsec", "asset": "vpn.test", "kind": "kex", "algorithm": "diffie-hellman-group14"}
        rows = modules.imports(self.write_json([item]))
        self.assertEqual(rows[0]["source"], "declared")
        for change in ({"bits": True}, {"internet_facing": "false"}, {"password": "hidden"}, {"owner": None}, {"criticality": "urgent"}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                modules.imports(self.write_json([item, {**item, **change}]))

    def test_json_duplicate_keys_and_nonfinite_constants_rejected(self):
        path = self.directory / "bad.json"
        for text in ('[{"module":"auth","module":"ipsec"}]', '[{"bits":NaN}]'):
            path.write_text(text)
            with self.subTest(text=text), self.assertRaises(ValueError):
                modules.imports(path)

    def test_xml_entities_rejected_across_encodings(self):
        xml = '<!DOCTYPE x [<!ENTITY injected "expanded">]><x>&injected;</x>'
        for encoding in ("utf-8", "utf-16", "utf-16-le", "utf-32"):
            with self.subTest(encoding=encoding), self.assertRaises(ValueError):
                modules.parse_safe_xml(xml.encode(encoding))
        with self.assertRaises(ValueError):
            modules.parse_safe_xml(("  " + xml).encode("utf-16-le"))

    def test_xml_accepts_supported_encodings_and_literal_comments(self):
        xml = '<?xml version="1.0"?><!-- <!DOCTYPE is literal here -->' \
              '<root label="safe &amp; sound"/>'
        for encoding in ("utf-8", "utf-8-sig", "utf-16", "utf-32"):
            with self.subTest(encoding=encoding):
                self.assertEqual(modules.parse_safe_xml(xml.encode(encoding)).get("label"), "safe & sound")

    def test_xml_rejects_bare_doctype(self):
        with self.assertRaisesRegex(ValueError, "XML DTDs"):
            modules.parse_safe_xml(b"<!DOCTYPE root><root/>")

    def test_xml_size_checked_before_parsing(self):
        with patch.object(modules, "MAX_METADATA_BYTES", 7):
            self.assertEqual(modules.parse_safe_xml(b"<root/>").tag, "root")
            with self.assertRaisesRegex(ValueError, "metadata limit"):
                modules.parse_safe_xml(b"<root/> ")

    def test_saml_reports_missing_hardened_parser(self):
        path = self.directory / "metadata.xml"
        path.write_text("<root/>")
        with patch.dict("sys.modules", {"defusedxml.ElementTree": None}):
            rows = modules.saml_scan(path)
        self.assertEqual(rows[0]["status"], "ERROR")
        self.assertIn("requirements-xml.txt", rows[0]["detail"])

    def test_saml_requires_metadata_namespace(self):
        path = self.directory / "metadata.xml"
        path.write_text("<root/>")
        rows = modules.saml_scan(path)
        self.assertEqual(rows[0]["status"], "ERROR")

    def test_certificate_bundle_rejects_private_key_and_bad_base64(self):
        for data in (
            b"-----BEGIN PRIVATE KEY-----\nAA==\n-----END PRIVATE KEY-----",
            b"-----BEGIN CERTIFICATE-----\nbad!\n-----END CERTIFICATE-----",
            b"-----BEGIN CERTIFICATE-----\nAA==",
        ):
            with self.subTest(data=data), self.assertRaises(ValueError):
                modules.certificate_blocks(data)


@unittest.skipUnless(shutil.which("openssl"), "OpenSSL executable required for local artifact fixtures")
class ArtifactIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory(prefix="crypto-audit-tests-")
        cls.addClassCleanup(cls.temporary.cleanup)
        cls.directory = Path(cls.temporary.name)
        cls.certificate = cls.directory / "certificate.pem"
        cls.key = cls.directory / "test-only-key.pem"
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
             "-nodes", "-subj", "/CN=CryptoAuditLocalTest", "-days", "1",
             "-keyout", str(cls.key), "-out", str(cls.certificate)],
            check=True, capture_output=True, timeout=15,
        )

    def test_pki_certificate_fields_and_unverified_signature(self):
        rows = modules.cert_rows(self.certificate)
        keys = [row for row in rows if row["kind"] == "key"]
        self.assertEqual(len(keys), 1)
        self.assertEqual(keys[0]["priority"], "P1")
        self.assertEqual(keys[0]["certificate"]["bits"], 256)
        self.assertTrue(all(row["verification"] == "not_verified" for row in rows))

    def test_cms_signer_and_embedded_certificate_are_distinct(self):
        cms = self.directory / "signature.der"
        subprocess.run(
            ["openssl", "cms", "-sign", "-binary", "-signer", str(self.certificate),
             "-inkey", str(self.key), "-outform", "DER", "-out", str(cms)],
            input=b"Local fixture content", check=True, capture_output=True, timeout=15,
        )
        rows = modules.cms_scan(cms, "firmware")
        signer_rows = [row for row in rows if "signer_index" in row]
        self.assertEqual({row["kind"] for row in signer_rows}, {"signature", "digest"})
        self.assertTrue(any("certificate" in row for row in rows))
        self.assertTrue(all(row["module"] == "firmware" for row in rows))
        self.assertFalse(any("aes" in row["algorithm"].lower() for row in rows))

    def test_saml_embedded_certificate_with_utf16_metadata(self):
        der = modules.certificate_blocks(self.certificate.read_bytes())[0]
        encoded = base64.b64encode(der).decode("ascii")
        text = f'''<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata"
        xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="https://idp.example.test">
        <md:IDPSSODescriptor><md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data>
        <ds:X509Certificate>{encoded}</ds:X509Certificate>
        </ds:X509Data></ds:KeyInfo></md:KeyDescriptor></md:IDPSSODescriptor></md:EntityDescriptor>'''
        path = self.directory / "metadata.xml"
        path.write_bytes(text.encode("utf-16"))
        rows = modules.saml_scan(path)
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["entity_id"], "https://idp.example.test")
        self.assertEqual(rows[0]["declared_use"], "signing")


@unittest.skipUnless(shutil.which("sshd") and shutil.which("ssh-keygen"), "Local OpenSSH server tools not installed")
class OpenSSHIntegrationTests(unittest.TestCase):
    def test_real_openssh_kexinit_without_authentication(self):
        with tempfile.TemporaryDirectory(prefix="crypto-audit-sshd-") as temporary:
            directory = Path(temporary)
            host_key = directory / "host-key"
            subprocess.run(
                ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(host_key)],
                check=True, capture_output=True, timeout=10,
            )
            with socket.socket() as reservation:
                reservation.bind(("127.0.0.1", 0))
                port = reservation.getsockname()[1]
            config = directory / "sshd_config"
            config.write_text(
                f"ListenAddress 127.0.0.1\nPort {port}\nHostKey {host_key}\n"
                f"PidFile {directory / 'sshd.pid'}\nUsePAM no\n"
                "PasswordAuthentication no\nKbdInteractiveAuthentication no\n"
                "PubkeyAuthentication no\nPermitRootLogin no\n"
                "KexAlgorithms mlkem768x25519-sha256,curve25519-sha256\n"
                "LogLevel ERROR\n",
                encoding="utf-8",
            )
            process = subprocess.Popen(
                [str(Path(shutil.which("sshd")).resolve()), "-D", "-e", "-f", str(config)],
                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
            )
            try:
                deadline = time.monotonic() + 4
                while time.monotonic() < deadline:
                    if process.poll() is not None:
                        reason = process.stderr.read(2048).decode(errors="replace")
                        self.skipTest("Local sshd cannot start: " + reason)
                    try:
                        with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                            break
                    except OSError:
                        time.sleep(0.05)
                else:
                    self.fail("Local sshd did not become ready")
                rows = modules.ssh_scan(("127.0.0.1", port, 3))
                self.assertTrue(all(row["status"] == "OBSERVED" for row in rows), rows)
                algorithms = {row["algorithm"] for row in rows}
                self.assertIn("mlkem768x25519-sha256", algorithms)
                self.assertIn("ssh-ed25519", algorithms)
            finally:
                process.terminate()
                try:
                    process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=3)
                if process.stderr:
                    process.stderr.close()


if __name__ == "__main__":
    unittest.main()
