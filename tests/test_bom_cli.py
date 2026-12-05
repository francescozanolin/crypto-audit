# SPDX-License-Identifier: MIT
"""CycloneDX CLI boundaries, without network probes or optional dependencies."""

import contextlib
import copy
import io
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import crypto_audit as cli
import tls_pqc_audit as tls
import validate_bom as validation


class BOMCLITests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.evidence = self.root / "input.json"
        self.evidence.write_text(json.dumps([{
            "module": "network", "asset": "router.example.invalid",
            "kind": "key", "algorithm": "RSA", "bits": 2048,
        }]), encoding="utf-8")
        self.records = [{
            "ip": "192.0.2.1", "port": 443, "sni": "example.invalid",
            "status": "TCP_UNREACHABLE", "priority": "UNKNOWN",
            "root_status": "REVIEW_REQUIRED", "error": "fixture: connection refused",
        }]
        self.metadata = {
            "created_at": "2026-12-05T00:00:00Z", "scope": "192.0.2.1/32",
            "ports": [443], "validate_bom": True,
        }

    def invoke(self, main, arguments):
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()), \
                patch.object(cli, "environment_info", return_value={"python": "test"}):
            return main(arguments)

    def audit_arguments(self, output, validate=True):
        arguments = ["--modules", "network", "--evidence", str(self.evidence), "--out", str(output)]
        if validate:
            arguments.append("--validate-bom")
        return arguments

    @staticmethod
    def load(path):
        return json.loads(path.read_text(encoding="utf-8"))

    def test_missing_validation_dependency_stops_audit_before_collect_and_output(self):
        output = self.root / "out"
        with patch.object(validation, "ensure_validation_available", side_effect=RuntimeError("missing jsonschema")), \
                patch.object(cli, "collect") as collect:
            with self.assertRaises(SystemExit) as caught:
                self.invoke(cli.main, self.audit_arguments(output))
        self.assertEqual(caught.exception.code, 2)
        collect.assert_not_called()
        self.assertFalse(output.exists())

    def test_missing_validation_dependency_stops_tls_before_scan_and_output(self):
        output = self.root / "tls"
        with patch.object(validation, "ensure_validation_available", side_effect=RuntimeError("missing jsonschema")), \
                patch.object(tls, "bounded_map") as scan:
            with self.assertRaises(SystemExit) as caught:
                self.invoke(tls.main, ["192.0.2.1/32", "--out", str(output), "--validate-bom"])
        self.assertEqual(caught.exception.code, 2)
        scan.assert_not_called()
        self.assertFalse(output.exists())

    def test_audit_validation_failure_preserves_raw_and_failed_summary(self):
        for index, exception in enumerate((None, RuntimeError("fixture: validation unavailable"))):
            output = self.root / f"failed-{index}"
            with self.subTest(exception=exception), \
                    patch.object(validation, "ensure_validation_available"), \
                    patch.object(validation, "validate_bom", return_value=["fixture: invalid schema"], side_effect=exception):
                code = self.invoke(cli.main, self.audit_arguments(output))
            self.assertEqual(code, 1)
            self.assertFalse((output / "cbom.json").exists())
            observations = self.load(output / "observations.json")
            self.assertEqual(observations["schema"], "crypto-audit-observations/3.3")
            self.assertEqual(observations["observations"][0]["algorithm"], "RSA")
            self.assertEqual(observations["observations"][0]["source"], "declared")
            self.assertTrue((output / "inventory.csv").is_file())
            self.assertTrue((output / "coverage.csv").is_file())
            summary = self.load(output / "summary.json")
            self.assertEqual(summary["exit_code"], 1)
            self.assertEqual(summary["bom"]["schema_validation"], "failed")
            self.assertIn("fixture:", summary["bom"]["export_error"])

    def test_audit_success_publishes_cyclonedx_and_passed_summary(self):
        output = self.root / "success"
        with patch.object(validation, "ensure_validation_available") as preflight, \
                patch.object(validation, "validate_bom", return_value=[]) as validate:
            code = self.invoke(cli.main, self.audit_arguments(output))
        self.assertEqual(code, 0)
        document = self.load(output / "cbom.json")
        self.assertEqual(document["bomFormat"], "CycloneDX")
        self.assertEqual(document["specVersion"], "1.7")
        self.assertNotIn("observations", document)
        self.assertTrue(any(component["type"] == "cryptographic-asset" for component in document["components"]))
        preflight.assert_called_once_with()
        validate.assert_called_once_with(document)
        summary = self.load(output / "summary.json")
        self.assertEqual(summary["bom"]["schema_validation"], "passed")
        self.assertEqual(summary["bom"]["serial_number"], document["serialNumber"])
        self.assertEqual(summary["exit_code"], 0)
        self.assertEqual(self.load(output / "observations.json")["observations"][0]["algorithm"], "RSA")

    def test_audit_default_does_not_require_optional_validation(self):
        output = self.root / "default"
        with patch.object(validation, "ensure_validation_available", side_effect=AssertionError("unexpected preflight")) as preflight, \
                patch.object(validation, "validate_bom", side_effect=AssertionError("unexpected validation")) as validate:
            code = self.invoke(cli.main, self.audit_arguments(output, validate=False))
        self.assertEqual(code, 0)
        preflight.assert_not_called()
        validate.assert_not_called()
        self.assertEqual(self.load(output / "cbom.json")["specVersion"], "1.7")
        self.assertEqual(self.load(output / "summary.json")["bom"]["schema_validation"], "not_requested")

    def test_audit_forwards_validation_to_tls_and_reads_native_inventory(self):
        output = self.root / "adapter"
        tls_output = output / "tls"
        tls_output.mkdir(parents=True)
        (tls_output / "inventory.json").write_text(json.dumps(self.records), encoding="utf-8")
        args = cli.build_parser().parse_args([
            "--modules", "tls", "--subnet", "192.0.2.1/32", "--out", str(output), "--validate-bom",
        ])
        args.network = "192.0.2.1/32"
        args.tls_port_list = [443]
        observations = []
        with patch.object(cli.shutil, "which", return_value="openssl"), \
                patch.object(cli.tls, "main", return_value=0) as run_tls:
            cli._run_tls(args, observations)
        self.assertIn("--validate-bom", run_tls.call_args.args[0])
        self.assertEqual(observations[0]["module"], "tls")
        self.assertEqual(observations[0]["tls"], self.records[0])
        self.assertEqual(observations[0]["status"], "TCP_UNREACHABLE")

    def test_tls_report_validation_failure_preserves_raw_without_publishing_bom(self):
        original = copy.deepcopy(self.records)
        with patch.object(validation, "validate_bom", return_value=["fixture: invalid TLS BOM"]):
            with self.assertRaisesRegex(ValueError, "invalid TLS BOM"):
                tls._write_reports(self.root, self.records, self.metadata)
        self.assertFalse((self.root / "cbom.json").exists())
        self.assertEqual(self.load(self.root / "inventory.json"), original)
        self.assertEqual(self.records, original)
        self.assertTrue((self.root / "inventory.csv").is_file())
        policy = self.load(self.root / "policy.json")
        self.assertEqual(policy["scope"], self.metadata["scope"])
        self.assertEqual(policy["bom"]["schema_validation"], "failed")
        self.assertIn("invalid TLS BOM", policy["bom"]["export_error"])

    def test_tls_report_success_publishes_cyclonedx_without_changing_raw(self):
        original = copy.deepcopy(self.records)
        with patch.object(validation, "validate_bom", return_value=[]) as validate:
            tls._write_reports(self.root, self.records, self.metadata)
        document = self.load(self.root / "cbom.json")
        self.assertEqual(document["bomFormat"], "CycloneDX")
        self.assertEqual(document["specVersion"], "1.7")
        self.assertNotIn("observations", document)
        validate.assert_called_once_with(document)
        self.assertEqual(self.load(self.root / "inventory.json"), original)
        self.assertEqual(self.records, original)
        policy = self.load(self.root / "policy.json")
        self.assertEqual(policy["bom"]["schema_validation"], "passed")
        self.assertEqual(policy["bom"]["serial_number"], document["serialNumber"])

    def test_tls_default_report_does_not_require_optional_validation(self):
        self.metadata["validate_bom"] = False
        with patch.object(validation, "validate_bom", side_effect=AssertionError("unexpected validation")) as validate:
            tls._write_reports(self.root, self.records, self.metadata)
        validate.assert_not_called()
        self.assertEqual(self.load(self.root / "cbom.json")["specVersion"], "1.7")
        self.assertEqual(self.load(self.root / "policy.json")["bom"]["schema_validation"], "not_requested")

    def test_tls_cli_validation_failure_returns_one_and_retains_observations(self):
        output = self.root / "tls-failed"
        with patch.object(validation, "ensure_validation_available"), \
                patch.object(validation, "validate_bom", return_value=["fixture: invalid TLS BOM"]), \
                patch.object(tls.ssl.SSLSocket, "get_verified_chain", create=True), \
                patch.object(tls.shutil, "which", return_value="openssl"), \
                patch.object(tls, "run_command", return_value=SimpleNamespace(stdout=b"OpenSSL test")), \
                patch.object(tls, "bounded_map", return_value=iter([self.records])), \
                patch.object(tls, "scan_endpoint") as probe:
            code = self.invoke(tls.main, [
                "192.0.2.1/32", "--ports", "443", "--out", str(output), "--validate-bom",
            ])
        self.assertEqual(code, 1)
        probe.assert_not_called()
        self.assertFalse((output / "cbom.json").exists())
        self.assertEqual(self.load(output / "inventory.json"), self.records)
        self.assertEqual(self.load(output / "policy.json")["bom"]["schema_validation"], "failed")


if __name__ == "__main__":
    unittest.main()
