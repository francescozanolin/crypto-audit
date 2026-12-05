# SPDX-License-Identifier: MIT
"""CLI regression tests: validation before networking and honest coverage."""

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import crypto_audit as cli


class CLITests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.addCleanup(self.temporary.cleanup)

    def invoke(self, arguments):
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            return cli.main(arguments)

    def test_invalid_cli_never_starts_collect_or_creates_output(self):
        invalid = [
            ["--subnet", "192.0.2.1/24"],
            ["--subnet", "192.0.2.0/24", "--timeout", "nan"],
            ["--subnet", "192.0.2.0/24", "--ssh-ports", "0"],
            ["--modules", "network", "--ike-discovery"],
            ["--modules", "network", "--zone", "example.invalid"],
            ["--modules", "network", "--jwks", str(self.root / "missing.json")],
            ["--modules", "dnssec", "--zone", "+short"],
        ]
        for index, flags in enumerate(invalid):
            output = self.root / str(index)
            with self.subTest(flags=flags), patch.object(cli, "collect") as collect:
                with self.assertRaises(SystemExit) as exc:
                    self.invoke([*flags, "--out", str(output)])
                self.assertEqual(exc.exception.code, 2)
                collect.assert_not_called()
                self.assertFalse(output.exists())

    def test_evidence_from_unselected_module_is_not_silently_discarded(self):
        evidence = self.root / "input.json"
        evidence.write_text(json.dumps([{
            "module": "firmware", "asset": "example", "kind": "key", "algorithm": "RSA", "bits": 2048,
        }]))
        output = self.root / "out"
        with patch.object(cli, "collect") as collect, self.assertRaises(SystemExit) as exc:
            self.invoke(["--modules", "network", "--evidence", str(evidence), "--out", str(output)])
        self.assertEqual(exc.exception.code, 2)
        collect.assert_not_called()
        self.assertFalse(output.exists())

    def test_import_only_run_keeps_findings_and_returns_success(self):
        evidence = self.root / "input.json"
        evidence.write_text(json.dumps([{
            "module": "network", "asset": "example", "kind": "key", "algorithm": "RSA", "bits": 2048,
        }]))
        output = self.root / "out"
        code = self.invoke(["--modules", "network", "--evidence", str(evidence), "--out", str(output)])
        self.assertEqual(code, 0)
        report = json.loads((output / "observations.json").read_text())
        self.assertEqual(report["observations"][0]["priority"], "P1")
        self.assertEqual(report["observations"][0]["source"], "declared")
        self.assertTrue((output / "priority_p1.csv").is_file())
        self.assertEqual(json.loads((output / "summary.json").read_text())["exit_code"], 0)

    def test_empty_selected_module_produces_incomplete_report(self):
        output = self.root / "out"
        self.assertEqual(self.invoke(["--modules", "network", "--out", str(output)]), 3)
        summary = json.loads((output / "summary.json").read_text())
        self.assertEqual(summary["coverage"][0]["status"], "PARTIAL")
        self.assertEqual(summary["coverage"][0]["not_assessed"], 1)

    def test_missing_optional_dependency_is_reported_once(self):
        output = self.root / "out"
        with patch.object(cli.shutil, "which", return_value=None):
            code = self.invoke(["--modules", "ipsec", "--ike-discovery", "--subnet", "192.0.2.0/24", "--out", str(output)])
        self.assertEqual(code, 3)
        report = json.loads((output / "observations.json").read_text())
        self.assertEqual(len(report["observations"]), 1)
        self.assertEqual(report["observations"][0]["status"], "ERROR")

    def test_malformed_jwks_does_not_crash_or_claim_a_public_key(self):
        jwks = self.root / "keys.json"
        jwks.write_text('{"keys":[{"kty":"EC","crv":"P-256"}]}')
        output = self.root / "out"
        self.assertEqual(self.invoke(["--modules", "auth", "--jwks", str(jwks), "--out", str(output)]), 3)
        records = json.loads((output / "observations.json").read_text())["observations"]
        self.assertTrue(all(record["priority"] == "UNKNOWN" for record in records))
        self.assertTrue(any(record["status"] == "ERROR" for record in records))

    def test_existing_output_directory_is_never_overwritten(self):
        output = self.root / "out"
        output.mkdir()
        sentinel = output / "keep.txt"
        sentinel.write_text("existing")
        with self.assertRaises(SystemExit):
            self.invoke(["--modules", "network", "--out", str(output)])
        self.assertEqual(sentinel.read_text(), "existing")

    def test_interruption_preserves_evidence_and_exit_status(self):
        output = self.root / "out"
        with patch.object(cli, "collect", side_effect=KeyboardInterrupt):
            code = self.invoke(["--modules", "network", "--out", str(output)])
        self.assertEqual(code, 130)
        self.assertTrue(json.loads((output / "summary.json").read_text())["interrupted"])

    def test_root_only_uncertainty_remains_in_review(self):
        args = cli.build_parser().parse_args(["--modules", "network", "--out", str(self.root / "out")])
        cli.validate_arguments(args)
        args.out.mkdir()
        row = {"module": "network", "asset": "x", "kind": "endpoint", "algorithm": "RSA",
               "priority": "P1", "source": "observed", "detail": "", "has_unknown": True}
        cli.save_reports(args, [row], "2026-12-05T00:00:00Z", 0)
        self.assertIn("RSA", (args.out / "review.csv").read_text())

    def test_late_tls_preflight_failure_becomes_coverage_error(self):
        args = cli.build_parser().parse_args(["--subnet", "127.0.0.1/32", "--modules", "tls", "--out", str(self.root / "out")])
        # Direct test of the boundary, without requiring the runtime's SSL API.
        args.network = "127.0.0.1/32"
        args.tls_port_list = [443]
        rows = []
        with patch.object(cli.shutil, "which", return_value="openssl"), patch.object(cli.tls, "main", side_effect=SystemExit(2)):
            cli._run_tls(args, rows)
        self.assertEqual(rows[0]["status"], "ERROR")


if __name__ == "__main__":
    unittest.main()
