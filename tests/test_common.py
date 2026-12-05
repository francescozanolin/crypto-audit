# SPDX-License-Identifier: MIT
"""Regression tests for classification and bounded external/input handling."""

import csv
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

from audit_common import (
    bounded_map, classify, overall_priority, read_limited, run_command,
    write_csv, write_json,
)


class ClassificationTests(unittest.TestCase):
    def test_unknown_labels_cannot_inherit_known_substrings(self):
        for label in ("unvalidated-ML-DSA-87", "RSAcompositeFoo", "myMLKEM1024", "hybridRSA"):
            for kind in ("key", "signature", "kex"):
                with self.subTest(label=label, kind=kind):
                    self.assertEqual(classify(kind, label, 4096, curve="P-384"), "UNKNOWN")

    def test_signature_digest_does_not_determine_curve_or_rsa_bits(self):
        self.assertEqual(classify("signature", "ecdsa-with-SHA256"), "UNKNOWN")
        self.assertEqual(classify("signature", "sha256WithRSAEncryption"), "UNKNOWN")
        self.assertEqual(classify("signature", "ecdsa-with-SHA256", curve="P-384"), "P2")
        self.assertEqual(classify("signature", "sha256WithRSAEncryption", bits=4096), "P2")

    def test_known_local_thresholds_and_aliases(self):
        expected = [
            ("key", "RSA", 2048, "", "P1"),
            ("key", "RSA", 3072, "", "P2"),
            ("key", "RSA", None, "", "UNKNOWN"),
            ("key", "prime256v1", None, "", "P1"),
            ("key", "secp384r1", None, "", "P2"),
            ("key", "id-ecPublicKey", 256, "prime256v1", "P1"),
            ("key", "dsaEncryption", 2048, "", "P1"),
            ("signature", "rsa_pss_rsae_sha256", 3072, "", "P2"),
            ("signature", "ssh-rsa", 4096, "", "P1"),
            ("kex", "diffie-hellman-group16-sha512", None, "", "P2"),
            ("kex", "diffie-hellman-group-exchange-sha256", None, "", "UNKNOWN"),
            ("kex", "X25519MLKEM768", None, "", "P3"),
            ("signature", "ML-DSA-87", None, "", "P4"),
            ("signature", "SLH-DSA-SHA2-256s", None, "", "P3"),
        ]
        for kind, algorithm, bits, curve, priority in expected:
            with self.subTest(algorithm=algorithm):
                self.assertEqual(classify(kind, algorithm, bits, curve), priority)

    def test_empty_unknown_and_mixed_assessments(self):
        self.assertEqual(overall_priority([]), "UNKNOWN")
        self.assertEqual(overall_priority(["P4", "UNKNOWN"]), "UNKNOWN")
        self.assertEqual(overall_priority(["P1", "UNKNOWN"]), "P1")
        self.assertEqual(overall_priority(["invalid"]), "UNKNOWN")
        self.assertEqual(classify("key", "RSA", True), "UNKNOWN")


class IOTests(unittest.TestCase):
    def test_external_timeout_and_capture_limits(self):
        with self.assertRaises(subprocess.TimeoutExpired):
            run_command([sys.executable, "-c", "import time; time.sleep(2)"], timeout=0.1)
        with self.assertRaisesRegex(ValueError, "output exceeds"):
            run_command([sys.executable, "-c", "print('x' * 20000)"], max_output_bytes=100)
        result = run_command([sys.executable, "-c", "import sys; sys.stdout.buffer.write(sys.stdin.buffer.read())"], input_data=b"literal $(echo no); text")
        self.assertEqual(result.stdout, b"literal $(echo no); text")

    def test_file_limits_and_special_files(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "input"
            path.write_bytes(b"abc")
            self.assertEqual(read_limited(path, 3), b"abc")
            with self.assertRaises(ValueError):
                read_limited(path, 2)
            with self.assertRaises((ValueError, OSError)):
                read_limited(Path(directory))
            if hasattr(os, "mkfifo"):
                fifo = Path(directory) / "fifo"
                os.mkfifo(fifo)
                with self.assertRaises(ValueError):
                    read_limited(fifo)

    def test_csv_formulas_are_neutralized_without_modifying_json(self):
        data = [{"value": "  =HYPERLINK(\"evil\")"}, {"value": "\tcmd"}, {"value": "normal"}]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            write_csv(path / "report.csv", data, ["value"])
            with (path / "report.csv").open(encoding="utf-8-sig", newline="") as stream:
                output = list(csv.DictReader(stream, delimiter=";"))
            self.assertTrue(output[0]["value"].startswith("'"))
            self.assertTrue(output[1]["value"].startswith("'"))
            self.assertEqual(output[2]["value"], "normal")
            write_json(path / "report.json", data)
            self.assertEqual(data[0]["value"], "  =HYPERLINK(\"evil\")")
            self.assertEqual(len(list(path.iterdir())), 2)

    def test_scheduler_does_not_materialize_all_tasks(self):
        produced = 0
        release = threading.Event()

        def tasks():
            nonlocal produced
            for value in range(500):
                produced += 1
                yield value

        def job(value):
            release.wait(2)
            return value

        stream = bounded_map(job, tasks(), workers=2)
        first = []
        consumer = threading.Thread(target=lambda: first.append(next(stream)))
        consumer.start()
        try:
            # The worker does not need timing assumptions: release after four
            # queue slots exist, with a bounded wait if a regression prevents it.
            for _ in range(100):
                if produced >= 4:
                    break
                release.wait(0.005)
            self.assertLessEqual(produced, 4)
        finally:
            release.set()
            consumer.join(3)
            stream.close()
        self.assertFalse(consumer.is_alive())
        self.assertTrue(first)


if __name__ == "__main__":
    unittest.main()
