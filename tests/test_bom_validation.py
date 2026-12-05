# SPDX-License-Identifier: MIT
"""Full official-schema and reference tests, with optional dependency skips."""

import contextlib
import copy
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import validate_bom as validation


def minimal_bom():
    return {
        "$schema": "http://cyclonedx.org/schema/bom-1.7.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "serialNumber": "urn:uuid:dbfd24f6-2935-4efe-a1f1-bf3642e367f9",
        "version": 1,
        "metadata": {"timestamp": "2026-12-05T05:00:00Z"},
        "components": [{
            "type": "cryptographic-asset", "bom-ref": "algorithm-aes256", "name": "AES-256",
            "cryptoProperties": {
                "assetType": "algorithm",
                "algorithmProperties": {"primitive": "block-cipher", "algorithmFamily": "AES"},
            },
        }],
        "services": [{"bom-ref": "service-example", "name": "Example service", "endpoints": ["https://example.invalid/"]}],
        "dependencies": [{"ref": "service-example", "dependsOn": ["algorithm-aes256"]}],
    }


class ValidationDependencyTests(unittest.TestCase):
    def test_missing_optional_dependency_is_not_reported_as_valid(self):
        with patch.object(validation, "_validator", side_effect=RuntimeError("dependencies unavailable")):
            with self.assertRaises(RuntimeError):
                validation.ensure_validation_available()
            with self.assertRaises(RuntimeError):
                validation.validate_bom(minimal_bom())

    def test_cli_rejects_duplicate_fields_and_nonfinite_numbers(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "input.json"
            for value in ('{"version":1,"version":2}', '{"version":NaN}'):
                path.write_text(value)
                with contextlib.redirect_stderr(io.StringIO()), patch.object(validation, "validate_bom") as validate:
                    self.assertEqual(validation.main([str(path)]), 2)
                    validate.assert_not_called()


class OfficialSchemaTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        try:
            validation.ensure_validation_available()
        except RuntimeError as error:
            raise unittest.SkipTest(str(error)) from error

    def test_valid_document_with_external_schema_references(self):
        self.assertEqual(validation.validate_bom(minimal_bom()), [])

    def test_invalid_crypto_enum_is_rejected_by_official_subschema(self):
        document = minimal_bom()
        document["components"][0]["cryptoProperties"]["algorithmProperties"]["algorithmFamily"] = "RSA"
        self.assertTrue(validation.validate_bom(document))

    def test_invalid_datetime_and_endpoint_are_rejected(self):
        for field in ("timestamp", "endpoint"):
            document = minimal_bom()
            if field == "timestamp":
                document["metadata"]["timestamp"] = "2026-99-99T25:00:00Z"
            else:
                document["services"][0]["endpoints"] = ["https://bad host.invalid/"]
            with self.subTest(field=field):
                self.assertTrue(validation.validate_bom(document))

    def test_wrong_version_and_unknown_extension_fields_rejected(self):
        document = minimal_bom()
        document["specVersion"] = "1.6"
        self.assertTrue(validation.validate_bom(document))
        document = minimal_bom()
        document["observations"] = []
        self.assertTrue(validation.validate_bom(document))

    def test_non_object_documents_return_errors(self):
        self.assertTrue(validation.validate_bom([]))
        self.assertTrue(validation.validate_bom(None))

    def test_duplicate_bom_refs_are_rejected(self):
        document = minimal_bom()
        duplicate = copy.deepcopy(document["components"][0])
        duplicate["name"] = "Another algorithm with a duplicated identifier"
        document["components"].append(duplicate)
        errors = validation.validate_bom(document)
        self.assertTrue(any("duplicate" in error for error in errors))

    def test_dangling_dependency_and_provides_links_rejected(self):
        for field in ("ref", "dependsOn", "provides"):
            document = minimal_bom()
            document["dependencies"][0][field] = "missing" if field == "ref" else ["missing"]
            with self.subTest(field=field):
                self.assertTrue(any("undefined" in error for error in validation.validate_bom(document)))

    def test_crypto_links_must_reference_crypto_assets(self):
        document = minimal_bom()
        document["components"].append({
            "type": "cryptographic-asset", "bom-ref": "protocol-tls", "name": "TLS",
            "cryptoProperties": {
                "assetType": "protocol", "protocolProperties": {
                    "type": "tls", "relatedCryptographicAssets": [
                        {"type": "algorithm", "ref": "service-example"},
                    ],
                },
            },
        })
        self.assertTrue(any("cryptographic" in error for error in validation.validate_bom(document)))

    def test_cipher_suite_algorithm_links_are_checked(self):
        document = minimal_bom()
        document["components"].append({
            "type": "cryptographic-asset", "bom-ref": "protocol-tls", "name": "TLS 1.3",
            "cryptoProperties": {
                "assetType": "protocol", "protocolProperties": {
                    "type": "tls", "version": "1.3",
                    "cipherSuites": [{"name": "TLS_AES_256_GCM_SHA384", "algorithms": ["missing"]}],
                },
            },
        })
        self.assertTrue(any("undefined" in error for error in validation.validate_bom(document)))

    def test_duplicate_dependency_nodes_rejected(self):
        document = minimal_bom()
        document["dependencies"].append({"ref": "service-example", "provides": ["algorithm-aes256"]})
        self.assertTrue(any("repeated" in error for error in validation.validate_bom(document)))

    def test_document_schema_uri_does_not_trigger_network_access(self):
        document = minimal_bom()
        document["$schema"] = "https://untrusted.invalid/never-fetch.json"
        with patch("urllib.request.urlopen", side_effect=AssertionError("Network fetch prohibited")):
            self.assertEqual(validation.validate_bom(document), [])

    def test_cli_exit_codes_for_valid_and_invalid_documents(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "input.json"
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                path.write_text(json.dumps(minimal_bom()))
                self.assertEqual(validation.main([str(path)]), 0)
                invalid = minimal_bom()
                invalid["components"][0]["type"] = "unknown-component-type"
                path.write_text(json.dumps(invalid))
                self.assertEqual(validation.main([str(path)]), 1)


if __name__ == "__main__":
    unittest.main()
