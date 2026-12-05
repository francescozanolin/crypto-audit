# SPDX-License-Identifier: MIT
"""CBOM semantics: identities, provenance, conservative links and native fields."""

from __future__ import annotations

import base64
import copy
import json
import unittest

from audit_bom import algorithm_properties, build_bom, check_bom_structure, tls_observations
from audit_modules import parse_dns_records, parse_jwks

TIMESTAMP = "2026-12-05T10:00:00Z"


def certificate(digest="a", key_digest="b", **changes):
    result = {
        "sha256": digest * 64, "subject": "CN=Repeated display name", "issuer": "CN=Test CA",
        "serial_number": "01AB", "key": "id-ecPublicKey", "bits": 256, "curve": "prime256v1",
        "signature": "sha256WithRSAEncryption", "key_priority": "P1", "signature_priority": "UNKNOWN",
        "not_before": "Dec  5 10:00:00 2026 GMT", "not_after": "Dec  5 10:00:00 2027 GMT",
    }
    if key_digest:
        result["public_key_sha256"] = key_digest * 64
    result.update(changes)
    return result


def tls_record(**changes):
    result = {
        "ip": "192.0.2.1", "port": 443, "sni": "example.invalid", "status": "TLS_OBSERVED",
        "tls": "TLSv1.3", "priority": "P1", "presented_chain": [certificate()],
        "verified_chain": [], "tls_probes": [],
    }
    result.update(changes)
    return result


def assets(bom, asset_type):
    return [component for component in bom["components"]
            if component.get("cryptoProperties", {}).get("assetType") == asset_type]


def contexts(bom):
    return [json.loads(annotation["text"]) for annotation in bom["annotations"]]


def properties(component):
    return {entry["name"]: entry["value"] for entry in component.get("properties", [])}


class BOMSemanticsTests(unittest.TestCase):
    def build(self, rows):
        return build_bom(rows, timestamp=TIMESTAMP)

    def test_native_certificate_hash_and_spki_are_distinct(self):
        bom = self.build(tls_observations([tls_record()]))
        cert = assets(bom, "certificate")[0]
        native = cert["cryptoProperties"]["certificateProperties"]
        self.assertEqual(native["serialNumber"], "01AB")
        self.assertEqual(native["notValidBefore"], TIMESTAMP)
        self.assertNotIn("fingerprint", native)
        self.assertEqual(cert["hashes"][0]["content"], "a" * 64)
        key = assets(bom, "related-crypto-material")[0]
        material = key["cryptoProperties"]["relatedCryptoMaterialProperties"]
        self.assertEqual(material["fingerprint"]["content"], "b" * 64)
        self.assertEqual(material["format"], "DER/SPKI")
        self.assertEqual(material["type"], "public-key")
        self.assertEqual(material["size"], 256)

    def test_ec_spki_does_not_infer_ecdsa_and_rsa_key_does_not_infer_padding(self):
        ec = algorithm_properties("key", "id-ecPublicKey", 256, "prime256v1")
        self.assertEqual(ec, {"primitive": "unknown", "ellipticCurve": "nist/P-256"})
        rsa = algorithm_properties("key", "rsaEncryption", 2048)
        self.assertEqual(rsa["primitive"], "unknown")
        self.assertNotIn("algorithmFamily", rsa)
        self.assertNotIn("classicalSecurityLevel", rsa)
        self.assertEqual(algorithm_properties("signature", "rsa_pss_rsae_sha256")["algorithmFamily"], "RSASSA-PSS")
        self.assertEqual(algorithm_properties("symmetric", "ChaCha20-Poly1305")["primitive"], "ae")

    def test_identical_certificates_share_component_but_keep_endpoint_contexts(self):
        first = tls_record()
        second = tls_record(ip="192.0.2.2", status="CHAIN_VERIFIED", verified_chain=[certificate(role="TRUST_ANCHOR")])
        bom = self.build(tls_observations([first, second]))
        certs = assets(bom, "certificate")
        self.assertEqual(len(certs), 1)
        self.assertEqual(len(certs[0]["evidence"]["occurrences"]), 2)
        self.assertEqual(len(bom["services"]), 2)
        self.assertNotIn("authenticated", bom["services"][0])
        cert_contexts = [context for context in contexts(bom) if context["kind"] == "certificate"]
        self.assertTrue(any(context["chain_verified"] for context in cert_contexts))
        self.assertTrue(any(not context["chain_verified"] for context in cert_contexts))
        self.assertNotIn("crypto-audit:role", properties(certs[0]))

    def test_equal_display_names_and_key_sizes_do_not_merge_keys_or_certificates(self):
        rows = tls_observations([
            tls_record(presented_chain=[certificate("a", "b")]),
            tls_record(ip="192.0.2.2", presented_chain=[certificate("c", "d")]),
        ])
        bom = self.build(rows)
        self.assertEqual(len(assets(bom, "certificate")), 2)
        self.assertEqual(len(assets(bom, "related-crypto-material")), 2)

    def test_same_spki_in_distinct_certificates_is_deduplicated(self):
        bom = self.build(tls_observations([
            tls_record(presented_chain=[certificate("a", "b"), certificate("c", "b")]),
        ]))
        self.assertEqual(len(assets(bom, "certificate")), 2)
        self.assertEqual(len(assets(bom, "related-crypto-material")), 1)

    def test_missing_spki_uses_scoped_identity_without_fabricated_fingerprint(self):
        bom = self.build(tls_observations([
            tls_record(presented_chain=[certificate("a", ""), certificate("c", "")]),
        ]))
        keys = assets(bom, "related-crypto-material")
        self.assertEqual(len(keys), 2)
        self.assertTrue(all("fingerprint" not in key["cryptoProperties"]["relatedCryptoMaterialProperties"] for key in keys))

    def test_issuer_dependency_requires_verified_path(self):
        leaf, root = certificate(), certificate("c", "d", subject="CN=Test CA", issuer="CN=Test CA")
        for verified in (False, True):
            record = tls_record(presented_chain=[leaf, root], verified_chain=[leaf, root] if verified else [])
            bom = self.build(tls_observations([record]))
            refs = {item["hashes"][0]["content"]: item["bom-ref"] for item in assets(bom, "certificate")}
            leaf_dependencies = next(item for item in bom["dependencies"] if item["ref"] == refs["a" * 64])
            self.assertEqual(refs["c" * 64] in leaf_dependencies.get("dependsOn", []), verified)

    def test_tls_negotiation_has_native_cipher_group_signature_and_links(self):
        record = tls_record(tls_probes=[{
            "success": True, "version": "TLSv1.3", "cipher": "TLS_AES_256_GCM_SHA384",
            "group": "X25519MLKEM768", "peer_signature": "rsa_pss_rsae_sha256",
        }])
        bom = self.build(tls_observations([record]))
        protocol = assets(bom, "protocol")[0]["cryptoProperties"]["protocolProperties"]
        self.assertEqual(protocol["type"], "tls")
        self.assertEqual(protocol["version"], "1.3")
        suite = protocol["cipherSuites"][0]
        self.assertEqual(suite["tlsGroups"], ["X25519MLKEM768"])
        self.assertEqual(suite["tlsSignatureSchemes"], ["rsa_pss_rsae_sha256"])
        self.assertEqual(len(suite["algorithms"]), 2)
        self.assertEqual(bom["services"][0]["endpoints"], ["tls://192.0.2.1:443"])

    def test_generic_signature_label_does_not_invent_tls_signature_scheme(self):
        bom = self.build(tls_observations([tls_record(tls_probes=[{
            "success": True, "version": "TLSv1.3", "cipher": "TLS_AES_256_GCM_SHA384",
            "group": "X25519", "peer_signature": "RSA-PSS",
        }])]))
        suite = assets(bom, "protocol")[0]["cryptoProperties"]["protocolProperties"]["cipherSuites"][0]
        self.assertNotIn("tlsSignatureSchemes", suite)
        self.assertIn("RSA-PSS", [item["name"] for item in assets(bom, "algorithm")])

    def test_trust_anchor_and_checks_remain_contextual_and_available_in_bom(self):
        anchor = certificate("c", "d", subject="CN=Test CA", issuer="CN=Test CA")
        record = tls_record(
            status="CHAIN_VERIFIED", verified_chain=[certificate(), anchor], trust_anchor=anchor,
            hostname_verified=False, revocation_checked=False, root_priority="P1",
            root_status="PQC_MIGRATION_REQUIRED", root_self_signature_checked=False,
        )
        bom = self.build(tls_observations([record]))
        context = next(item for item in contexts(bom) if item["kind"] == "endpoint")
        self.assertFalse(context["tls_assessment"]["hostname_verified"])
        self.assertFalse(context["tls_assessment"]["revocation_checked"])
        self.assertEqual(context["tls_assessment"]["root_priority"], "P1")
        anchor_component = next(item for item in assets(bom, "certificate") if item["hashes"][0]["content"] == "c" * 64)
        self.assertEqual(context["trust_anchor_ref"], anchor_component["bom-ref"])
        self.assertTrue(any(item.get("role") == "TRUST_ANCHOR" for item in contexts(bom)))

    def test_failed_probe_does_not_create_algorithm_or_claim_support(self):
        record = tls_record(tls_probes=[{
            "success": False, "group": "MLKEM1024", "requested_group": "MLKEM1024", "diagnostic": "unavailable locally",
        }])
        bom = self.build(tls_observations([record]))
        self.assertNotIn("MLKEM1024", [item["name"] for item in assets(bom, "algorithm")])
        self.assertTrue(any(item.get("diagnostic") == "unavailable locally" for item in contexts(bom)))

    def test_advertised_ssh_uses_provides_while_declarations_only_keep_association(self):
        rows = [
            {"module": "ssh", "asset": "[2001:db8::1]:22", "kind": "kex", "algorithm": "curve25519-sha256", "source": "advertised", "priority": "P1"},
            {"module": "network", "asset": "router", "kind": "key", "algorithm": "RSA", "bits": 2048, "source": "declared", "priority": "P1"},
        ]
        bom = self.build(rows)
        device = next(item for item in bom["components"] if item["type"] == "device")
        self.assertNotIn(device["bom-ref"], [item["ref"] for item in bom["dependencies"]])
        self.assertTrue(all("dependsOn" not in item for item in bom["dependencies"]))
        self.assertTrue(any(item.get("provides") for item in bom["dependencies"]))
        self.assertEqual(bom["services"][0]["endpoints"], ["ssh://[2001:db8::1]:22"])
        self.assertTrue(any(device["bom-ref"] in item["subjects"] for item in bom["annotations"]))

    def test_dnskey_native_material_is_not_a_provided_specification(self):
        encoded = base64.b64encode(bytes(range(64))).decode("ascii")
        rows = parse_dns_records(f"example.invalid. 300 IN DNSKEY 257 3 13 {encoded}", "example.invalid")
        bom = self.build(rows)
        key = assets(bom, "related-crypto-material")[0]
        self.assertEqual(key["cryptoProperties"]["relatedCryptoMaterialProperties"]["format"], "DNSKEY-public-key-field/algorithm-13")
        self.assertFalse(any(item.get("provides") for item in bom["dependencies"]))
        self.assertEqual(contexts(bom)[0]["priority"], "P1")
        self.assertTrue(all("crypto-audit:priority" not in properties(item) for item in assets(bom, "algorithm")))

    def test_dnskey_equal_bytes_with_distinct_algorithm_identifiers_stay_distinct(self):
        row = {"module": "dnssec", "asset": "example.invalid", "kind": "DNSKEY", "source": "advertised", "algorithm": "ECDSA-P256", "algorithm_id": 13, "key_sha256": "a" * 64}
        second = {**row, "algorithm": "DNSSEC-250", "algorithm_id": 250}
        bom = self.build([row, second])
        self.assertEqual(len(assets(bom, "related-crypto-material")), 2)

    def test_jwk_identity_is_explicitly_not_spki_and_repeated_key_is_shared(self):
        encoded = base64.urlsafe_b64encode(bytes(range(32))).decode("ascii").rstrip("=")
        data = {"keys": [{"kty": "OKP", "crv": "Ed25519", "x": encoded}]}
        rows = parse_jwks(data, "a.json") + parse_jwks(data, "b.json")
        bom = self.build(rows)
        keys = assets(bom, "related-crypto-material")
        self.assertEqual(len(keys), 1)
        self.assertEqual(keys[0]["cryptoProperties"]["relatedCryptoMaterialProperties"]["format"], "JWK/RFC7638-canonical-members")
        self.assertEqual(len([item for item in bom["components"] if item["type"] == "file"]), 2)

    def test_collection_failures_have_annotations_without_fabricated_assets(self):
        rows = [{"module": "network", "asset": "", "kind": "coverage", "status": "NOT_ASSESSED", "priority": "UNKNOWN"}]
        rows.extend(tls_observations([tls_record(status="TCP_UNREACHABLE", presented_chain=[])]))
        bom = self.build(rows)
        self.assertEqual(bom["components"], [])
        self.assertEqual(bom["services"], [])
        self.assertEqual(len(bom["annotations"]), 2)
        self.assertEqual(bom["compositions"], [{"aggregate": "unknown"}])

    def test_fresh_serial_stable_refs_and_no_mutation(self):
        rows = tls_observations([tls_record()])
        original = copy.deepcopy(rows)
        first, second = self.build(rows), self.build(rows)
        self.assertNotEqual(first["serialNumber"], second["serialNumber"])
        self.assertEqual(first["components"], second["components"])
        self.assertEqual(first["annotations"], second["annotations"])
        self.assertEqual(rows, original)
        self.assertEqual(first["version"], 1)

    def test_unknown_algorithm_preserves_name_and_avoids_substring_classification(self):
        bom = self.build([{"module": "software", "asset": "package", "kind": "signature", "algorithm": "fake-ML-DSA-87-vendor", "source": "declared", "priority": "UNKNOWN"}])
        alg = assets(bom, "algorithm")[0]
        self.assertEqual(alg["cryptoProperties"]["algorithmProperties"], {"primitive": "unknown"})
        self.assertEqual(alg["name"], "fake-ML-DSA-87-vendor")
        self.assertNotIn("vulnerabilities", bom)

    def test_timestamps_are_normalized_and_undated_values_rejected(self):
        self.assertEqual(build_bom([], timestamp="2026-12-05T11:00:00+01:00")["metadata"]["timestamp"], TIMESTAMP)
        for timestamp in ("2026-12-05", "not-a-date"):
            with self.subTest(timestamp=timestamp), self.assertRaises(ValueError):
                build_bom([], timestamp=timestamp)

    def test_structural_checks_reject_duplicate_and_unresolved_references(self):
        bom = self.build(tls_observations([tls_record()]))
        duplicate = copy.deepcopy(bom)
        duplicate["components"].append(copy.deepcopy(duplicate["components"][0]))
        with self.assertRaisesRegex(ValueError, "duplicate"):
            check_bom_structure(duplicate)
        bom["dependencies"][0]["dependsOn"].append("missing")
        with self.assertRaisesRegex(ValueError, "Unresolved"):
            check_bom_structure(bom)

    def test_native_algorithm_matrix_and_tls_document_pass_official_schema(self):
        from validate_bom import ensure_validation_available, validate_bom
        try:
            ensure_validation_available()
        except RuntimeError as error:
            self.skipTest(str(error))
        names = [
            "ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "ML-KEM-512", "ML-KEM-768", "ML-KEM-1024",
            "SLH-DSA-SHA2-128s", "SLH-DSA-SHAKE-256f", "LMS", "XMSS", "Ed25519", "Ed448", "X25519", "X448",
            "RSA", "rsaEncryption", "rsa_pss_rsae_sha256", "sha256WithRSAEncryption", "DSA", "dsaWithSHA1",
            "ecdsa-sha2-nistp256", "ecdsa_secp384r1_sha384", "ecdh-sha2-nistp521", "id-ecPublicKey",
            "prime256v1", "brainpoolP256r1", "brainpoolP512t1", "secp256k1", "ffdhe2048",
            "MLKEM768X25519SHA256", "sntrup761x25519-sha512@openssh.com", "X25519MLKEM768",
            "SHA-1", "SHA-256", "MD2", "MD4", "MD5", "hmac-sha2-256-etm@openssh.com",
            "AES-256-GCM", "aes128-ctr", "aes192-cbc", "chacha20-poly1305@openssh.com", "3des-cbc", "arcfour",
        ]
        rows = [{"module": "network", "asset": "test", "kind": "kex", "algorithm": name, "source": "declared"} for name in names]
        rows.extend(tls_observations([tls_record(tls_probes=[{
            "success": True, "version": "TLSv1.3", "cipher": "TLS_AES_256_GCM_SHA384", "group": "prime256v1",
            "peer_signature": "ecdsa_secp256r1_sha256",
        }])]))
        bom = self.build(rows)
        self.assertEqual(validate_bom(bom), [])


if __name__ == "__main__":
    unittest.main()
