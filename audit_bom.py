# SPDX-License-Identifier: MIT
"""CycloneDX 1.7 CBOM export using only the Python standard library.

Native entities express algorithms, protocols, certificates and public material.
Namespaced properties and annotations keep audit conclusions in their context.
An advertised algorithm is not exported as a negotiated dependency, and a
completed scan is never a statement that the whole inventory is complete.
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from typing import Any
from uuid import NAMESPACE_URL, uuid4, uuid5

from audit_common import POLICY_ID, SOURCES, VERSION, endpoint, normalize

SPEC_VERSION = "1.7"
SCHEMA_URL = "http://cyclonedx.org/schema/bom-1.7.schema.json"
NAMESPACE = "crypto-audit:"
HEX256 = re.compile(r"[0-9a-fA-F]{64}\Z")
TOOL_NAME = "Crypto Audit & CBOM Scanner"


def _json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _ref(category: str, identity: Any) -> str:
    return "urn:uuid:" + str(uuid5(NAMESPACE_URL, _json(["crypto-audit", category, identity])))


def _property(name: str, value: Any) -> dict[str, str]:
    return {"name": NAMESPACE + name, "value": value if isinstance(value, str) else _json(value)}


def _add_property(entity: dict, name: str, value: Any) -> None:
    if value is None or value == "":
        return
    prop = _property(name, value)
    if prop not in entity.setdefault("properties", []):
        entity["properties"].append(prop)


def _positive_integer(value: Any) -> int | None:
    return value if type(value) is int and value > 0 else None


def _fingerprint(value: Any) -> str:
    return value.lower() if isinstance(value, str) and HEX256.fullmatch(value) else ""


def _date(value: Any) -> str | None:
    """Normalize known certificate date formats; do not guess invalid dates."""
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        try:
            parsed = datetime.strptime(value, "%b %d %H:%M:%S %Y GMT").replace(tzinfo=timezone.utc)
        except ValueError:
            return None
    if parsed.tzinfo is None:
        return None
    return parsed.astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _curve(name: str) -> str | None:
    normalized = normalize(name)
    for bits, aliases in {
        192: {"prime192v1", "secp192r1", "nistp192", "p192"},
        224: {"secp224r1", "nistp224", "p224"},
        256: {"prime256v1", "secp256r1", "nistp256", "p256"},
        384: {"secp384r1", "nistp384", "p384"},
        521: {"secp521r1", "nistp521", "p521"},
    }.items():
        if normalized in aliases:
            return f"nist/P-{bits}"
    aliases = {
        "secp256k1": "secg/secp256k1", "ed25519": "other/Ed25519", "ed448": "other/Ed448",
        "x25519": "other/Curve25519", "curve25519": "other/Curve25519",
        "x448": "other/Curve448", "curve448": "other/Curve448",
    }
    if normalized in aliases:
        return aliases[normalized]
    brainpool = re.fullmatch(r"brainpoolp(160|192|224|256|320|384|512)([rt])1", normalized)
    if brainpool:
        return f"brainpool/brainpoolP{brainpool[1]}{brainpool[2]}1"
    return None


def _tls_signature_scheme(name: str) -> str | None:
    """Keep exact supported scheme labels; a generic RSA-PSS label is not one."""
    lowered = name.casefold()
    if re.fullmatch(
        r"(?:rsa_pkcs1_sha(?:1|256|384|512)|rsa_pss_(?:rsae|pss)_sha(?:256|384|512)"
        r"|ecdsa_secp(?:256r1_sha256|384r1_sha384|521r1_sha512)|ecdsa_sha1|ed25519|ed448)",
        lowered,
    ):
        return lowered
    return None


def algorithm_properties(kind: str, name: str, bits: int | None = None, curve: str = "") -> dict:
    """Map only unambiguous algorithm names to the official 1.7 vocabulary."""
    normalized = normalize(name)
    props: dict[str, Any] = {"primitive": "unknown"}
    if normalized.endswith("certv01opensshcom"):
        normalized = normalized.removesuffix("certv01opensshcom")
    if normalized in {"mldsa44", "mldsa65", "mldsa87"}:
        props.update(primitive="signature", algorithmFamily="ML-DSA", parameterSetIdentifier=normalized[5:])
    elif normalized in {"mlkem512", "mlkem768", "mlkem1024"}:
        props.update(primitive="kem", algorithmFamily="ML-KEM", parameterSetIdentifier=normalized[5:])
    elif normalized in {
        "x25519mlkem768", "secp256r1mlkem768", "secp384r1mlkem1024",
        "mlkem768x25519sha256", "sntrup761x25519sha512", "sntrup761x25519sha512opensshcom",
    }:
        props.update(primitive="combiner", parameterSetIdentifier=name)
    elif re.fullmatch(r"slhdsa(?:sha2|shake)(?:128|192|256)[sf]", normalized):
        props.update(primitive="signature", algorithmFamily="SLH-DSA", parameterSetIdentifier=name)
    elif normalized in {"lms", "xmss"}:
        props.update(primitive="signature", algorithmFamily=normalized.upper())
    elif normalized in {"ed25519", "ed448", "sshed25519", "sksshed25519opensshcom"}:
        props.update(primitive="signature", algorithmFamily="EdDSA")
        props["ellipticCurve"] = "other/Ed448" if normalized == "ed448" else "other/Ed25519"
    elif normalized in {"x25519", "x448", "curve25519sha256", "curve25519sha256libsshorg", "curve448sha512"}:
        props.update(primitive="key-agree", algorithmFamily="ECDH")
        props["ellipticCurve"] = "other/Curve448" if "448" in normalized else "other/Curve25519"
    elif normalized in {"dsa", "iddsa", "dsaencryption", "dsapublickey", "sshdss"} or re.fullmatch(r"dsa(?:with)?sha(?:1|224|256|384|512)", normalized):
        props.update(primitive="signature", algorithmFamily="DSA")
    elif normalized in {"rsa", "rsaencryption"}:
        # A generic RSA key does not identify a padding/signature scheme.
        if kind == "signature":
            props["primitive"] = "signature"
        if bits:
            props["parameterSetIdentifier"] = str(bits)
    elif normalized in {"rsassapss", "rsapss"} or re.fullmatch(r"(?:rsassapsssha(?:1|224|256|384|512)|rsapss(?:rsae|pss)?sha(?:256|384|512))", normalized):
        props.update(primitive="signature", algorithmFamily="RSASSA-PSS")
        if bits:
            props["parameterSetIdentifier"] = str(bits)
    elif normalized == "sshrsa" or re.fullmatch(r"(?:rsa(?:sha(?:1|256|512)|sha2(?:256|512))|(?:sha(?:1|224|256|384|512)|md5)withrsaencryption)", normalized):
        props.update(primitive="signature", algorithmFamily="RSASSA-PKCS1", padding="pkcs1v15")
        if bits:
            props["parameterSetIdentifier"] = str(bits)
    elif normalized in {"ec", "idecpublickey", "ecpublickey"}:
        pass  # EC SubjectPublicKeyInfo alone does not choose ECDSA versus ECDH.
    elif normalized == "ecdsa" or re.fullmatch(r"(?:ecdsawithsha(?:1|224|256|384|512)|ecdsasha2nistp(?:256|384|521)|ecdsasecp(?:256|384|521)r1sha(?:256|384|512)|ecdsap(?:256|384)|skecdsasha2nistp256opensshcom)", normalized):
        props.update(primitive="signature", algorithmFamily="ECDSA")
        inferred = re.search(r"(nistp(?:256|384|521)|secp(?:256|384|521)r1|p(?:256|384))", normalized)
        curve = curve or (inferred[1] if inferred else "")
    elif re.fullmatch(r"ecdhsha2nistp(?:256|384|521)", normalized):
        props.update(primitive="key-agree", algorithmFamily="ECDH")
        curve = curve or normalized.removeprefix("ecdhsha2")
    elif re.fullmatch(r"(?:diffiehellmangroup(?:1|2|5|14|15|16|17|18)(?:sha(?:1|256|384|512))?|ffdhe(?:2048|3072|4096|6144|8192)|diffiehellmangroupexchangesha(?:1|256))", normalized) or normalized in {"dh", "diffiehellman", "dhkeyagreement"}:
        props.update(primitive="key-agree", algorithmFamily="FFDH", parameterSetIdentifier=name)
    elif normalized in {"sha1", "sha224", "sha256", "sha384", "sha512", "md2", "md4", "md5"}:
        family = "SHA-1" if normalized == "sha1" else ("SHA-2" if normalized.startswith("sha") else normalized.upper())
        props.update(primitive="hash", algorithmFamily=family)
        if normalized.startswith("sha") and normalized != "sha1":
            props["parameterSetIdentifier"] = normalized[3:]
    elif re.fullmatch(r"hmacsha(?:1|2(?:256|384|512))(?:etmopensshcom)?", normalized):
        props.update(primitive="mac", algorithmFamily="HMAC", parameterSetIdentifier=name)
    elif re.fullmatch(r"aes(?:128|192|256)(?:(?:gcm|ccm|cbc|ctr|ecb)(?:opensshcom)?)?", normalized):
        match = re.fullmatch(r"aes(128|192|256)(?:(gcm|ccm|cbc|ctr|ecb)(?:opensshcom)?)?", normalized)
        props.update(primitive="ae" if match[2] in {"gcm", "ccm"} else "block-cipher", algorithmFamily="AES", parameterSetIdentifier=match[1])
        if match[2]:
            props["mode"] = match[2]
    elif normalized in {"chacha20poly1305", "chacha20poly1305opensshcom"}:
        props.update(primitive="ae", parameterSetIdentifier="ChaCha20-Poly1305")
    elif normalized in {"3des", "3descbc", "tripledes", "des", "descbc"}:
        props.update(primitive="block-cipher", algorithmFamily="DES" if normalized in {"des", "descbc"} else "3DES")
        if normalized.endswith("cbc"):
            props["mode"] = "cbc"
    elif normalized in {"rc4", "arcfour", "arcfour128", "arcfour256"}:
        props.update(primitive="stream-cipher", algorithmFamily="RC4")
    elif _curve(name):
        # A curve name is a parameter of a key, not proof of its use.
        curve = curve or name
        if kind == "kex":
            props.update(primitive="key-agree", algorithmFamily="ECDH")
    if curve and _curve(curve):
        props["ellipticCurve"] = _curve(curve)
    return props


class _Builder:
    """Small state holder for deduplication and graph construction."""

    def __init__(self, timestamp: str):
        self.timestamp = timestamp
        self.components: dict[str, dict] = {}
        self.services: dict[str, dict] = {}
        self.edges: dict[str, dict[str, set[str]]] = {}
        self.annotations: dict[str, dict] = {}
        self.tool = {"type": "application", "name": TOOL_NAME, "version": VERSION}
        self.tool_ref = _ref("tool", [TOOL_NAME, VERSION])

    def edge(self, subject: str, target: str, relationship: str = "dependsOn") -> None:
        if subject != target:
            self.edges.setdefault(subject, {}).setdefault(relationship, set()).add(target)

    def related(self, component_ref: str, property_name: str, target: str, kind: str) -> None:
        properties = self.components[component_ref]["cryptoProperties"][property_name]
        entry = {"type": kind, "ref": target}
        if entry not in properties.setdefault("relatedCryptographicAssets", []):
            properties["relatedCryptographicAssets"].append(entry)

    def annotate(self, record: dict, subjects: list[str], **extra: Any) -> None:
        context = {key: value for key, value in record.items() if key not in {"tls", "certificate", "rdata"}}
        context.update(extra)
        text = _json(context)
        reference = _ref("observation", [context, sorted(set(subjects))])
        self.annotations[reference] = {
            "bom-ref": reference, "subjects": sorted(set(subjects)) or [self.tool_ref],
            "annotator": {"component": dict(self.tool)}, "timestamp": self.timestamp, "text": text,
        }

    def subject(self, record: dict) -> str:
        module, asset = record.get("module", ""), record.get("asset", "")
        source = record.get("source", "observed")
        reference = _ref("subject", [module, source == "artifact", asset])
        service = module in {"tls", "ssh", "ipsec"} or (module == "auth" and source != "artifact")
        if service:
            entity = self.services.setdefault(reference, {"bom-ref": reference, "name": f"{module}: {asset}"})
            if module == "tls" and isinstance(record.get("tls"), dict):
                tls = record["tls"]
                if isinstance(tls.get("ip"), str) and type(tls.get("port")) is int:
                    entity["endpoints"] = ["tls://" + endpoint(tls["ip"], tls["port"])]
                    _add_property(entity, "tls:sni", tls.get("sni"))
            elif module == "ssh":
                entity["endpoints"] = ["ssh://" + asset]
        else:
            component_type = "file" if source == "artifact" else {
                "network": "device", "wifi": "device", "firmware": "firmware", "software": "application",
            }.get(module, "data")
            entity = self.components.setdefault(reference, {"type": component_type, "bom-ref": reference, "name": asset})
        for field in ("module", "asset", "source", "priority", "status", "verification", "owner", "product", "criticality", "internet_facing", "long_term"):
            _add_property(entity, field, record.get(field))
        # An imported version is retained as a declaration, not used to merge
        # distinct products that happen to share an endpoint or display name.
        _add_property(entity, "declared-version", record.get("version"))
        return reference

    def algorithm(self, kind: str, name: str, bits: Any = None, curve: str = "") -> str:
        bits = _positive_integer(bits)
        reference = _ref("algorithm", [kind, name, bits, curve])
        if reference not in self.components:
            self.components[reference] = {
                "type": "cryptographic-asset", "bom-ref": reference, "name": name,
                "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": algorithm_properties(kind, name, bits, curve)},
                # Priorities belong to observations: a shared algorithm can
                # have different known parameters or uses at each endpoint.
                "properties": [_property("kind", kind)],
            }
            _add_property(self.components[reference], "key-bits", bits)
            _add_property(self.components[reference], "reported-curve", curve)
        return reference

    def public_key(self, algorithm: str, *, identity: str, fingerprint: str = "", encoding: str = "", bits: Any = None, curve: str = "", kind: str = "key") -> str:
        alg_ref = self.algorithm(kind, algorithm, bits, curve)
        reference = _ref("public-key", [encoding, identity])
        if reference not in self.components:
            material = {"type": "public-key", "id": identity}
            if encoding:
                material["format"] = encoding
            if _fingerprint(fingerprint):
                material["fingerprint"] = {"alg": "SHA-256", "content": fingerprint.lower()}
            if _positive_integer(bits):
                material["size"] = bits
            self.components[reference] = {
                "type": "cryptographic-asset", "bom-ref": reference,
                "name": f"Public key {identity}",
                "cryptoProperties": {"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": material},
            }
        self.related(reference, "relatedCryptoMaterialProperties", alg_ref, "algorithm")
        self.edge(reference, alg_ref)
        return reference

    def certificate(self, certificate: dict, location: str, identity_scope: str) -> str:
        digest = _fingerprint(certificate.get("sha256"))
        reference = _ref("certificate", digest or identity_scope)
        if reference not in self.components:
            properties: dict[str, Any] = {"certificateFormat": "X.509"}
            for source, target in (("subject", "subjectName"), ("issuer", "issuerName"), ("serial_number", "serialNumber")):
                if isinstance(certificate.get(source), str) and certificate[source]:
                    properties[target] = certificate[source]
            for source, target in (("not_before", "notValidBefore"), ("not_after", "notValidAfter")):
                value = _date(certificate.get(source))
                if value:
                    properties[target] = value
            entity = {
                "type": "cryptographic-asset", "bom-ref": reference,
                "name": certificate.get("subject") or f"X.509 certificate {digest or identity_scope}",
                "cryptoProperties": {"assetType": "certificate", "certificateProperties": properties},
            }
            if digest:
                # The collected hash is of the full DER certificate. The 1.7
                # certificate.fingerprint definition excludes its signature.
                # hashes is the correct generic full-component representation.
                entity["hashes"] = [{"alg": "SHA-256", "content": digest}]
                _add_property(entity, "certificate:hash-encoding", "DER-full-certificate")
            self.components[reference] = entity
            signature = certificate.get("signature")
            if signature:
                alg_ref = self.algorithm("signature", signature)
                self.related(reference, "certificateProperties", alg_ref, "algorithm")
                self.edge(reference, alg_ref)
            if certificate.get("key"):
                spki_hash = _fingerprint(certificate.get("public_key_sha256"))
                key_identity = "sha256:" + spki_hash if spki_hash else reference + ":subject-public-key"
                key_ref = self.public_key(
                    certificate["key"], identity=key_identity, fingerprint=spki_hash,
                    encoding="DER/SPKI" if spki_hash else "certificate-scoped-public-key",
                    bits=certificate.get("bits"), curve=certificate.get("curve", ""),
                )
                self.related(reference, "certificateProperties", key_ref, "publicKey")
                self.edge(reference, key_ref)
        occurrence = {"location": location}
        occurrences = self.components[reference].setdefault("evidence", {}).setdefault("occurrences", [])
        if occurrence not in occurrences:
            occurrences.append(occurrence)
        return reference

    def protocol(self, subject: str, name: str, protocol_type: str, version: str = "") -> str:
        reference = _ref("protocol", [subject, name, version])
        if reference not in self.components:
            properties = {"type": protocol_type}
            if version:
                properties["version"] = version
            self.components[reference] = {
                "type": "cryptographic-asset", "bom-ref": reference, "name": name + (" " + version if version else ""),
                "cryptoProperties": {"assetType": "protocol", "protocolProperties": properties},
            }
        return reference

    def tls(self, record: dict, subject: str) -> list[str]:
        raw = record["tls"]
        subjects = [subject]
        anchor_hash = _fingerprint(raw.get("trust_anchor", {}).get("sha256"))
        anchor_ref = ""
        version = str(raw.get("tls", "")).removeprefix("TLSv")
        protocol = self.protocol(subject, "TLS", "tls", version)
        self.edge(subject, protocol)
        subjects.append(protocol)
        # Present and verified paths can differ. Keep both and deduplicate only
        # actual certificates, with trust/path roles in contextual annotations.
        for field in ("presented_chain", "verified_chain"):
            chain = raw.get(field, [])
            refs = []
            for index, certificate in enumerate(chain):
                if not isinstance(certificate, dict):
                    continue
                cert_ref = self.certificate(certificate, record["asset"], f"{subject}:{field}:{index}")
                refs.append(cert_ref)
                role = certificate.get("role", "LEAF" if index == 0 else "CA")
                if field == "verified_chain" and anchor_hash and _fingerprint(certificate.get("sha256")) == anchor_hash:
                    anchor_ref, role = cert_ref, "TRUST_ANCHOR"
                self.related(protocol, "protocolProperties", cert_ref, "certificate")
                self.edge(protocol, cert_ref)
                self.annotate(
                    {"module": "tls", "asset": record["asset"], "kind": "certificate",
                     "source": "observed", "priority": certificate.get("key_priority", "UNKNOWN")},
                    [subject, cert_ref], chain=field, chain_index=index,
                    role=role,
                    chain_verified=field == "verified_chain", signature_parameters=certificate.get("signature_parameters"),
                    signature_priority=certificate.get("signature_priority", "UNKNOWN"),
                    root_self_signature_checked=raw.get("root_self_signature_checked", False),
                )
            if field == "verified_chain":
                for child, issuer in zip(refs, refs[1:]):
                    self.edge(child, issuer)
            subjects.extend(refs)
        for index, probe in enumerate(raw.get("tls_probes", [])):
            if not isinstance(probe, dict):
                continue
            if not probe.get("success"):
                self.annotate({"module": "tls", "asset": record["asset"], "kind": "probe", "source": "observed", **probe}, [subject])
                continue
            probe_version = str(probe.get("version", "")).removeprefix("TLSv")
            probe_protocol = self.protocol(subject, "TLS", "tls", probe_version)
            self.edge(subject, probe_protocol)
            alg_refs = []
            for field, kind in (("group", "kex"), ("peer_signature", "signature")):
                if probe.get(field):
                    alg_ref = self.algorithm(kind, probe[field])
                    alg_refs.append(alg_ref)
                    self.related(probe_protocol, "protocolProperties", alg_ref, "algorithm")
                    self.edge(probe_protocol, alg_ref)
            cipher = probe.get("cipher", "")
            if cipher:
                suite: dict[str, Any] = {"name": cipher}
                suite_algorithms = []
                known_suite = {
                    "TLS_AES_256_GCM_SHA384": (("symmetric", "AES-256-GCM"), ("digest", "SHA-384")),
                    "TLS_AES_128_GCM_SHA256": (("symmetric", "AES-128-GCM"), ("digest", "SHA-256")),
                    "TLS_CHACHA20_POLY1305_SHA256": (("symmetric", "ChaCha20-Poly1305"), ("digest", "SHA-256")),
                }.get(cipher, ())
                for kind, name in known_suite:
                    ref = self.algorithm(kind, name)
                    suite_algorithms.append(ref)
                    self.edge(probe_protocol, ref)
                if suite_algorithms:
                    suite["algorithms"] = suite_algorithms
                if probe.get("group"):
                    suite["tlsGroups"] = [probe["group"]]
                scheme = _tls_signature_scheme(probe.get("peer_signature", ""))
                if scheme:
                    suite["tlsSignatureSchemes"] = [scheme]
                suites = self.components[probe_protocol]["cryptoProperties"]["protocolProperties"].setdefault("cipherSuites", [])
                if suite not in suites:
                    suites.append(suite)
                alg_refs.extend(suite_algorithms)
            self.annotate({"module": "tls", "asset": record["asset"], "kind": "probe", "source": "observed", **probe}, [subject, probe_protocol, *alg_refs], probe_index=index)
            subjects.extend([probe_protocol, *alg_refs])
        assessment = {key: value for key, value in raw.items() if key not in {
            "presented_chain", "verified_chain", "trust_anchor", "tls_probes",
        }}
        context = {"tls_assessment": assessment}
        if anchor_ref:
            context["trust_anchor_ref"] = anchor_ref
        self.annotate(record, subjects, **context)
        return subjects

    def add(self, record: dict, index: int) -> None:
        if record.get("kind") == "coverage" or record.get("status") in {"ERROR", "NOT_ASSESSED", "TCP_UNREACHABLE", "TLS_ERROR"}:
            self.annotate(record, [])
            return
        if record.get("kind") == "discovery" and not record.get("fingerprint"):
            self.annotate(record, [])
            return
        subject = self.subject(record)
        subjects = [subject]
        if isinstance(record.get("tls"), dict):
            self.tls(record, subject)
            return
        elif isinstance(record.get("certificate"), dict):
            reference = self.certificate(record["certificate"], record["asset"], f"{subject}:{record.get('certificate_index', index)}")
            subjects.append(reference)
            self.edge(subject, reference)
        elif record.get("algorithm"):
            kind = record.get("kind", "unknown")
            if kind in {"DS", "RRSIG", "DNSKEY"}:
                kind = "signature"
            reference = self.algorithm(kind, record["algorithm"], record.get("bits"), record.get("curve", ""))
            subjects.append(reference)
            key_hash = _fingerprint(record.get("public_key_sha256") or record.get("key_sha256"))
            if key_hash and (record.get("kind") in {"key", "DNSKEY"}):
                encoding = "JWK/RFC7638-canonical-members" if record.get("public_key_sha256") else "DNSKEY-public-key-field/algorithm-" + str(record.get("algorithm_id", "unknown"))
                reference = self.public_key(
                    record["algorithm"], identity="sha256:" + key_hash,
                    fingerprint=key_hash, encoding=encoding, bits=record.get("bits"),
                    curve=record.get("curve", ""), kind=kind,
                )
                subjects.append(reference)
            source = record.get("source", "observed")
            # provides means implements a specification, not publishes key
            # bytes or declares a configuration. Imported declarations and
            # DNS records remain linked through annotations/native relations.
            relationship = "dependsOn" if source in {"observed", "artifact"} else None
            if source == "advertised" and record.get("module") == "ssh":
                relationship = "provides"
            if record.get("module") in {"ssh", "dnssec", "ipsec"}:
                module = record["module"]
                protocol = self.protocol(subject, "DNSSEC" if module == "dnssec" else module.upper(), "other" if module == "dnssec" else module, "2" if module == "ssh" else "")
                if relationship:
                    self.edge(subject, protocol, relationship)
                self.related(protocol, "protocolProperties", reference, "publicKey" if key_hash else "algorithm")
                if relationship:
                    self.edge(protocol, reference, relationship)
                subjects.append(protocol)
            else:
                if relationship:
                    self.edge(subject, reference, relationship)
        self.annotate(record, subjects)


def build_bom(
    rows: list[dict[str, Any]], *, timestamp: str | None = None,
    scope: dict[str, Any] | None = None, coverage: list[dict] | None = None,
) -> dict[str, Any]:
    """Create a fresh CycloneDX BOM with stable in-document entity identities."""
    created = _date(timestamp) if timestamp else datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
    if created is None:
        raise ValueError("Invalid BOM timestamp; a timezone is required")
    builder = _Builder(created)
    for index, record in enumerate(rows):
        builder.add(record, index)
    for entity in [*builder.components.values(), *builder.services.values()]:
        if "properties" in entity:
            entity["properties"].sort(key=lambda prop: (prop["name"], prop.get("value", "")))
    metadata = {
        "timestamp": created,
        "lifecycles": [{"phase": "discovery"}] if any(row.get("source") in {"observed", "advertised"} for row in rows) else [{"name": "cryptographic-inventory", "description": "Inventory from public artifacts and imported declarations; operational deployment not asserted."}],
        "tools": {"components": [{**builder.tool, "bom-ref": builder.tool_ref}]},
        "properties": [
            _property("policy", POLICY_ID), _property("observation-count", len(rows)),
            _property("scope", scope or {}), _property("coverage", coverage or []),
            _property("assessment-note", "Local priorities, observations and declarations do not establish signature validity, exhaustive coverage or CNSA compliance."),
        ],
    }
    document: dict[str, Any] = {
        "$schema": SCHEMA_URL, "bomFormat": "CycloneDX", "specVersion": SPEC_VERSION,
        "serialNumber": "urn:uuid:" + str(uuid4()), "version": 1,
        "metadata": metadata,
        "components": [builder.components[key] for key in sorted(builder.components)],
        "services": [builder.services[key] for key in sorted(builder.services)],
        "dependencies": [
            {"ref": ref, **{kind: sorted(targets) for kind, targets in sorted(edges.items())}}
            for ref, edges in sorted(builder.edges.items())
        ],
        "compositions": [{"aggregate": "unknown"}],
        "annotations": [builder.annotations[key] for key in sorted(builder.annotations)],
        "externalReferences": [{"type": "documentation", "url": url} for url in [
            "https://cyclonedx.org/docs/1.7/json/", *SOURCES,
        ]],
    }
    check_bom_structure(document)
    return document


def tls_observations(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Adapt raw TLS output without modifying records used by the orchestrator."""
    result = []
    for record in records:
        asset = endpoint(record["ip"], record["port"])
        if record.get("sni"):
            asset += " " + record["sni"]
        result.append({
            "module": "tls", "asset": asset, "kind": "endpoint",
            "algorithm": record.get("tls_group", ""), "priority": record.get("priority", "UNKNOWN"),
            "source": "observed", "detail": record.get("reasons") or record.get("error", ""),
            "status": record["status"], "has_unknown": record.get("has_unknown", False),
            "verification": "chain_only" if record["status"] == "CHAIN_VERIFIED" else "not_verified",
            "tls": record,
        })
    return result


def check_bom_structure(document: dict) -> None:
    """Check local graph invariants even without the optional schema validator."""
    if document.get("bomFormat") != "CycloneDX" or document.get("specVersion") != SPEC_VERSION:
        raise ValueError("Expected a CycloneDX 1.7 BOM")
    definitions: set[str] = set()
    references: list[str] = []

    def visit(value: Any, parent: str = "") -> None:
        if isinstance(value, dict):
            reference = value.get("bom-ref")
            if reference is not None:
                if not isinstance(reference, str) or not reference or reference in definitions:
                    raise ValueError(f"Invalid or duplicate bom-ref: {reference!r}")
                definitions.add(reference)
            for key, child in value.items():
                if key == "ref" and parent in {"dependencies", "relatedCryptographicAssets"}:
                    references.append(child)
                elif key in {"dependsOn", "provides", "subjects", "assemblies"} and isinstance(child, list):
                    references.extend(child)
                elif key == "algorithms" and parent == "cipherSuites":
                    references.extend(child)
                elif key == "dependencies" and parent == "compositions":
                    references.extend(child)
                visit(child, key)
        elif isinstance(value, list):
            for child in value:
                visit(child, parent)

    visit(document)
    for reference in references:
        if not isinstance(reference, str) or reference not in definitions:
            raise ValueError(f"Unresolved local BOM reference: {reference!r}")
