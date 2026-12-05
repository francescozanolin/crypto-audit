# Evidence-to-CycloneDX mapping

Crypto Audit & CBOM Scanner 3.3.0. Target specification: **CycloneDX 1.7 JSON**. Reviewed on 5 December 2026.

## 1. Purpose and scope

The exporter builds a cryptographic inventory using the CycloneDX model, including `cryptographic-asset` components, services, references and relationships. The transformation covers data intended for inventory interchange. It does not change the nature of the evidence: advertised algorithms remain advertised, imported declarations remain declarations, and unverified signatures remain unverified.

`cbom.json` represents the full scope selected in the orchestrator. When the TLS module runs, `tls/cbom.json` contains the TLS subset. The standalone TLS engine writes its own `cbom.json` directly into the directory selected with `--out`.

Complete technical data is also retained in `observations.json` and, for TLS, `tls/inventory.json`. This separation supports CycloneDX consumers while preserving the audit trail, including errors and protocol details.

## 2. Document structure

| Element | Use |
|---|---|
| `bomFormat` | Fixed value `CycloneDX` |
| `specVersion` | Fixed value `1.7` |
| `serialNumber` | BOM document identifier, separate from entity identifiers |
| `version` | Initial value `1` for each generated document; not the program or policy version |
| `metadata.timestamp` | Document creation time |
| `metadata.tools.components` | Identification of the tool producing the inventory |
| `metadata.lifecycles` | `discovery` when network observations or offers are present; local `cryptographic-inventory` lifecycle for artifacts and declarations only |
| `components` | Entities represented in the model, including cryptographic assets |
| `services` | Services identified within the observed scope |
| `dependencies` | Relationships supported by collected evidence, with internal references |
| `annotations` | Observation context associated with relevant elements |
| `properties` | Additional information with `crypto-audit:` qualified names |
| `compositions` | Completeness recorded as `unknown`, without asserting an exhaustive inventory |

Cryptographic components use `type: "cryptographic-asset"`. Their class is identified by `cryptoProperties.assetType` using the schema's enumerated values. Unsupported fields are not added to `cryptoProperties`; audit-specific context uses the extension properties provided by CycloneDX.

A context entity connects cryptography to the object examined:

| Evidence context | Representation |
|---|---|
| TLS, SSH and IPsec | `services`, with endpoints when actually available |
| Observed or declared authentication context | `services` |
| Local files, including certificates, CMS and JWKS | `file` component, because the source is `artifact` |
| Declared software | `application` component |
| Declared firmware | `firmware` component |
| Declared network and Wi-Fi devices | `device` component |
| DNSSEC and other declarative contexts | `data` component |

A declared context entity does not certify that the product was reached over the network. Its name, provenance and other audit attributes preserve this distinction.

## 3. Identifiers, deduplication and references

Every referenceable entity has a `bom-ref`. Entity identifiers are deterministic UUIDs derived from identity, allowing the same entity to be recognized when that identity recurs. `serialNumber` is a new UUID for every document and must not be used as a certificate or service key. For algorithms, identity includes kind, reported name, size and curve; normalizing a native field does not automatically merge every naming variant.

Deduplication preserves observation contexts. If the same certificate appears in multiple chains or at multiple endpoints, its component can be shared while links, occurrences and annotations preserve the differences. Identical observations may share an annotation. The original observation list remains in `observations.json`. Similarly, an algorithm name shared by several services does not demonstrate that they share a public key.

A local reference must resolve to an element in the document. The validator checks duplicate identifiers and undefined local references. For cryptographic references, it also verifies that the target is a cryptographic asset. External BOM-Links permitted by the standard are not fetched by the validator; resolving them requires the external documents.

## 4. Cryptographic assets

### Algorithms

Algorithms are modeled as assets of type `algorithm`. Observed or declared names remain recognizable. Native properties, including primitive, family and curve, are populated only when the exporter has a supported and sufficiently precise mapping.

Allowed families and curves come from the schema and the cryptographic registry distributed with CycloneDX. Arbitrary strings are not inserted into enumerated fields to avoid missing values. An unknown name can remain in the inventory without being assigned unsupported cryptographic characteristics.

Key sizes are not security levels. For example, a 2048-bit RSA modulus must not be represented as `classicalSecurityLevel: 2048`; estimated primitive strength is a different concept. The exporter does not invent a NIST level or security strength to translate P1-P4 priorities automatically.

### X.509 certificates

An identified certificate is represented as an asset of type `certificate`. Subject, issuer, validity period and other native properties are used when available in the analyzed evidence. Cryptographic associations use the references provided by version 1.7.

The SHA-256 hash of the complete DER certificate is stored in `component.hashes`, with `crypto-audit:certificate:hash-encoding` set to `DER-full-certificate`. It is not reinterpreted as `certificateProperties.fingerprint`: the schema defines specific semantics for that field, excluding the signature value. Reusing the complete DER digest there would produce a syntactically plausible but semantically incorrect document.

An `issuerName` value does not establish a trust relationship with another component having the same name. Signer identification must come from available evidence, such as a path verified by the TLS module. A CA declared in a local file does not automatically become a trust anchor.

### Public keys

An asset of type `related-crypto-material` with subtype `public-key` represents a public key found in the examined material. For certificates, the SHA-256 digest of the public DER/SPKI representation identifies the key separately from the certificate. If a certificate contains a recognized key but no such digest is available, identity remains scoped to that certificate and cannot deduplicate keys across different certificates.

For JWK metadata, identity derives from canonical public members under RFC 7638. For DNSKEY, it combines the hash of the public-key field with the representation `DNSKEY-public-key-field/algorithm-N`, where `N` is the numeric algorithm identifier. Identical bytes interpreted under different algorithms are therefore not merged into one component. The `format` field distinguishes representations: a JWK digest is not presented as a DER/SPKI digest. Different representations of the same key are not automatically merged.

The text `RSA`, `ECDSA` or `P-256` alone does not identify a concrete key. A declaration containing only an algorithm and size remains a declaration and does not create cryptographic material that the scanner has not acquired. Export requires no private keys, PSKs or passwords.

### Protocols

Assets of type `protocol` describe protocols for which sufficient evidence exists. An observed TLS connection is not automatically renamed HTTPS because the scanner does not verify the application protocol. IKE discovery does not demonstrate that an IPsec tunnel was established or that all advertised transforms are accepted.

Protocol versions and algorithm associations retain their collection context. A missing field does not establish that the examined system lacks support for a protocol or algorithm.

## 5. Relationships and operational meaning

Read BOM relationships together with evidence provenance. A relationship supported by an observed negotiation has a different meaning from a server's list of advertised algorithm options.

SSH offers do not automatically become negotiated operational dependencies through `dependsOn`. The exporter uses `provides` for these advertised capabilities, from service to protocol and from protocol to algorithms, while annotations preserve the nature of the evidence.

Imported declarations and DNSSEC records do not create an inferred operational dependency or a `provides` relationship solely because they are declared or advertised. Associations remain in annotation `subjects` and, where applicable, native cryptographic links. Observed associations and artifact-derived associations with a documented dependency use `dependsOn`. Native links among protocols, certificates, algorithms and keys use `relatedCryptographicAssets`, with a relationship type and reference.

For TLS, certificate indices and roles in presented or verified chains remain in annotations. Certificate-to-issuer dependencies are created for the verified path. Successful TLS probes retain versions, groups and signature information; recognized suites are also represented in `protocolProperties.cipherSuites`. Unsuccessful probes remain annotated and do not create negotiated cryptographic dependencies.

The endpoint annotation includes `tls_assessment`, retaining assessments and verification limits, including `root_priority`, `root_status`, `hostname_verified`, `revocation_checked` and `root_self_signature_checked` where available. `trust_anchor_ref` identifies the anchor in the verified path using its certificate digest. The `TRUST_ANCHOR` role stays contextual: it is not indiscriminately assigned to every occurrence of the shared component, and does not imply a separate verification of its self-signature.

`tlsSignatureSchemes` is populated only for precise scheme names supported by the mapping. A generic OpenSSL value such as `RSA-PSS` remains available as an algorithm and in annotations, without inferring a complete digest or TLS scheme. Original probe priorities remain contextual and are not recalculated during export.

Relationships do not attest authenticity, trust paths, signature verification or PQC compliance when the collection module has not performed those checks. Expressing a standardized relationship does not add cryptographic verification.

## 6. Provenance, priorities and annotations

| Audit property | Meaning |
|---|---|
| `crypto-audit:module` | Module producing the evidence |
| `crypto-audit:asset` | Identifier of the examined asset or context |
| `crypto-audit:kind` | Function or class of the observation |
| `crypto-audit:source` | `observed`, `advertised`, `artifact` or `declared` |
| `crypto-audit:priority` | Local P1-P4 priority or `UNKNOWN` |
| `crypto-audit:status` | Collection or analysis status |
| `crypto-audit:verification` | Type or limitation of the reported verification |

These are local extensions placed in the standard's extensible fields. Their values are strings, as required by CycloneDX. They are not new official enumerations and must not be interpreted as assessments issued by CycloneDX, NSA or NIST.

Placement depends on the object: module, asset, source and priority are normally properties of the context entity, while kind and reported parameters are algorithm properties. Priority is not recalculated as a global attribute of a shared algorithm: it remains associated with original observations and their annotation context. Owner, product, criticality and declared version are retained where present. `metadata` properties include local policy, observation count, scope and coverage. Structured objects are serialized as JSON strings in their property values.

Annotations preserve the context needed to distinguish observations. `subjects` identifies the entities concerned; `text` contains a serialized JSON object with observation fields, without duplicating the nested technical blocks `tls`, `certificate` and `rdata`. Those blocks remain in technical reports. Observations without an identified asset, such as collection failures, are associated with the tool component.

For a shared component, context specific to an endpoint or probe must be reconstructed from annotations and technical observations instead of assigning every result to every occurrence. Multiple values for the same property, such as two statuses observed in different probes, must not be flattened into one name-value pair without preserving this context.

A P1 priority does not automatically create a `vulnerabilities` entry, CVE identifier, CVSS severity or VEX status. The local migration policy is not documented proof of a product vulnerability.

## 7. Errors, missing data and coverage

Connection failures, modules without input and unknown algorithms remain explicit audit conditions. They are not converted into invented components or evidence that cryptography is absent. Operational reports and annotations retain the information needed to identify these cases.

BOM composition is `unknown` because the scanner has not established complete dependency coverage. Exit code 0 means the program completed its requested collection operations; it does not justify setting `aggregate: "complete"` for the organization's entire inventory.

## 8. Operational files and input formats

`observations.json`, `summary.json`, `tls/inventory.json` and `tls/policy.json` serve traceability, execution-summary or configuration purposes. They retain their own technical structures and are not labeled or distributed as alternative CycloneDX BOMs. The current internal observation schema identifier is `crypto-audit-observations/3.3`.

The `bom` blocks in `summary.json` and `tls/policy.json` record the format, specification version, expected filename and `schema_validation` status. After writing, they include `serial_number`; a handled export failure is described in `export_error`. This metadata connects the operational report to its produced document without making the report another inventory.

`--evidence` accepts normalized declarations, and `--jwks` accepts public JSON Web Key Sets. Neither input accepts a CycloneDX BOM.

## 9. Validation and interoperability

`validate_bom.py` applies the official CycloneDX 1.7 schema and bundled subschemas without fetching remote URLs from the document. Full checks require the optional packages in `requirements-validation.txt`. Supported internal references are also checked in addition to JSON Schema constraints.

Successful validation does not verify signatures, authenticate the inventory or guarantee that every consumer supports all version 1.7 CBOM capabilities. A system accepting only 1.6 requires appropriate support or transformation; manually changing `specVersion` does not convert the document.

The supported inventory output is CycloneDX 1.7 JSON. XML export, BOM import and an inventory revision database are outside the implemented scope.

## 10. Sources and implementation decisions

Field names, classes and model constraints come from the [official CycloneDX 1.7 JSON schema](https://github.com/CycloneDX/specification/blob/1.7/schema/bom-1.7.schema.json), its [JSON reference](https://cyclonedx.org/docs/1.7/json/) and [CBOM documentation](https://cyclonedx.org/capabilities/cbom/). The original schemas, their license and provenance are included in the repository.

Choosing which evidence belongs to each entity, using the `crypto-audit:` prefix and assigning local priorities are project implementation decisions. Test results are in [TEST_REPORT.md](TEST_REPORT.md); operator instructions are in [HELP.md](HELP.md). AI assistance in developing the mapping and its tests is disclosed in [AI_DEVELOPMENT.md](AI_DEVELOPMENT.md).
