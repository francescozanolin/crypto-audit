# Official CycloneDX 1.7 schemas

These files are **unmodified** copies from the official [CycloneDX/specification repository, tag `1.7`](https://github.com/CycloneDX/specification/tree/1.7/schema), retrieved on 5 December 2026. The specification uses JSON Schema Draft 7.

The upstream Apache License 2.0 is preserved in [LICENSE](LICENSE). Copyright comments in the schemas are retained. The project's MIT License does not replace these third-party terms; see [THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md).

| File | SHA-256 | Source |
|---|---|---|
| `bom-1.7.schema.json` | `df472ef4aaf593904c479293723a1a5c191d6672715c93b3c0b5c318f3914221` | [Original](https://raw.githubusercontent.com/CycloneDX/specification/1.7/schema/bom-1.7.schema.json) |
| `cryptography-defs.schema.json` | `018ea7f78b5208ec647cfd10f669cc9c26aba6aceb79c4da7f9c0ef4c99b60de` | [Original](https://raw.githubusercontent.com/CycloneDX/specification/1.7/schema/cryptography-defs.schema.json) |
| `spdx.schema.json` | `54a6288292bc6c90b0d3952f5f939f17436fa76704ffe68a46e5b78539c7cc1b` | [Original](https://raw.githubusercontent.com/CycloneDX/specification/1.7/schema/spdx.schema.json) |
| `jsf-0.82.schema.json` | `8bae002c25e723db7ee1f26afde680ae1a2b1a8f6b4b4b0fd65dc3becb090aae` | [Original](https://raw.githubusercontent.com/CycloneDX/specification/1.7/schema/jsf-0.82.schema.json) |
| `LICENSE` | `6c29f22a4a7385285c6f579ec9f33c5e989f00739d6b257243a0b082ec9447ae` | [Original](https://raw.githubusercontent.com/CycloneDX/specification/1.7/LICENSE) |

The validator loads the four local schemas and resolves their references through a closed registry. It does not download schemas or interpret a document's `$schema` value as permission to access a URL. This distribution does not validate a `specVersion` other than `1.7`.

Full validation requires the optional packages in `requirements-validation.txt`, including `jsonschema`'s `format` extensions. In addition to schema structure, checks cover unique `bom-ref` identifiers and local references in dependencies, cryptographic relationships, compositions and annotations. External BOM-Links are neither fetched nor resolved.

A successful result concerns the document representation. It does not establish cryptographic signature validity, inventory completeness or CNSA/PQC compliance of the described system.
