# Third-party notices

## Project licence scope

The MIT licence in [LICENSE](LICENSE) applies to the original project code, documentation,
and examples. It does not replace the licences of third-party material.

## CycloneDX schemas

The following files are unmodified copies from the official
[CycloneDX specification repository, tag 1.7](https://github.com/CycloneDX/specification/tree/1.7):

| Distributed file | Source |
|---|---|
| `schemas/bom-1.7.schema.json` | `schema/bom-1.7.schema.json` |
| `schemas/cryptography-defs.schema.json` | `schema/cryptography-defs.schema.json` |
| `schemas/spdx.schema.json` | `schema/spdx.schema.json` |
| `schemas/jsf-0.82.schema.json` | `schema/jsf-0.82.schema.json` |

They retain their original copyright and attribution notices and the
**Apache License, Version 2.0**, distributed in [schemas/LICENSE](schemas/LICENSE).
Source URLs, acquisition date, and SHA-256 digests are recorded in
[schemas/README.md](schemas/README.md). Those files are not relicensed under MIT.

## Public test material

`examples/public-jwks.example.json` contains the public Ed25519 key from the
first test vector in [RFC 8032, section 7.1](https://www.rfc-editor.org/rfc/rfc8032#section-7.1).
No private key from that vector is included. This is public demonstration
material and is not an operational key. Other example assets and declarations
are synthetic.

## External dependencies

Python, OpenSSL, OpenSSH, `dig`, `nmap`, the defusedxml parser, and optional validation packages are
external dependencies with their own licences. Their implementations are not
vendored in this repository. `requirements-validation.txt` and `requirements-xml.txt` list feature-specific Python packages; installing them does not replace their own licence terms.

Project and standards names identify provenance or interoperability targets.
No endorsement or certification by the named organisations is implied.
