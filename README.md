# Crypto Audit & CBOM Scanner 3.3

**Inventory cryptographic dependencies for post-quantum migration planning, with CycloneDX 1.7 export.** Release 3.3.1, 5 December 2026.

The tool collects evidence from network services, certificates and other local files, assigns an operational priority, and produces a Cryptography Bill of Materials (CBOM) in CycloneDX 1.7 JSON, alongside technical JSON and CSV reports. It can identify, for example, TLS services that depend on a CA with a P-256 key, classical algorithms still advertised by SSH, DNSSEC keys, and CMS signatures used to distribute software or firmware.

The inventory connects individual observations to the service or artifact examined. A post-quantum key exchange does not imply that the entire service has completed its migration: authentication, certificate signatures and other dependencies are assessed separately.

The `cbom.json` inventory uses the CycloneDX model. The standalone TLS engine also produces a CBOM for its own scope. Execution summaries, technical observations and configuration reports retain the JSON formats appropriate to their purpose.

Complete command-line instructions are in [HELP.md](HELP.md); the relationship between collected evidence and CycloneDX elements is documented in [CYCLONEDX_MAPPING.md](CYCLONEDX_MAPPING.md).

## Official source and language

The canonical project is [francescozanolin/crypto-audit](https://github.com/francescozanolin/crypto-audit), with `main` as the official source for subsequent work. Release 3.3.0 is the project's initial baseline.

Maintained source comments, identifiers, command-line messages, configuration examples and project documentation are in English. Output formats and TLS status values are documented below and in the guide.

## Actual coverage

| Module | Evidence collected | Main limitation |
|---|---|---|
| `tls` | Presented X.509 chain, verified chain where available, keys, signatures and observed TLS groups | No revocation or DNS hostname verification; ports and SNI names must be supplied |
| `ssh` | KEX, host signature, cipher and MAC lists from SSH2 KEXINIT | Advertised algorithms; no login or host key size measurement |
| `ipsec` | Optional IKE discovery on UDP 500 and imported proposals | Discovery does not enumerate every IKEv2 proposal or prove acceptance |
| `dnssec` | DNSKEY, DS and RRSIG records for the requested names | No independent DNSSEC trust-chain validation |
| `pki` | PEM or DER certificates and exported declarations | Local certificates are inspected without establishing trust |
| `software` | CMS signer algorithms and exported declarations | Signatures are not cryptographically verified |
| `firmware` | Supplied certificates and CMS containers; imported signature information | No universal extraction from proprietary images |
| `network` | Cryptographic configurations exported as JSON | No direct SNMP or administrative queries |
| `auth` | Public JWKS keys, SAML certificates and imported configurations | No token validation or SAML, Kerberos or RADIUS authentication |
| `wifi` | Exported evidence, such as an EAP certificate's public key algorithm | No radio scanning or controller access |

Use `tls` or `ssh` to examine a device's HTTPS or SSH management interface, including firewalls, switches and controllers. The `network` class collects additional information obtained from exported configurations.

## Requirements

Collection and BOM generation generally use the Python standard library. The `--saml` and `--ike-discovery` XML paths require the hardened parser in `requirements-xml.txt`; other paths do not require it. Install it in the Python environment that runs the scanner:

```bash
python3.13 -m pip install -r requirements-xml.txt
```

Python 3.12 or later is sufficient for non-TLS modules; TLS requires Python 3.13 or later for the public certificate-chain APIs. Choose Python 3.13 or later to use every module.

Full validation against the official JSON schemas is optional and requires the packages in `requirements-validation.txt`. CycloneDX schemas and their subschemas are included in `schemas/`: validation works offline and does not download schemas during the audit.

OpenSSL must be available in `PATH` to inspect certificates, CMS and TLS. Post-quantum group probes require a build that supports the relevant groups, normally OpenSSL 3.5 or later. The OpenSSL library linked to Python can differ from the version used by the `openssl` command.

| External program | Required for |
|---|---|
| `openssl` | TLS, PKI certificates, CMS and certificates in SAML metadata |
| `dig` | The `dnssec` module |
| `nmap`, with the `ike-version` script available | Only when `--ike-discovery` is requested |

UDP IKE discovery may require additional Nmap privileges. Other modules do not require administrative privileges. The package does not install programs or change the configuration of examined systems.

The repository root also includes `requirements.lock`, which pins all direct and transitive Python dependencies and their distribution hashes. Use it for a reproducible installation of both optional feature groups; it is not required for standard-library-only usage.

```bash
python3.13 -m pip install --require-hashes -r requirements.lock
```

## Quick start

Obtain the official source:

```bash
git clone https://github.com/francescozanolin/crypto-audit.git
```

```bash
cd crypto-audit
```

Keep the distributed Python files and directories together. The `192.0.2.0/24` addresses and `example.invalid` names in the documentation are examples: replace them with authorized assets before scanning.

Check the Python interpreter that will run the tool:

```bash
python3 --version
```

Display command-line help:

```bash
python3 crypto_audit.py --help
```

Scan TLS and SSH on the configured ports only:

```bash
python3 crypto_audit.py --subnet 192.0.2.0/24 --modules tls,ssh --tls-ports 443,8443 --ssh-ports 22 --out audit-network
```

Try a fully offline import using the fictional declarations included in the repository:

```bash
python3 crypto_audit.py --modules ipsec,pki,software,firmware,network,auth,wifi --evidence examples/evidence.example.json --out audit-example
```

This last command exercises importing and reporting. Its results describe only the example, not your infrastructure. Each run requires a new output directory.

To validate the generated BOM against the official schemas, first install the optional dependencies in your chosen Python environment:

```bash
python3 -m pip install -r requirements-validation.txt
```

Then run the local validator:

```bash
python3 validate_bom.py audit-example/cbom.json
```

The `--validate-bom` option requests the same validation during report generation. Schema validity does not establish the validity of signatures or the post-quantum compliance of the assets described.

## Interpreting results

Priorities come from the local classification policy identified in the reports. NSA and NIST references inform inventory and migration planning; these references do not make the priorities official classifications or compliance statements. The policy identifier is `local-crypto-triage-3.3`.

| Value | Operational meaning |
|---|---|
| `P1` | Prioritize replacement according to local thresholds and rules; this also includes obsolete primitives |
| `P2` | Classical cryptographic dependency to include in the migration plan |
| `P3` | Post-quantum/hybrid algorithm or profile requiring further assessment in its use context |
| `P4` | Individual primitive recognized as a target of the selected policy |
| `UNKNOWN` | Insufficient evidence, missing parameter, unrecognized algorithm or analysis not performed |

`P1` does not prove that an algorithm has been broken. `P4` does not certify a service, product or PKI. A signature identified as RSA without the key size cannot be assessed against a key-size threshold: the missing information still needs verification. Likewise, SHA-256 alone does not demonstrate that a signature uses a P-256 key.

The observations' `source` field distinguishes `observed` (observed connection), `advertised` (protocol-advertised information), `artifact` (data extracted from a file), and `declared` (imported information). In the BOM, these values are retained through properties with the `crypto-audit:` prefix. Evidence provenance remains separate from priority. An algorithm classified as `P4` from an imported declaration still requires confirmation on the installed system.

## Generated files

| File | Contents |
|---|---|
| `cbom.json` | CycloneDX 1.7 inventory for the full selected scope, including cryptographic assets, services and references |
| `observations.json` | Complete technical observations in the program's internal format |
| `inventory.csv` | Tabular view of all observations |
| `priority_p1.csv` | Evidence classified as `P1` |
| `migration_p2.csv` | Evidence classified as `P2` |
| `review.csv` | Evidence requiring further assessment |
| `coverage.csv` | Coverage and conditions that prevent or limit analysis |
| `summary.json` | Operational execution summary, not a BOM |
| `tls/cbom.json` | CycloneDX 1.7 inventory for the TLS subset |
| `tls/inventory.json` | Technical TLS data also used to build the combined report |
| `tls/policy.json` | Policy, environment, TLS parameters and the associated BOM export status |
| `tls/certs/` | Acquired public certificates in PEM format |

The CycloneDX document uses `bomFormat: "CycloneDX"` and `specVersion: "1.7"`. Cryptographic components have type `cryptographic-asset` and the standard's native properties. `bom-ref` identifiers connect the represented entities, while audit metadata remains distinguishable from native cryptographic properties.

CSV files use `;` as the separator and UTF-8 with a BOM to support spreadsheet import. Here, BOM means byte order mark, not Bill of Materials. Text cells that could be interpreted as formulas are neutralized.

An `UNKNOWN` result, an unreachable port or a module without input does not mean a check passed. Examine coverage, evidence provenance and technical detail before assigning remediation work.

### Reading the output formats

Read `observations.json["observations"]` for the complete technical observation list, whose internal schema identifier is `crypto-audit-observations/3.3`. CycloneDX consumers use `components`, `services`, `dependencies` and the BOM's other standard fields. The input supplied to `--evidence` follows the declarative schema documented in the guide; importing CycloneDX BOMs is not implemented.

TLS status `REVIEW_REQUIRED` identifies root status that needs review. `PQC_MIGRATION_REQUIRED` identifies a relevant classical dependency for migration under the local policy. Use these values when filtering TLS results, and read their evidence and coverage alongside the priority codes.

## Code organization and verification

| Component | Responsibility |
|---|---|
| `crypto_audit.py` | CLI validation, module execution and combined reports |
| `audit_common.py` | Shared classification, limits, external processes and utilities |
| `audit_modules.py` | Collection and parsing of non-TLS evidence |
| `tls_pqc_audit.py` | TLS engine and certificate inspection |
| `audit_bom.py` | Transformation of evidence into the CycloneDX 1.7 model |
| `validate_bom.py` | Local BOM validation against official schemas and internal references |
| `schemas/` | Official schemas with provenance and license information |
| `tests/` | Locally executable regression tests |
| `examples/` | Fictional and public inputs, plus an example BOM for inspection and validation |

Responsibilities are separated without introducing frameworks, databases or dynamic extension mechanisms. Checks cover malformed inputs, protocol parsers, operational limits and classification when parameters are missing. Install the XML and optional schema-validation dependencies for the complete suite, then run the tests locally:

```bash
python3 -m unittest discover -s tests -v
```

Laboratory checks do not replace acceptance testing against your devices and signature formats. [TEST_REPORT.md](TEST_REPORT.md) records the tests actually run and the dependencies available. Validation is local; this project does not depend on CI or GitHub Actions.

## Operational use

Use the scanner only on authorized subnets and assets. It opens connections and sends protocol requests that may appear in network logs; `--probe-groups` and `--ike-discovery` increase the request count. For an initial run, use a small address range and known ports.

Provide public certificates, public metadata or exports that have already been stripped of secrets. Passwords, private keys, PSKs, tokens and complete configuration files are not required inputs. Reports may contain internal names, addresses and infrastructure details and should be handled as confidential technical inventory.

## License, warranty and liability

The original project code and documentation are released under the **MIT License**, available in [LICENSE](LICENSE). Use, modification and redistribution, including commercial use, are permitted subject to retaining the required copyright and license notices.

The software is provided **as is**, without warranties. No guarantee is made about its quality, correctness, security, completeness, fitness for a particular purpose, or the accuracy of its findings. The license excludes liability of the authors and copyright holders for use of the software to the extent permitted by applicable law. Operators must assess suitability and validate results for their own environment. The license text governs; this paragraph is an explanation, not an additional license condition.

Bundled third-party files retain their original terms. In particular, the unmodified CycloneDX schemas remain under Apache License 2.0. See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) and [schemas/LICENSE](schemas/LICENSE).

## AI-assisted development

OpenAI ChatGPT was used under the project owner's direction for design, implementation, refactoring, translation, tests and documentation. This assistance is disclosed in [AI_DEVELOPMENT.md](AI_DEVELOPMENT.md). Recorded test results describe executed checks and do not constitute an independent human security audit or a guarantee of software quality. Contributor instructions are in [AGENTS.md](AGENTS.md).

## Sources and scope of claims

Documented functionality is based on the delivered code. Classification and priorities are project-specific operational decisions. The primary technical references consulted on 5 December 2026 are:

- [Python: the ssl module and X.509 chain APIs](https://docs.python.org/3.13/library/ssl.html).
- [CycloneDX: specification overview](https://cyclonedx.org/specification/overview/), [JSON 1.7 reference](https://cyclonedx.org/docs/1.7/json/) and [CBOM](https://cyclonedx.org/capabilities/cbom/).
- [OpenSSL: s_client](https://docs.openssl.org/3.5/man1/openssl-s_client/) and [CMS](https://docs.openssl.org/3.5/man1/openssl-cms/).
- [OpenSSH: post-quantum cryptography](https://www.openssh.org/pq.html).
- [IANA: DNSSEC algorithm numbers](https://www.iana.org/assignments/dns-sec-alg-numbers).
- [Nmap: the ike-version script](https://nmap.org/nsedoc/scripts/ike-version.html).
- [RFC 7517: JSON Web Key](https://www.rfc-editor.org/rfc/rfc7517).
- [NSA: post-quantum transition announcement of 2 December 2026](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/).

Evaluate the cited recommendations in the organization's own context. The program does not automatically monitor advisory updates, regulatory deadlines or vendor claims.
