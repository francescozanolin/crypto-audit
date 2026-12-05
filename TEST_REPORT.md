# Verification report for version 3.3.1

Date: 5 December 2026. Scope: hardened XML parsing for SAML metadata and Nmap IKE discovery. The local Python 3.13.15 / OpenSSL 3.6.5 run used defusedxml 0.7.1, jsonschema 4.26.0, and referencing 0.37.0. No production infrastructure was scanned.

| Check | Outcome |
|---|---|
| Locked installation and local suite, Python 3.13.15 | 100 passed, 1 skipped: local OpenSSH server tools unavailable |
| Locked installation and local suite, Python 3.12.13 | 99 passed, 2 skipped: local OpenSSH server tools and Python 3.13 TLS APIs unavailable |
| CLI checks with Python -S and no optional packages | 10 passed |
| Distributed example BOM | Official CycloneDX 1.7 schemas and local references passed |
| Python dependency consistency | pip check passed |

XML regressions cover well-formed documents in supported encodings, the DTD and size boundaries, missing parser dependencies, a generated certificate embedded in SAML metadata, and a simulated Nmap result. No live Nmap discovery was run. The suite was reproduced from a clean environment with `pip install --require-hashes -r requirements.lock` on both Python versions.

## Historical verification report for version 3.3.0

Date: 5 December 2026. Scope: the official English baseline of Crypto Audit & CBOM Scanner 3.3.0 in [francescozanolin/crypto-audit](https://github.com/francescozanolin/crypto-audit), with CycloneDX 1.7 JSON export.

## Documented outcome

The included suite contains **97 tests**. The final run on Python 3.13.5, with the optional validation dependencies installed, passed every test without errors or skips. On Python 3.12.16, 96 tests passed; the single network TLS test requiring the public certificate-chain APIs introduced in Python 3.13 was explicitly skipped.

| Environment or check | Outcome |
|---|---|
| Python 3.13.5, OpenSSL 3.5.9, full validation available | 97 passed, 0 skipped, 0 failed |
| Python 3.12.16, OpenSSL 3.5.9, full validation available | 96 passed, 1 skipped, 0 failed |
| CLI tests under Python 3.13 with `-S`, without optional packages | 10 passed |
| Import of all seven declaration-based modules with `--validate-bom` | 7 observations, exit 0, valid BOM |
| Public JWKS example under Python 3.13 with `-S` | 1 observation, exit 0; generated BOM validated separately |
| Standalone validation of the distributed example BOM | Official schemas and local references passed |

The validation environments use `jsonschema` 4.26.0 with its format-checking extras and `referencing` 0.37.0. Ordinary BOM generation does not import these packages; they are used only when full validation is requested.

Network tests use temporary loopback servers. No production infrastructure was scanned for this verification. Example assets and declarations are synthetic.

## Publication changes

Version 3.3.0 is the initial project baseline on the repository's `main` branch. Project-owned comments, docstrings, identifiers, configuration, examples, runtime messages, and documentation are in English. The command-line entry points are `crypto_audit.py` and `tls_pqc_audit.py`.

The local classification policy is `local-crypto-triage-3.3`. The observations schema identifier is `crypto-audit-observations/3.3`. TLS status values include `REVIEW_REQUIRED` and `PQC_MIGRATION_REQUIRED`, as described in the help.

Original project code and documentation use MIT in the single root `LICENSE` file. Vendored CycloneDX schemas and their Apache 2.0 licence remain unmodified. [AI_DEVELOPMENT.md](AI_DEVELOPMENT.md) discloses AI-assisted implementation, review, testing, and documentation. These activities are not represented as an independent human security audit.

## Reproducing the checks

Use the repository checkout, keeping the six main Python files, `tests/`, `schemas/`, and examples together. Install the optional dependencies into the interpreter used for full validation:

```bash
python3.13 -m pip install -r requirements-validation.txt
```

Run the suite from the repository root:

```bash
python3.13 -m unittest discover -s tests -v
```

Validate the distributed example:

```bash
python3.13 validate_bom.py examples/cbom.example.json
```

The command name must match the installed interpreter. Tests requiring unavailable APIs, external tools, or optional packages report a reasoned skip. A run with skipped tests is not equivalent to the full verification above. All checks for this baseline are local; no CI service or GitHub Actions run is required or claimed.

## Functional coverage

| Test file | Tests | Main checks |
|---|---:|---|
| `tests/test_common.py` | 8 | Classification with missing parameters, aliases and unknown names, subprocess timeouts and limits, non-regular inputs, CSV protection, bounded scheduling |
| `tests/test_cli.py` | 10 | Validation before networking, module selection, no silent evidence loss, existing directories, exit codes, coverage and interruptions |
| `tests/test_modules.py` | 23 | SSH/DNSSEC/IKE parsers, real local OpenSSH, laboratory PKI and CMS, JWKS, SAML, malformed JSON/XML and rejection of private material |
| `tests/test_tls.py` | 11 | Real local chains, CA not sent by the server, missing trust, signer parameters, SPKI digest, certificate serial, cache isolation, errors and both CLI BOMs |
| `tests/test_bom.py` | 21 | CycloneDX semantics, identity, deduplication, relationships, provenance, algorithms, TLS context and official schema |
| `tests/test_bom_validation.py` | 14 | Official schemas and subschemas, formats, references, duplicates, CLI errors and absence of remote schema retrieval |
| `tests/test_bom_cli.py` | 10 | Validation option for both CLIs, preflight failure, retained technical data and prevention of non-conforming BOM publication |

### CycloneDX representation

Tests distinguish the full DER certificate digest from the DER/SPKI digest of its public key. Certificates with the same display name or key size are not merged automatically, while an identical SPKI can be shared by different certificates. A missing key digest does not produce an invented fingerprint.

DNSKEY material retains the algorithm identifier in its representation identity; JWK digests remain distinct from SPKI digests. An `id-ecPublicKey` label alone is not interpreted as evidence of ECDSA use. An RSA key size is not exported as a classical security level.

The suite covers supported curve normalization, a matrix of classical, post-quantum and hybrid algorithm names, native enumerations, and references between components. Unknown algorithms keep their names with primitive `unknown`. A P1 assessment does not automatically produce a vulnerability, CVE, or CVSS score.

Advertised SSH capabilities use `provides`. Imported declarations and DNSSEC records do not automatically become operational dependencies. Failed TLS probes do not create negotiated algorithms; a generic label such as `RSA-PSS` is not promoted to an exact TLS signature scheme.

Trust-anchor roles and the state of hostname, revocation and self-signature checks remain contextual. Collection errors do not create fictitious assets. Completeness remains `unknown` even when collection finishes without errors.

### Real laboratory protocols and artifacts

**TLS.** A temporary OpenSSL server presents a P-256 certificate signed by an RSA-2048 CA. The server does not send the CA. With the laboratory trust store, the scanner reconstructs the chain; without that CA, it retains an observed TLS session and reports that no verified anchor is available. The test runs both the standalone TLS engine and the orchestrator. With validation enabled, four BOMs are checked: trusted session, untrusted session, consolidated inventory and TLS subset. All pass the official schemas and reference checks.

**SPKI.** The key digest returned by the parser is compared with DER produced independently by `openssl pkey -pubin`. The certificate serial number is also checked.

**SSH.** A temporary OpenSSH server on a local port provides KEXINIT without authentication. Algorithms retain their `advertised` provenance. Other tests use malformed messages and a closed TCP port.

**PKI, CMS and SAML.** Tests generate temporary certificates and CMS containers with OpenSSL. Signature algorithms, signer digests and embedded certificates remain distinct. SAML metadata includes UTF-16 XML with an embedded public certificate. Parsing is not presented as cryptographic signature verification.

### Validation and error handling

Negative checks cover an incorrect version, unexpected fields, invalid cryptographic enumerations, malformed dates or endpoints, duplicate or unresolved references, cryptographic references to incompatible entities, duplicate JSON fields and non-finite numbers.

The validator loads distributed schemas and does not fetch document-supplied URLs. With `--validate-bom`, missing dependencies stop the command before collection. A BOM that fails validation is not written; technical reports already produced remain available, with the export error recorded in the summary or TLS policy report.

## Static, language and documentation checks

The release review checks the syntax of the six main Python files, syntactically detectable unused imports, example JSON, relative documentation links, Markdown fences, and documented CLI options. Project-owned comments, identifiers and built-in messages use English. Protocol labels, standard algorithm names, and third-party notices retain their required spelling.

The original CycloneDX schemas are included with licence and provenance hashes. `SHA256SUMS` records the distributed repository files and does not hash itself. Git metadata, caches, virtual environments, and local scan outputs are excluded. The publication check verifies that local prepared content matches the committed Git tree and that the remote branch points to the published commit.

These checks are not a certification, a measured coverage percentage, or a guarantee that every CycloneDX consumer supports the CBOM features used here.

## Verification limits

`dig` and `nmap` are unavailable in the test environment. DNSSEC and IKE adapters are tested with reference responses, errors and simulated processes. Real DNSSEC queries and IKE discovery on VPN devices remain **to be verified** in the deployment environment.

Import into the intended BOM consumer, Windows and macOS, real IPv6 networks, load balancers, HSMs, complete post-quantum PKI deployments, and proprietary firmware remain **to be verified**. Large-subnet performance and sustained workloads have not been benchmarked.

CycloneDX validation checks representation, formats and references. It does not verify the truth of declarations, software signatures, DNSSEC trust chains, or overall CNSA/PQC compliance. [HELP.md](HELP.md) and [CYCLONEDX_MAPPING.md](CYCLONEDX_MAPPING.md) explain these boundaries.

## Evidence sources

Numerical results come from local execution of the included tests and examples. Mapping decisions are documented in [CYCLONEDX_MAPPING.md](CYCLONEDX_MAPPING.md); primary technical sources and schema provenance appear in [README.md](README.md) and [schemas/README.md](schemas/README.md). Local priorities remain project policy rather than an assessment issued by the referenced standards bodies.
