# Changelog

## 3.3.1, 5 December 2026

- Harden SAML and Nmap IKE XML parsing with defusedxml. Enforce an 8 MiB input limit and reject DTDs, entity declarations, and external references. XML features report an error if their parser dependency is missing.

- Add a root `requirements.lock` with pinned direct and transitive Python dependencies and distribution hashes for reproducible installs and dependency scanning.

## 3.3.0, initial release, 5 December 2026

### Official source and language

Release 3.3.0 is the initial project baseline. The canonical source is [francescozanolin/crypto-audit](https://github.com/francescozanolin/crypto-audit), branch `main`. Maintained code comments, identifiers, command-line messages, configuration examples and documentation are in English.

The main entry point is `crypto_audit.py`; the standalone TLS entry point is `tls_pqc_audit.py`. Shared utilities, non-TLS collection, CycloneDX export and validation have separate modules, without application frameworks or persistent services.

### Cryptographic inventory and classification

The release covers ten modules: TLS, SSH, IPsec, DNSSEC, internal PKI, software signatures, firmware, network devices, authentication and Wi-Fi. Each module documents its supported collection methods and limits. Network observations, analyzed artifacts and imported declarations retain distinct provenance; unsupported or missing information does not produce a favorable assessment.

The local classification policy is `local-crypto-triage-3.3`. It distinguishes cryptographic function, available parameters and evidence context. Priority codes are P1, P2, P3, P4 and UNKNOWN. TLS status values include `REVIEW_REQUIRED` and `PQC_MIGRATION_REQUIRED`. These classifications support migration planning and do not establish current exploitability, cryptographic verification or external compliance.

Collection includes explicit input validation, file and response size limits, bounded concurrency, subprocess controls and operational error reporting. Coverage reports distinguish completed scans, skipped modules and incomplete evidence. No module changes remote configurations or authenticates to administrative interfaces.

### CycloneDX and technical output

`cbom.json` contains the combined CycloneDX 1.7 JSON inventory. The TLS engine also produces a `cbom.json`, placed in `tls/` when invoked through the orchestrator. Native cryptographic assets, services and references describe collected dependencies; local priorities and evidence provenance use `crypto-audit:` properties and annotations.

`observations.json` contains technical observations under the internal schema identifier `crypto-audit-observations/3.3`. Operational and diagnostic output includes `summary.json`, `tls/inventory.json`, `tls/policy.json`, coverage reports and CSV selections. The `bom` blocks in the summary and TLS policy record validation status, document identifiers and handled export failures. Inputs to `--evidence` are declarations; inputs to `--jwks` are public JSON Web Key Sets.

Generation uses the Python standard library. Optional full validation through `--validate-bom` or `validate_bom.py` uses bundled official CycloneDX 1.7 schemas and checks supported internal references offline. Structural validation does not authenticate evidence or verify cryptographic signatures. BOM import and XML export are outside the implemented scope.

### Documentation and verification

[README.md](README.md) describes requirements, module coverage, quick start, reports and priorities. [HELP.md](HELP.md) provides options, explanations and examples for all ten modules, input formats, exit codes, troubleshooting and output consumption. [CYCLONEDX_MAPPING.md](CYCLONEDX_MAPPING.md) describes the mapping from observations to the standard model.

The examples include declarations for each importable module, a combined declaration file, public demonstration JWKS material, an SNI CSV and a CycloneDX document. Example assets and declarations are fictional and contain no secrets.

Local regression tests cover parsing, malformed inputs, classification, operational limits, report generation and available integration paths. Actual results and dependencies are recorded in [TEST_REPORT.md](TEST_REPORT.md). Development and verification do not depend on CI or GitHub Actions. Laboratory checks do not replace acceptance testing against the intended devices and artifact formats.

### Licensing and AI disclosure

Original project code and documentation use the MIT License in the single root [LICENSE](LICENSE) file. The bundled CycloneDX schemas retain their upstream Apache-2.0 license and notices; third-party terms are documented separately in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

[AI_DEVELOPMENT.md](AI_DEVELOPMENT.md) discloses OpenAI ChatGPT assistance in design, implementation, refactoring, translation, tests and documentation under the project owner's direction. The project makes no guarantee of quality, correctness, security, completeness or fitness. Recorded tests are not an independent human security audit. The license's warranty and liability exclusions apply to the extent permitted by applicable law.
