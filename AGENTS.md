# Repository instructions

## Source of truth and language

The official maintained baseline is `main` in
https://github.com/francescozanolin/crypto-audit. Use this repository as the base
for future work. Version 3.3.0 is the initial project baseline.

Keep project-owned source comments, docstrings, identifiers, configuration,
examples, runtime messages, and documentation in English. Preserve protocol
identifiers, standardised algorithm names, and original third-party material.
Use `crypto_audit.py` and `tls_pqc_audit.py` as the command-line entry points.

## Scope and implementation

Prefer small, direct functions and the standard library. Scope the schema-validation
and hardened XML dependencies to features that need them. Keep network
concurrency, subprocess execution, and input reads bounded. Do not
introduce frameworks or services without a concrete requirement.

Preserve the distinction between observed, advertised, artifact-derived, and
declared evidence. Unknown or missing information must remain unknown. Do not
claim signature validity, exhaustive discovery, or CNSA/PQC compliance from
algorithm labels or successful CycloneDX validation.

Do not commit credentials, private keys, live infrastructure exports, or audit
results from production systems. Network tests must use loopback fixtures or
explicitly authorised targets. Keep documentation examples synthetic.

## Validation and release changes

Run checks locally. Do not add or invoke CI services or GitHub Actions for this
project. Install the locked optional dependencies into the interpreter used for validation:

```bash
python3.13 -m pip install --require-hashes -r requirements.lock
```

```bash
python3.13 -m unittest discover -s tests -v
```

```bash
python3.13 validate_bom.py examples/cbom.example.json
```

Regenerate `requirements.lock` with uv after changing either feature requirements file. Review the resolved versions and hashes, then test in a fresh environment.

```bash
uv --no-config pip compile --universal --python-version 3.12 --generate-hashes --no-emit-index-url --output-file requirements.lock requirements-xml.txt requirements-validation.txt
```

Record actual results, skipped checks, and unresolved limitations in
`TEST_REPORT.md`. Update version information, the changelog, generated examples,
and `SHA256SUMS` when release content changes. The manifest excludes itself,
Git metadata, caches, virtual environments, and local audit outputs.

Review the diff, repository state, and publication target before committing.
Preserve unrelated work and repository history. Do not force-push or change
repository access controls as part of routine changes.

## Licensing and AI disclosure

Original project code and documentation use MIT. `LICENSE` is the sole canonical
project licence file. Third-party schemas retain `schemas/LICENSE` and their
original notices. See `THIRD_PARTY_NOTICES.md` before changing vendored material.

Record substantial AI assistance as described in `AI_DEVELOPMENT.md`. Do not
present AI-generated reviews or automated tests as an independent human audit.
