# HELP: complete operator guide

Crypto Audit & CBOM Scanner, initial release 3.3.0, 5 December 2026.

This guide describes accepted inputs, commands and result interpretation for every module. See [README.md](README.md) for the project overview, requirements and responsibilities of the Python files. The official baseline is the `main` branch of [francescozanolin/crypto-audit](https://github.com/francescozanolin/crypto-audit).

## 1. Preparation

Keep the package structure intact, including `crypto_audit.py`, `audit_common.py`, `audit_modules.py`, `tls_pqc_audit.py`, `audit_bom.py`, `validate_bom.py` and `schemas/`. Keep source modules and bundled schemas from the same distribution together.

Use Python 3.13 or later for all functionality. Modules that do not scan TLS can run with Python 3.12. Also check the dependencies required by the selected module:

```bash
python3 --version
```

```bash
openssl version
```

```bash
dig -v
```

```bash
nmap --version
```

The last two commands are needed only for DNSSEC and IKE discovery. A distribution can provide an OpenSSL command while linking Python to a different library version. Negotiating a group also depends on the build and available providers, not only the release number.

Collection and BOM generation require no additional Python packages. Full CycloneDX validation is optional and requires the packages listed in `requirements-validation.txt`; section 19 explains their use. The following commands assume the package directory is the current working directory. Network examples use documentation addresses and fictional names: replace them with your authorized addresses. Files under `inventory/` must be supplied by the operator and are not included in the repository.

## 2. Syntax and common options

The general form is:

```bash
python3 crypto_audit.py --modules tls,ssh --subnet 192.0.2.0/24 --out audit-network
```

You can inspect the version and available functionality without starting a scan:

```bash
python3 crypto_audit.py --version
```

```bash
python3 crypto_audit.py --list-modules
```

```bash
python3 crypto_audit.py --help
```

### Execution options

| Option | Use and default |
|---|---|
| `--modules` | Comma-separated list; default `tls,ssh` |
| `--subnet` | One IPv4 or IPv6 CIDR subnet; required for TLS, SSH and IKE discovery |
| `--out` | New report directory; required for an audit |
| `--timeout` | Finite base timeout, greater than 0 and no more than 30 seconds; default 5 |
| `--workers` | Network concurrency, from 1 to 32; default 8 |
| `--max-hosts` | Subnet size limit, from 1 to 65536; default 4096 addresses |
| `--debug` | Enable additional error diagnostics |
| `--validate-bom` | Request full CycloneDX validation of generated BOMs; missing dependencies cause an error before scanning |
| `--version` | Show the version and exit |
| `--list-modules` | List modules and exit |
| `--help` | Show concise CLI help and exit |

Allowed `--modules` names are `tls`, `ssh`, `ipsec`, `dnssec`, `pki`, `software`, `firmware`, `network`, `auth` and `wifi`. For local file analysis only, select the appropriate modules explicitly: the default selects two network modules.

The subnet must be a valid network. For example, use `192.0.2.0/24` for a /24 network and `192.0.2.10/32` for a single host. An IPv6 /64 exceeds the default address limit and is unsuitable for exhaustive scanning; specify a genuinely bounded prefix or a single /128 host.

The `--max-hosts` check counts all addresses in the CIDR, including network and broadcast addresses where applicable, even though scanning iterates over the prefix's hosts. A single run allows at most 64 total TCP ports and 262144 address/port combinations. These limits prevent unintentionally large audits; they are not a completion-time guarantee.

The timeout is not the maximum duration of the entire audit. A TLS service may require multiple connections, and `--probe-groups` adds further negotiations. The Nmap process also has its own time limit. Do not estimate total time simply by multiplying the number of addresses by `--timeout`.

### Module-specific options

| Option | Module | Description |
|---|---|---|
| `--tls-ports` | `tls` | TCP ports; default `443,8443,9443,636,3269` |
| `--ssh-ports` | `ssh` | TCP ports; default `22` |
| `--names` | `tls` | Headerless `IP,DNSname` CSV file for SNI names |
| `--ca-file` | `tls` | PEM bundle to add to the trusted CAs |
| `--probe-groups` | `tls` | Additional probes for selected TLS 1.3 groups |
| `--ike-discovery` | `ipsec` | IKE discovery with Nmap on UDP 500 |
| `--zone` | `dnssec` | DNS name to query; repeatable |
| `--resolver` | `dnssec` | Resolver IP address; otherwise use the local resolver configuration |
| `--cert` | `pki` | PEM/DER certificate or PEM bundle; repeatable |
| `--cms` | `software` | CMS container in DER, PEM or S/MIME; repeatable |
| `--firmware-cert` | `firmware` | Firmware signer or CA certificate; repeatable |
| `--firmware-cms` | `firmware` | Firmware-related CMS signature/container; repeatable |
| `--jwks` | `auth` | JSON file containing exclusively public keys; repeatable |
| `--saml` | `auth` | XML metadata file containing X.509 certificates; repeatable |
| `--evidence` | Importable modules | JSON file of declared evidence; repeatable |

Parameters, module selection, file existence and readability, SNI names and evidence JSON are checked before scanning begins. The complete contents of certificates, CMS, JWKS and SAML are checked by the relevant parser during analysis. An `--evidence` file must contain only modules selected with `--modules`. Observations for unselected modules are not silently discarded: correct the selection or split the file.

### File limits

| Input | Limit |
|---|---|
| Certificates and CMS | 32 MiB per file |
| Evidence JSON, JWKS and SAML | 8 MiB per file |
| Certificates in a bundle or metadata | 256 |
| Individual X.509 certificate inspected | 512 KiB |
| Certificates in a chain acquired through TLS | 32 |
| Keys in a JWKS | 512 |
| Records in an evidence file | 10000 |
| SNI names CSV | 4 MiB, at most 256 distinct names per IP |
| Captured output from one external command | 4 MiB combined, unless a lower specific limit applies |

These limits prevent unintended large reads or analyses. Split a large inventory into coherent files and repeat the corresponding option; a single CMS container cannot be split arbitrarily without damaging its format.

A CMS text representation can be much larger than its original binary file. If OpenSSL exceeds the output limit, the module records an explicit error rather than interpreting the container as unsigned. Collected observations stay in memory until reports are written. The task queue is bounded, but memory use also depends on the amount of evidence produced.

## 3. TLS module

### What is inspected

The module opens TCP/TLS connections on the specified ports, acquires the presented certificates, attempts to reconstruct a trusted path, and examines key and signature algorithms. TLS 1.3 negotiation observations distinguish key exchange from the certificate's algorithm. Certificates are saved in PEM files identified by their SHA-256 fingerprint.

The name `tls` reflects the actual scope: discovery does not prove that the application protocol is HTTP. For example, LDAPS ports 636 and 3269 use TLS without being HTTPS websites. STARTTLS is not implemented. Do not treat this module as a test of SMTP/LDAP configurations that require an initial application-layer negotiation.

### Basic example

```bash
python3 crypto_audit.py --subnet 192.0.2.0/24 --modules tls --tls-ports 443,8443 --out audit-tls
```

### Private CAs and virtual hosts

A `--ca-file` extends the trust used when attempting chain verification. Supply it only when the organization recognizes those CAs as trusted. The SNI file contains one IP/name pair per line, allowing several names for the same IP:

```csv
192.0.2.10,app1.example.invalid
192.0.2.10,app2.example.invalid
192.0.2.11,ldap.example.invalid
```

An example is included in `examples/hostnames.example.csv`.

```bash
python3 crypto_audit.py --subnet 192.0.2.0/24 --modules tls --ca-file inventory/internal-cas.pem --names inventory/hostnames.csv --out audit-tls-internal
```

### Key-exchange groups

```bash
python3 crypto_audit.py --subnet 192.0.2.10/32 --modules tls --tls-ports 443 --probe-groups --out audit-tls-groups
```

Probes cover only the groups implemented by the program. Success demonstrates that particular negotiation under the observed conditions. Failure can result from the server, client, OpenSSL build, network filtering or timeout; it does not automatically prove that the algorithm is unavailable.

### Interpretation and limitations

The server's presented chain may omit the root. Identify the trust anchor through the verified path and trust store, rather than calling the last certificate received a root. An unresolved anchor requires review. Alternative paths can lead to different anchors.

The scanner does not check OCSP/CRL revocation or DNS hostname matching. Chain verification therefore does not mean full service validation. It does not retrieve missing CAs through AIA, enumerate all virtual hosts or demonstrate the absence of alternative TLS configurations.

Use the `tls/` directory for details, especially the complete inventory, root reports and evidence requiring review. `tls/cbom.json` contains the CycloneDX BOM for TLS evidence; `tls/inventory.json` preserves the original technical details of connections and probes. The combined report integrates these results into its overall scope.

TLS status labels use English: `REVIEW_REQUIRED` means the root status needs review, while `PQC_MIGRATION_REQUIRED` marks the relevant classical dependency for migration under the local policy. These labels do not establish that an algorithm is currently exploitable.

### Standalone TLS engine

The standalone entry point requires Python 3.13 or later:

```bash
python3 tls_pqc_audit.py 192.0.2.0/24 --ports 443,8443 --names inventory/hostnames.csv --ca-file inventory/internal-cas.pem --probe-groups --out audit-tls-standalone
```

In this interface, the subnet is positional and ports are supplied with `--ports` rather than `--tls-ports`. Available options include `--workers`, `--timeout`, `--max-hosts`, `--names`, `--ca-file`, `--probe-groups`, `--validate-bom`, `--version` and `--help`. The additional `--ptr` option also attempts to use the reverse DNS name as SNI; a PTR response does not enumerate every virtual host.

The defaults are ports `443,8443,9443`, 16 workers, a 4-second timeout and a limit of 4096 addresses. The standalone interface allows up to 64 workers and timeouts up to 60 seconds. If `--out` is omitted, it creates a directory with a name containing the UTC date. Prefer the orchestrator for a consistent scope and reporting model.

Standalone execution writes a CycloneDX `cbom.json` to its own output directory, along with TLS reports, `inventory.json` and `policy.json`. It does not produce the orchestrator's combined `coverage.csv` and `summary.json`. Its exit code `0` means collection finished, even when chains could not be verified; exit code `3` described below applies to the orchestrator.

## 4. SSH module

```bash
python3 crypto_audit.py --subnet 192.0.2.0/24 --modules ssh --ssh-ports 22,2222 --out audit-ssh
```

The scanner reads the SSH2 banner and KEXINIT message. It records advertised algorithm lists for key exchange, host key signatures, encryption and MACs, distinguishing traffic directions where the protocol does so.

Collection stops before login and requires no credentials. A server advertising `mlkem768x25519-sha256` demonstrates that the name is present in the observed offer, not that every client negotiates it or that the host key signature is post-quantum. An RSA key's actual size is not contained in the KEXINIT algorithm list; if unavailable, it remains unknown.

This module covers the transport layer shared by SSH and SFTP. It does not check user authentication, authorized keys, permissions, subsystem configuration or transferred contents.

## 5. IPsec module

The module has two distinct sources: optional network discovery and imported proposals or previously exported configurations.

### Import without network traffic

```bash
python3 crypto_audit.py --modules ipsec --evidence examples/evidence-ipsec.json --out audit-ipsec-example
```

For a real audit, replace the fictional file with a normalized export describing IKE algorithms, DH groups, encryption and certificate signatures. Do not include PSKs, passwords or private keys.

### IKE discovery

```bash
python3 crypto_audit.py --subnet 192.0.2.0/28 --modules ipsec --ike-discovery --out audit-ike
```

This option runs Nmap's `ike-version` script on UDP 500. If Nmap requires privileges, use an account authorized for the operation under local procedures. IKE concurrency is limited separately from TCP concurrency.

A UDP port reported as `open|filtered` does not confirm that a VPN is present. An IKE response or product fingerprint also does not establish which proposals are accepted. This version does not establish a tunnel, authenticate a peer, exhaustively enumerate IKEv2, or analyze ESP traffic or NAT-T port 4500.

## 6. DNSSEC module

```bash
python3 crypto_audit.py --modules dnssec --zone example.invalid --resolver 192.0.2.53 --out audit-dnssec
```

Repeat the option to query multiple names:

```bash
python3 crypto_audit.py --modules dnssec --zone example.invalid --zone sub.example.invalid --resolver 192.0.2.53 --out audit-dnssec-zones
```

The program uses `dig` to request DNSKEY, DS and RRSIG records and interprets their algorithm identifiers. Where DNSKEY data permits, it calculates RSA key size. For DS records, the key algorithm and digest type are recorded separately because they have different meanings.

The supplied name is queried without automatically enumerating delegations or every RRset in the zone. A delegation's DS belongs to the parent zone; its visibility depends on the queried name and resolver. An empty response, timeout or unknown algorithm requires investigation and does not prove that the zone lacks DNSSEC or meets the policy.

The program does not independently validate the DNSSEC trust chain. It does not certify signature correctness, perform a complete rollover audit or replace a DNSSEC validator. Even when the resolver indicates authenticated data, trust in the resolver and DNS path remains an external prerequisite.

## 7. PKI module

```bash
python3 crypto_audit.py --modules pki --cert inventory/root-ca.pem --cert inventory/intermediate-cas.pem --cert inventory/server.der --out audit-pki
```

`--cert` accepts a DER certificate or one or more certificates in a PEM bundle. The module extracts the subject, issuer, validity period, public key algorithm, size or curve where available, signature algorithm and fingerprint. Certificate context accompanies the observations.

Reading a local certificate does not verify its signature or establish trust. Matching subject and issuer names alone do not prove a valid self-signature. Certificate bundles must not contain private keys. PKCS#12/PFX archives, access passwords and proprietary CA databases are not supported inputs.

Previously extracted PKI information can also be imported as declarations:

```bash
python3 crypto_audit.py --modules pki --evidence examples/evidence-pki.json --out audit-pki-example
```

## 8. Software signature module

```bash
python3 crypto_audit.py --modules software --cms inventory/application.p7m --cms inventory/detached-signature.p7s --out audit-software
```

The module reads OpenSSL-compatible CMS containers in DER, PEM or S/MIME. It identifies signer algorithms in the container and distinguishes them from signatures on any embedded certificates. A `.p7m` or `.p7s` extension alone does not establish that the format is supported.

Contents are not executed. The module does not verify signed-content integrity, signer authenticity, trust paths, timestamps or revocation. A detached signature's original content is not needed solely to inventory its algorithm; that is also why the result is not signature validation.

Authenticode, OpenPGP, RPM/DEB signatures and proprietary application formats have no dedicated parser in this version. Information extracted by specialized tools can be recorded through declarations:

```bash
python3 crypto_audit.py --modules software --evidence examples/evidence-software.json --out audit-software-example
```

## 9. Firmware module

```bash
python3 crypto_audit.py --modules firmware --firmware-cert inventory/vendor-ca.pem --firmware-cms inventory/firmware.p7s --out audit-firmware
```

Supply the public signer or CA certificate, or a CMS container legitimately extracted from the vendor package. The program reuses the X.509 and CMS parsers while retaining the `firmware` class in reports.

For a normalized vendor manifest:

```bash
python3 crypto_audit.py --modules firmware --evidence examples/evidence-firmware.json --out audit-firmware-example
```

Supplying an arbitrary binary image is insufficient: the scanner does not know where every vendor stores signatures, certificates or manifests. It does not automatically inspect immutable hardware roots, UEFI Secure Boot, TPMs, fuses or update mechanisms. Information about these components can be recorded as declarations with its source, model and version. For algorithms with state-management requirements, such as LMS/XMSS, the name alone does not prove a correct implementation.

## 10. Network device module

```bash
python3 crypto_audit.py --modules network --evidence examples/evidence-network.json --out audit-devices-example
```

This module imports normalized descriptions of cryptographic dependencies in switches, routers, firewalls, load balancers and other devices. Information may concern management planes, authenticated routing protocols, SNMPv3 or access configurations. The `evidence` field should identify the source without including secrets.

Examine TCP management interfaces separately through TLS and SSH:

```bash
python3 crypto_audit.py --subnet 192.0.2.0/28 --modules tls,ssh,network --tls-ports 443 --ssh-ports 22 --evidence examples/evidence-network.json --out audit-devices
```

For a real audit, use evidence consistent with the queried assets. The program does not log in to devices, download configurations, query SNMP or change permissions or services.

## 11. Authentication module

### OpenID Connect/OAuth and JWKS

```bash
python3 crypto_audit.py --modules auth --jwks inventory/public-jwks.json --out audit-jwks
```

The file must be a JSON object with a `keys` array and public key material consistent with `kty`. RSA requires modulus `n` and exponent `e`; EC requires curve `crv` and coordinates `x`, `y`; OKP requires `crv` and `x`. Binary values use the base64url encoding specified by JWK. Providing only `kid`, `alg` or `crv` does not describe a complete key.

The repository includes a public example without secrets:

```bash
python3 crypto_audit.py --modules auth --jwks examples/public-jwks.example.json --out audit-jwks-example
```

The program rejects private or symmetric material, including the JWK parameters `d`, `p`, `q`, `dp`, `dq`, `qi`, `oth` and `k`. Do not supply JWT tokens as JWKS. A key's `alg` declaration is metadata: the program does not prove that the identity provider uses it, and does not verify token signatures or claims.

### SAML

Install `requirements-xml.txt` in the same Python environment that runs the scanner. Live `--ike-discovery` also requires this dependency. Without it, XML collection reports an error rather than falling back to an insecure parser.

```bash
python3 crypto_audit.py --modules auth --saml inventory/idp-metadata.xml --saml inventory/sp-metadata.xml --out audit-saml
```

The parser extracts X.509 certificates from `KeyDescriptor` elements in SAML 2.0 metadata. It does not verify the XML signature, metadata origin, trust-relationship configuration or a SAML response. The hardened parser rejects DTDs, entity declarations and external references; the 8 MiB input limit also applies to Nmap XML output. Only Nmap's fixed, empty `nmaprun` preamble marker is removed before parsing.

### Kerberos, RADIUS and other systems

```bash
python3 crypto_audit.py --modules auth --evidence examples/evidence-auth.json --out audit-auth-example
```

Information is imported as declared; no Kerberos or RADIUS authentication is performed. For LDAPS, also use `tls`, for example on port 636. LDAPS discovery concerns the TLS channel, not credential strength or LDAP configuration.

## 12. Wi-Fi module

```bash
python3 crypto_audit.py --modules wifi --evidence examples/evidence-wifi.json --out audit-wifi-example
```

The module collects exported information about EAP, authentication-server certificates and primitives declared in wireless configurations. It does not scan radio channels, capture handshakes, attempt network association or access controllers.

Classifying the RSA key in an EAP certificate is not a full assessment of WPA2/WPA3, PMF, roaming, authentication modes or password strength. Assess those aspects with appropriate tools rather than arbitrarily converting them into a cryptographic algorithm.

## 13. Evidence JSON format

A file contains an array of objects. Importable modules are `ipsec`, `pki`, `software`, `firmware`, `network`, `auth` and `wifi`. Each record describes one cryptographic function of an asset. Use the supported fields: additional names and incompatible types are rejected to expose export errors.

This is a declarative input format, not a BOM. CycloneDX export does not change the `--evidence` contract: do not pass `cbom.json` or a BOM from another product to this option. CycloneDX BOM import is not implemented.

```json
[
  {
    "module": "firmware",
    "asset": "example-switch",
    "kind": "signature",
    "algorithm": "RSA",
    "bits": 2048,
    "product": "Demonstration model",
    "version": "Demonstration version",
    "owner": "Owner to be assigned",
    "criticality": "high",
    "internet_facing": false,
    "long_term": true,
    "evidence": "Fictional example: algorithm reported in the vendor manifest"
  }
]
```

| Field | Type | Requirement and meaning |
|---|---|---|
| `module` | String | Required; one of the seven importable modules |
| `asset` | Nonempty string | Required; system or artifact identifier |
| `kind` | String | Required; `key`, `signature`, `kex` or `symmetric` |
| `algorithm` | Nonempty string | Required; precise primitive or mechanism name |
| `bits` | Integer or `null` | Optional; 1 through 100000 when the size is known and relevant |
| `curve` | String | Optional; explicit curve, such as `prime256v1` |
| `evidence` | String | Optional; source and context, without secrets |
| `owner` | String | Optional; asset owner |
| `product` | String | Optional; product or model |
| `version` | String | Optional; software/firmware version |
| `criticality` | String | Optional; empty, `low`, `medium`, `high` or `critical` |
| `internet_facing` | JSON boolean or `null` | Optional; declared Internet exposure |
| `long_term` | JSON boolean or `null` | Optional; declared need for long-term protection |

The four `kind` values distinguish public keys, signatures, key exchange and symmetric encryption/MAC/digest information. Do not compress an entire IPsec proposal into a generic string: use separate records for the DH group, cipher and signature. Do not invent `bits` when the information is unavailable. JSON booleans are unquoted `true` and `false`.

Strings have explicit limits: up to 1024 characters for `asset`, 256 for `algorithm`, `owner` and `product`, 128 for `curve` and `version`, and 4096 for `evidence`. Evidence details may contain multiline text. Other string fields must not contain control characters.

A key size that cannot be established from the available information remains unknown. Imported data is not checked against the device's actual configuration. Organizational fields are retained as context and do not automatically become a risk score.

`examples/evidence.example.json` combines examples for all seven modules. `examples/evidence-*.json` files allow each class to be tried separately. Example strings, products and results are fictional.

## 14. Combined and repeated audits

### Offline analysis

```bash
python3 crypto_audit.py --modules pki,software,firmware,network,auth,wifi,ipsec --cert inventory/ca.pem --cms inventory/app.p7m --firmware-cert inventory/vendor.pem --jwks inventory/public-jwks.json --saml inventory/metadata.xml --evidence inventory/evidence.json --out audit-offline
```

### Network and local-file analysis

```bash
python3 crypto_audit.py --subnet 192.0.2.0/24 --modules tls,ssh,ipsec,dnssec,pki,software,firmware,network,auth,wifi --tls-ports 443,8443,636 --ssh-ports 22 --ca-file inventory/ca.pem --names inventory/hostnames.csv --zone example.invalid --resolver 192.0.2.53 --cert inventory/ca.pem --cms inventory/app.p7m --firmware-cert inventory/vendor.pem --jwks inventory/public-jwks.json --saml inventory/metadata.xml --evidence inventory/evidence.json --workers 8 --timeout 5 --out audit-complete
```

This command does not automatically enable additional TLS group probes or IKE discovery. Add `--probe-groups` and `--ike-discovery`, respectively, to request them. Selecting a module without sufficient input produces incomplete coverage rather than a favorable assessment.

For comparisons between runs, use new directories and keep the inventory, summary, policy and program versions together. Historical comparison and scheduled execution are not managed automatically by the program.

## 15. Reading reports and priorities

`inventory.csv` contains tabular observations; `observations.json` preserves nested technical details. `cbom.json` is the CycloneDX 1.7 document for inventory interchange, containing cryptographic components, services and references according to the standard's model. Priority reports support initial triage. `coverage.csv` and `summary.json` distinguish completed collection from attempts with missing modules or errors; they do not certify a complete inventory of an organization's cryptography.

A priority belongs to an individual observation or, for a TLS summary, the endpoint's aggregated evidence. It is not automatically the organization's business priority for the asset. Consider exposure, function, confidentiality lifetime, upgradeability and dependencies before selecting remediation.

| Priority | Suggested action |
|---|---|
| `P1` | Prioritize assessment and replacement according to the local policy |
| `P2` | Plan migration of the identified classical dependency |
| `P3` | Verify profile, parameters, interoperability and usage context |
| `P4` | Record that a specific primitive matches the local target |
| `UNKNOWN` | Collect missing information or repeat a failed check |

Priorities do not establish current exploitability or regulatory compliance. MACs, digests, signatures and key exchange serve different functions: do not infer an entire protocol's resistance from its best-classified algorithm.

The observations' `source` field records how evidence was obtained: `advertised` is a peer's offer, `artifact` is file analysis, and `declared` is imported information. An `observed` record describes the operation under the recorded conditions, not every possible configuration of the system. The BOM retains this metadata in properties with the `crypto-audit:` prefix. Local priorities do not automatically create `vulnerabilities` entries.

## 16. Orchestrator exit codes and automation

| Code | Meaning |
|---:|---|
| `0` | Run completed; results can include `P1` and `P2` |
| `1` | Operational error prevents completion or report writing |
| `2` | Invalid parameters or inputs |
| `3` | Reports produced, but modules or evidence are incomplete or have coverage errors |
| `130` | Run interrupted by the operator |

Exit code `0` does not mean all algorithms are suitable. Automated consumers must inspect priorities and coverage too. A closed TCP port is a scan observation and does not by itself fail the entire run.

`Ctrl+C` cancels queued work, but running tasks must finish or reach their timeout. An active TLS collection may finish its current series of SNI names or group probes; interruption is not necessarily immediate. Where possible, collected observations are saved and the interruption is recorded.

## 17. Troubleshooting

| Symptom | Check |
|---|---|
| TLS requires Python 3.13 | Check the actual interpreter and update the one used by the command |
| `openssl`, `dig` or `nmap` unavailable | Install it with your distribution's tools and check `PATH` |
| Root CA not determined | Supply trusted internal CAs; inspect server chain, validity dates and missing intermediates |
| Unexpected site certificate | Supply the correct SNI name and check the virtual host |
| Post-quantum group not negotiated | Check support and policy in both the server and OpenSSL client |
| SSH timeout or missing KEXINIT | Check port, banner, network filtering and peer implementation |
| No DNSSEC records observed | Check the queried name, resolver, delegation and DNS response; do not infer that DNSSEC is absent |
| No IKE response or `open|filtered` | Check UDP policy and reachability; the state does not prove algorithm support |
| CMS not recognized | Check the actual format; `.p7m`/`.p7s` extensions are insufficient |
| JWKS rejected | Supply complete public material, valid base64url and no secret parameters |
| SAML rejected | Check XML, file limits, namespaces and absence of DTDs/entities |
| Module without results | Check module-specific inputs and module selection |
| Output directory already exists | Choose a new directory rather than overwriting an earlier audit |
| Evidence belongs to an unselected module | Add it to `--modules` or split the JSON file |
| `--validate-bom` reports missing dependencies | Install `requirements-validation.txt` in the same Python environment that runs the scanner |
| A consumer searches for `observations` inside the BOM | Read technical observations from `observations.json` |
| A consumer rejects `specVersion: "1.7"` | Check CycloneDX 1.7 and `cryptographic-asset` support; changing only the version string is not a conversion |

Use `--debug` for technical error context. Before sharing logs or reports, check that they do not expose internal information you do not intend to disclose.

## 18. Maintenance and verification scope

Run local regression tests from the package directory:

```bash
python3 -m unittest discover -s tests -v
```

Ordinary tests do not scan external systems. Local tests may start loopback services and generate temporary certificates. Unavailable dependencies or versions may cause skips: read the summary, not just the absence of failures. Validation is performed locally; CI and GitHub Actions are not required or used by the project workflow.

Update the classification policy deliberately when requirements and implementations change. The program does not automatically download advisories or replace migration approval processes. Primary sources and the distinction between external recommendations and local priorities are documented in the README.

[TEST_REPORT.md](TEST_REPORT.md) accompanies this baseline. It distinguishes tests against real local services, artifacts generated for testing and simulated responses used to exercise parsers. Simulated DNS/IKE tests are not equivalent to a real audit using `dig`, Nmap or production devices.

Unimplemented areas include cryptographic verification of software signatures, universal proprietary firmware analysis, administrative device access, full DNSSEC validation, OCSP/CRL checks, passive PCAP analysis, historical databases and importing BOMs from other products. CycloneDX generation and structural validation concern the inventory document and do not add those cryptographic checks.

The repository's English version is the official source for future maintenance. Original project code and documentation use the MIT License in [LICENSE](LICENSE). Third-party licenses are preserved separately. AI-assisted development is disclosed in [AI_DEVELOPMENT.md](AI_DEVELOPMENT.md); recorded checks are not an independent human security audit or a warranty.

## 19. CycloneDX export and validation

### Which JSON files are BOMs

| File | Format and purpose | Reason |
|---|---|---|
| `cbom.json` | CycloneDX 1.7 JSON | Cryptographic dependency inventory for the selected scope |
| `tls/cbom.json` | CycloneDX 1.7 JSON | TLS subset inventory, also usable on its own |
| `observations.json` | Internal technical JSON | Complete observations and diagnostics, including details not represented as components |
| `tls/inventory.json` | Technical TLS JSON | Connections, chains and probes; used to integrate the module into the orchestrator |
| `summary.json` | Operational JSON | Duration, environment, counts, coverage and exit code |
| `tls/policy.json` | Operational JSON | Policy, limits, TLS environment and the associated BOM export status |
| Files supplied to `--evidence` | Declarative input JSON | Simple contract for importing declarations stripped of secrets |
| Files supplied to `--jwks` | JSON Web Key Set | Interoperability format for public JWK keys |

The BOM is generated by default without an extra export flag. Its specification version is 1.7; there is no selector for 1.6 or XML output. The program version and the BOM's `specVersion` are separate identifiers.

Document relationships are based on collected information. Components and services do not establish exhaustive verification of every possible configuration or dependency. Composition is not declared complete. Missing algorithms, sizes, curves or associations are not invented to fill optional fields.

### Full validation with the bundled schemas

Install optional dependencies in an already prepared Python environment:

```bash
python3 -m pip install -r requirements-validation.txt
```

For a fully offline example that generates and validates a BOM:

```bash
python3 crypto_audit.py --modules ipsec,pki,software,firmware,network,auth,wifi --evidence examples/evidence.example.json --validate-bom --out audit-cyclonedx
```

To validate the document afterwards:

```bash
python3 validate_bom.py audit-cyclonedx/cbom.json
```

For the orchestrator's TLS BOM:

```bash
python3 validate_bom.py audit-network/tls/cbom.json
```

The validator uses the bundled CycloneDX 1.7 schemas and subschemas. It does not retrieve an arbitrary `$schema` URL from the input document. In addition to schema checks, it verifies identifier uniqueness and supported internal references. Format checks, including dates and URIs, require the complete optional dependencies.

With `--validate-bom`, unavailable dependencies cause CLI error `2` before scanning. If a generated document fails validation, that BOM is not written; observations and technical reports already saved remain available. A failure of the overall BOM, or a failure in the standalone TLS engine, returns operational code `1`. If only the TLS submodule fails and the overall report is still produced, the orchestrator records incomplete coverage and may exit with code `3`. An output directory's existence therefore does not prove that every document was produced.

The orchestrator's `summary.json` and TLS report `tls/policy.json` contain a `bom` object. Its `schema_validation` value is `not_requested`, `passed` or `failed`. A TLS report can retain `requested` if export is interrupted before the final update: it means validation was requested, not that it passed. Once the BOM is written, `bom.serial_number` records its identifier. `bom.export_error`, when present, describes a recorded export failure. Standalone TLS execution writes the same information to `policy.json` directly in the directory chosen with `--out`.

Ordinary generation still runs internal structural and reference checks. Only optional validation applies the entire official schema.

| `validate_bom.py` exit code | Meaning |
|---:|---|
| `0` | Document passes the schema and reference checks implemented by the validator |
| `1` | Invalid document |
| `2` | Input, option or missing-dependency error |

These codes belong to the standalone validator; scanner codes remain those in section 16. A valid document does not establish the authenticity of imported content, signature validity, policy suitability or inventory completeness.

### Reading inventory and observation data

`cbom.json` is the CycloneDX inventory document. Read `observations.json` for the complete technical observation list, including diagnostics. CycloneDX integrations use `components`, `services`, `dependencies` and the corresponding references to associate cryptographic assets with their collection context.

| Information needed | Location |
|---|---|
| All technical observations | `observations.json` → `observations` |
| Program version and local policy | `summary.json` → `version`, `policy` |
| Inventory interchange format | `cbom.json` → `bomFormat`, `specVersion` |
| Cryptographic components | `cbom.json` → `components`, filtered by `type` |
| Relationships between elements | `cbom.json` → `dependencies`, resolving `bom-ref` identifiers |
| Collection outcome and coverage | `summary.json` → `exit_code`, `coverage` |

The technical observations use the internal schema identifier `crypto-audit-observations/3.3`. TLS results use these status values:

| Status value | Meaning |
|---|---|
| `REVIEW_REQUIRED` | The root status needs review against the collected evidence and available trust anchors |
| `PQC_MIGRATION_REQUIRED` | A relevant classical dependency requires migration planning under the local policy |

The classification policy is identified as `local-crypto-triage-3.3`. Its priorities and TLS status labels support local triage; they do not establish current exploitability or compliance with an external standard.

To locate cryptographic components, select `components` with `type` equal to `cryptographic-asset`, then read `cryptoProperties.assetType`. Also read the `crypto-audit:` properties to identify priority and provenance; do not infer them from component order or the filename.

A minimal Python reader can enumerate cryptographic assets as follows:

```python
import json
from pathlib import Path

bom = json.loads(Path("audit-cyclonedx/cbom.json").read_text(encoding="utf-8"))
for component in bom.get("components", []):
    if component.get("type") == "cryptographic-asset":
        print(
            component["bom-ref"],
            component["cryptoProperties"]["assetType"],
            component["name"],
        )
```

To identify sites requiring action, preserve the connection to `services`, relationships and annotations, or use the generated CSV selections. An algorithm shared by multiple services does not by itself identify an affected site. Properties may have several values with the same name; `annotations[].subjects` and the JSON context in `annotations[].text` link them to the relevant observations.

The detailed model, associations and additional properties are documented in [CYCLONEDX_MAPPING.md](CYCLONEDX_MAPPING.md). Original schemas and their provenance are distributed in `schemas/`. Official references are the [JSON 1.7 specification](https://cyclonedx.org/docs/1.7/json/) and [CBOM documentation](https://cyclonedx.org/capabilities/cbom/).

The repository includes `examples/cbom.example.json`, generated from demonstration data. It is CycloneDX output for inspection or validation, not input for `--evidence`:

```bash
python3 validate_bom.py examples/cbom.example.json
```
