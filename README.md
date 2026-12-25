# GramFuzz — Defensive Security Posture, SBOM/SCA & Detection Engineering Platform

[![Version](https://img.shields.io/badge/version-2.0.0-blue.svg)](CHANGELOG.md)
[![Author](https://img.shields.io/badge/author-thefear078-181717.svg?logo=github)](https://github.com/thefear078)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Rust Core](https://img.shields.io/badge/core-Rust%20std%201.94%20%2B%20WASM%20VM-orange.svg)](Cargo.toml)
[![Go Orchestrator](https://img.shields.io/badge/orchestrator-Go%201.23%20stdlib-00ADD8.svg)](orchestrator/go.mod)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-zero%20external-brightgreen.svg)](#architecture)

**GramFuzz** (created and maintained by [**thefear078**](https://github.com/thefear078)) is an air-gap-ready, strictly **defensive** security engineering platform built for AppSec, DevSecOps, Bot/Mini-App configuration hardening, and Blue Team workflows.

It unifies **multi-language SAST**, **IaC & container hardening**, **bot & reverse-proxy configuration auditing**, **secret hygiene with mandatory redaction**, **CycloneDX 1.5 SBOM & offline OSV/GHSA/RUSTSEC dependency auditing**, **opt-in passive TLS/HTTP/DNS compliance**, and **MITRE ATT&CK Mitigations / D3FEND / Sigma detection coverage** into a fast, zero-dependency Rust + Go platform.

> **Defensive-Only Guarantee:** `GramFuzz` performs static analysis, supply-chain auditing, read-only compliance verification, and defensive detection engineering. It contains **zero** offensive exploits, payload generators, credential scrapers, or evasion techniques.

---

## Key Capabilities (`v2.0.0`)

- **100% Offline & Air-Gap Friendly:** Both the 7-crate Rust workspace (`core/`) and the Go 1.23 orchestrator (`orchestrator/`) use **zero third-party runtime dependencies** — builds reproducibly in seconds with no network access and zero supply-chain bloat.
- **Versioned Dual Contract (`proto/v1/engine.proto`):** Communicates over newline-delimited **JSON-RPC 2.0** and verifies binary **Proto3 wire compatibility** across Rust and Go (`TestCrossLanguageRustProto3Vector`, native Go fuzzing `FuzzDecodeFindingProto`, and `gramfuzz doctor`).
- **Embedded Fuel-Metered WebAssembly 1.0 VM (`tf-plugin/src/wasm_vm.rs`):** Actually instantiates and executes verified `wasm32-unknown-unknown` rule plugins in a pure-Rust linear-memory sandbox with a 500,000-instruction fuel budget, 4 MiB memory cap, 64-frame call stack limit, and zero external host imports, alongside isolated `env_clear()` JSON-RPC subprocess plugins.
- **Structural Precision Parsing (Not Naive Grep):** Multi-stage Dockerfile runtime analysis (`FROM scratch` aware), per-document multi-YAML Kubernetes parsing (`---` isolated), Terraform brace-scoped `ingress` vs `egress` tracking, token-boundary SAST with block-comment/docstring/string stripping, and 8 SCA lockfile/SBOM formats (`Cargo.lock`, `go.mod`, `go.sum`, `package-lock.json`, `yarn.lock`, `requirements.txt`, `pyproject.toml`, `*.cdx.json`) matched against **50 curated offline CVEs**.
- **Enterprise CI & Auditability:** Project configuration (`.gramfuzz.toml`), path exclusions (`.gramfuzzignore`), transparent inline suppressions (`gramfuzz:ignore RULE-ID`), baseline suppression & scan diffing, CI severity/coverage gates, and tamper-evident **SHA-256 hash-chained `audit.jsonl`** logs.
- **Rich Reporting, GitHub Code Scanning SARIF & Live Rescan Dashboard:** Exports **SARIF 2.1.0** (with `security-severity` CVSS scores & Markdown fix snippets), **CycloneDX 1.5 SBOM**, **interactive self-contained HTML**, **JSON**, **Markdown**, **Sigma YAML exports** (`gramfuzz sigma export`), and a local REST API + dark-mode Web UI with **live `POST /api/v1/rescan`** (`gramfuzz serve --target .`).

---

## Architecture

```mermaid
flowchart LR
    CLI["gramfuzz CLI & Web UI (Go 1.23 stdlib)"]
    CFG[".gramfuzz.toml & .gramfuzzignore"]
    SCHED["DAG Task Scheduler"]
    PASSIVE["Passive Compliance (TLS / HTTP / DNS)"]
    POLICY["Policy Gates, Baselines & Diff"]
    AUDIT["SHA-256 Hash-Chained audit.jsonl"]
    REPORT["SARIF 2.1.0 / CycloneDX 1.5 / HTML / JSON / MD"]
    CORE["gramfuzz-core Engine (Rust std)"]
    KB["Offline KB (50 OSV/GHSA/RUSTSEC, D3FEND, 7 Sigma)"]
    MOD["11 Module Manifests + Custom TOML Rules"]
    PLUG["Plugin Sandbox (Rust WASM 1.0 VM + Isolated RPC)"]

    CFG --> CLI
    CLI --> SCHED
    SCHED --> PASSIVE
    SCHED <-->|"JSON-RPC 2.0 + Proto3 v1"| CORE
    CORE --> KB
    CORE --> MOD
    CORE --> PLUG
    SCHED --> POLICY
    POLICY --> REPORT
    CLI --> AUDIT
```

---

## Defensive Modules (`modules/*/manifest.toml`)

| Module ID | Category | Frameworks | Focus Area |
|---|---|---|---|
| `secrets-scanner` | AppSec | OWASP A07, CIS AWS 1.16 | AWS keys, GitHub PATs, Slack/Telegram tokens, Stripe keys, DB URIs with passwords, PEM private keys, JWTs, high-entropy assignments (always redacted) |
| `sast-code-patterns` | AppSec | OWASP A02/A03/A08, Rust Safety | Python (`eval`, `pickle`, `yaml.load`, `shell=True`, `verify=False`, f-string SQL, `mktemp`, MD5/SHA1), JS/TS (`eval`, `innerHTML`, `rejectUnauthorized`, `exec`), Go (`InsecureSkipVerify`, `fmt.Sprintf` SQL, MD5/SHA1), Rust (`unsafe` review) |
| `bot-config-audit` | Bots | OWASP A05/A08, OWASP LLM08 | Telegram/Discord/Slack/LLM bot configs: disabled webhook signatures, empty webhook secrets, `DEBUG=true`, wildcard CORS/admins, unrestricted LLM tools |
| `iac-docker` | IaC | CIS Docker 4.x / 5.x | Multi-stage non-root `USER`, pinned tags, `HEALTHCHECK`, secrets in `ENV`/`ARG`, `privileged`, `docker.sock`, `host` network, `0.0.0.0` DB binds |
| `iac-kubernetes` | Cloud-Native | CIS K8s, PSS Restricted | Per-document `privileged`, host namespaces, `hostPath`, dangerous caps (`SYS_ADMIN`, `ALL`), SA token automount, `readOnlyRootFilesystem`, limits, wildcard `ClusterRole` |
| `iac-terraform` | Cloud | CIS AWS 1.x / 2.x / 5.x | Public S3 ACL, ingress `0.0.0.0/0` (egress-aware), IMDSv1 (`http_tokens=optional`), unencrypted RDS/EBS, `publicly_accessible = true`, wildcard IAM |
| `cicd-hardening` | Supply Chain | SLSA L2/L3, CIS Supply Chain | Unpinned GitHub Actions, missing/`write-all` permissions, `pull_request_target`, event expression injection, disabled TLS verify |
| `web-config-audit` | Web | OWASP ASVS 14.4, RFC 8996 | Missing HSTS/CSP/nosniff/XFO, deprecated TLS 1.0/1.1, `server_tokens on`, `autoindex on` |
| `sca-sbom-osv` | Supply Chain | CycloneDX 1.5, OWASP A06 | Parses 8 lockfile/SBOM formats and matches SemVer ranges against 50 curated offline advisories |
| `blue-detection-matrix` | Blue Team | ATT&CK Mitigations, D3FEND, Sigma | Maps gaps to `M1xxx` mitigations, `D3-*` techniques, and Sigma rules with coverage score |
| `passive-compliance` | Compliance | OWASP ASVS 14.4, RFC 7208/7489 | Opt-in read-only TLS cert/version, HSTS `max-age`, HTTP security headers/cookies, and DNS SPF/DMARC checks |

---

## Quick Start

### 1. Build From Source (100% Offline)

```bash
# Build Rust core, WASM plugin, Go RPC plugin, and Go orchestrator
make build

# Run full self-diagnostics (handshake, Rust->Go Proto3 wire parity, KB, modules, plugins)
./bin/gramfuzz doctor --plugins plugins
```

### 2. Run a Full Audit With Reports & Tamper-Evident Audit Log

```bash
# Scaffold starter .gramfuzz.toml and .gramfuzzignore
./bin/gramfuzz init .

# Scan repository with built-in analyzers, custom TOML rules, and verified WASM/RPC plugins
./bin/gramfuzz scan samples \
  --format all \
  --out out/e2e \
  --rules samples/custom-rules \
  --plugins plugins \
  --audit-log out/e2e/audit.jsonl

# Generate CycloneDX 1.5 SBOM & search offline CVE Knowledge Base
./bin/gramfuzz sbom samples --out out/e2e/sbom.cdx.json
./bin/gramfuzz kb search CVE-2024-45337

# Export Blue Team Sigma YAML rules & verify tamper-evident SHA-256 hash chain
./bin/gramfuzz sigma export --out out/e2e/sigma
./bin/gramfuzz audit-verify out/e2e/audit.jsonl

# Launch local SecOps REST API & Dark-Mode Web Dashboard with Live Rescan
./bin/gramfuzz serve --addr 127.0.0.1:8088 --report out/e2e/report.json --target samples --plugins plugins
```

### 3. CI Policy Gates, Baselines & Inline Suppressions

```bash
# Record accepted findings into a deterministic fingerprint baseline
./bin/gramfuzz baseline create out/e2e/report.json --out .gramfuzz-baseline.json

# Fail CI only on NEW High/Critical findings not in baseline
./bin/gramfuzz scan . --baseline .gramfuzz-baseline.json --fail-on high --out out/ci

# Compare two scan runs (new vs fixed vs unchanged)
./bin/gramfuzz diff out/old/report.json out/new/report.json
```

Inline suppressions are supported transparently on the same line or preceding line and tracked in `inline_suppressed`:

```python
digest = hashlib.md5(b"non-crypto-cache-key").hexdigest()  # gramfuzz:ignore SAST-PY-WEAK-HASH
```

### 4. GitHub Code Scanning Integration (SARIF 2.1.0)

```yaml
- name: Run GramFuzz defensive audit
  run: ./bin/gramfuzz scan . --format sarif --out out/sarif --fail-on high
- name: Upload SARIF to GitHub Security tab
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: out/sarif/report.sarif.json
```

---

## Documentation Index

| Document | Contents |
|---|---|
| [docs/architecture.md](docs/architecture.md) | System design, IPC protocol, Proto3 binary wire format, WASM 1.0 VM, DAG scheduler, security invariants, and threat model |
| [docs/cli-reference.md](docs/cli-reference.md) | Complete CLI subcommand, flag, `.gramfuzz.toml`, exit code, and REST API reference |
| [docs/rules-and-modules.md](docs/rules-and-modules.md) | Full catalog of all 11 modules, every rule ID, CWE mapping, and custom TOML rule authoring guide |
| [docs/plugin-sdk.md](docs/plugin-sdk.md) | Authoring, building, signing (SHA-256), and sandboxing WASM 1.0 and JSON-RPC 2.0 plugins |
| [docs/coverage.md](docs/coverage.md) | Mapping to OWASP, CIS, SLSA, MITRE ATT&CK Mitigations, MITRE D3FEND, and Sigma rules |
| [docs/test-report.md](docs/test-report.md) | Verified Rust/Go test results, native fuzzing, per-package coverage, 6-target cross-compilation, E2E, and self-dogfooding audit |
| [AUTHORS.md](AUTHORS.md) | Project authorship and ownership (**thefear078**) |
| [SECURITY.md](SECURITY.md) | Defensive scope, secret redaction guarantees, and vulnerability disclosure policy |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Developer setup, quality gates, and contribution checklist |

---

## Author & License

- **Author & Maintainer:** [**thefear078**](https://github.com/thefear078) ([github.com/thefear078/GramFuzz](https://github.com/thefear078/GramFuzz))
- **License:** [Apache License 2.0](LICENSE) — selected over MIT for its explicit patent grant, retaliation protection, and enterprise legal clarity.
