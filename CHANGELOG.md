# Changelog

All notable changes to **GramFuzz** (maintained by [**thefear078**](https://github.com/thefear078)) are documented in this file.
This project adheres to [Semantic Versioning](https://semver.org/).

## [2.0.0] - 2026-12-25

### Changed
- Re-architected **GramFuzz** as an air-gap-ready, zero-external-dependency **Rust (`core/`) + Go 1.23 (`orchestrator/`)** defensive security posture, multi-language SAST, IaC/bot/web configuration hardening, CycloneDX 1.5 SBOM/SCA, opt-in passive compliance, and Blue-Team detection engineering platform under author **thefear078** ([github.com/thefear078/GramFuzz](https://github.com/thefear078/GramFuzz)).

### Added
- **7-Crate Rust Core Workspace (`core/`, `gramfuzz-core`)**:
  - `tf-crypto`: FIPS 180-4 SHA-256, RFC 2104 HMAC-SHA256, Shannon entropy, mandatory secret redaction (`redact_secret`), and hash-chain primitives.
  - `tf-model`: Domain models + zero-dependency RFC 8259 JSON and TOML codecs.
  - `tf-protocol`: Versioned Proto3 binary wire encoder/decoder matching `proto/v1/engine.proto` + JSON-RPC 2.0 framing.
  - `tf-kb`: SemVer range matcher, **50 curated historical OSV/GHSA/RUSTSEC advisories**, 9 MITRE ATT&CK Mitigations, 6 MITRE D3FEND techniques, and 7 Sigma YAML detection rules.
  - `tf-rules`: Dynamic `modules/*/manifest.toml` catalog + drift-guard test, 10 Rust static analyzers (`secrets-scanner`, `sast-code-patterns`, `bot-config-audit`, `iac-docker`, `iac-kubernetes`, `iac-terraform`, `cicd-hardening`, `web-config-audit`, `sca-sbom-osv`, `blue-detection-matrix`), custom declarative TOML rule packs (`--rules`), `.gramfuzzignore`, and transparent inline `gramfuzz:ignore` suppressions.
  - `tf-plugin`: SHA-256 integrity verifier, **pure-Rust fuel-metered WebAssembly 1.0 virtual machine** (`wasm_vm.rs`, 500k instruction fuel, 4 MiB memory cap, 64-frame call stack cap), and isolated `env_clear()` JSON-RPC 2.0 subprocess plugin runner.
- **Go 1.23 Orchestrator (`orchestrator/`, `gramfuzz`)**:
  - CLI subcommands: `init`, `doctor`, `scan`, `sbom`, `compliance`, `coverage`, `modules`, `kb` (`kb search`), `sigma` (`list` / `export`), `report`, `plugin verify`, `baseline create`, `diff`, `audit-verify`, `serve`, `version`.
  - Concurrent DAG task scheduler (`--dry-run`), `.gramfuzz.toml` loader, opt-in passive TLS/HTTP/cookie/DNS SPF/DMARC compliance auditor, CI policy gates, baseline suppression & deterministic scan diffing, tamper-evident SHA-256 hash-chained `audit.jsonl`, SARIF 2.1.0 (with `security-severity`), CycloneDX 1.5, interactive zero-CDN HTML, JSON, Markdown, ANSI TUI (`NO_COLOR`), and embedded REST API + Web Dashboard with live `POST /api/v1/rescan`.
- **Verification & Packaging**: 39 Rust tests, 11/11 Go tested packages (up to 100% coverage), native Go fuzzing (`FuzzDecodeFindingProto`), 6-target Go cross-compilation (`linux/darwin/windows × amd64/arm64`), multi-stage `Dockerfile`, `docker-compose.yml`, `Makefile`, GitHub Actions CI, and full English documentation suite.
