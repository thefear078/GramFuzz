# Engineering Plan — `GramFuzz` v2.0.0

**GramFuzz** (by [**thefear078**](https://github.com/thefear078)) is a strictly defensive, air-gap-ready **Blue Team / AppSec / DevSecOps** security posture, multi-language SAST, SBOM/SCA, passive compliance, and detection engineering platform built on a zero-dependency **Rust core** and a zero-dependency **Go 1.23 orchestrator**.

## Design Guardrails
- **Defensive Only**: Static code/IaC/bot/web config auditing, secret detection with mandatory redaction, SBOM/SCA against offline OSV/GHSA/RUSTSEC advisories, opt-in read-only passive compliance checks, and MITRE ATT&CK Mitigations / D3FEND / Sigma detection engineering.
- **Air-Gapped Ready**: Pure Rust `std` workspace (including an embedded fuel-metered WebAssembly 1.0 VM) and pure Go 1.23 stdlib orchestrator — zero external registry fetches required at build or runtime.
- **Integrity & Auditability**: SHA-256 verified WASM & JSON-RPC plugins, deterministic finding fingerprints, baseline suppression, CI policy gates, and tamper-evident SHA-256 hash-chained `audit.jsonl` logs.

## Completed Milestones
1. **Contract & Core (`proto/v1/engine.proto`, `core/`)**: 7 Rust crates (`tf-crypto`, `tf-model`, `tf-protocol`, `tf-kb`, `tf-rules`, `tf-plugin` + `wasm_vm`, `tf-engine`).
2. **Knowledge Base, Modules & Plugins (`kb/`, `modules/`, `plugins/`, `samples/`)**: 50 curated advisories, 9 ATT&CK Mitigations, 6 D3FEND controls, 7 Sigma rules, 11 module manifests, compiled `wasm32-unknown-unknown` plugin, Go RPC plugin, and synthetic fixtures.
3. **Go Orchestrator (`orchestrator/`)**: Cross-language Proto3 wire codec + native Go fuzzing, Rust stdio bridge, DAG scheduler, `.gramfuzz.toml`, passive TLS/HTTP/DNS compliance auditor, policy gates & baseline diffing, hash-chained audit trail, SARIF 2.1.0 / CycloneDX 1.5 / HTML / JSON / Markdown exporters, ANSI TUI, and embedded SecOps Web Dashboard with live `POST /api/v1/rescan`.
4. **Verification & Release**: 39 Rust tests, 11/11 Go tested packages, 123k+ native fuzz executions, 6-target cross-compilation, zero-finding self-dogfooding audit, Docker/CI packaging, and full English documentation.
