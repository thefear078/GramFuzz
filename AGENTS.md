# AGENTS.md — Orientation for humans & AI agents

> **Read this first, once.** It is the single source of truth for *how GramFuzz v2.0 is put together*. If something here changes, update this file in the same commit.

**GramFuzz** (by [**thefear078**](https://github.com/thefear078)) is an air-gap-ready, strictly **defensive** security posture, multi-language SAST, IaC/bot/web configuration hardening, CycloneDX 1.5 SBOM/SCA, opt-in passive TLS/HTTP/DNS compliance, and Blue-Team Sigma/MITRE D3FEND/ATT&CK Mitigations platform.

Both the **7-crate Rust workspace (`core/`)** and the **Go 1.23 orchestrator (`orchestrator/`)** rely strictly on standard libraries (**zero external runtime dependencies**).

## The one rule that keeps this maintainable

**The module list lives in `modules/*/manifest.toml`.**

`tf-rules::load_modules` reads `modules/*/manifest.toml` dynamically, and `test_catalog_and_kb_drift_guard` (`core/crates/tf-rules/src/lib.rs`) fails `cargo test` if any module lacks required metadata, violates `risk = "safe"`, or references an unknown Sigma rule or MITRE ATT&CK Mitigation / D3FEND ID in `kb/`.

## Repo map

| Path | Responsibility |
|---|---|
| `core/crates/tf-crypto/` | FIPS 180-4 SHA-256, RFC 2104 HMAC-SHA256, Shannon entropy, mandatory secret redaction, hash-chain math. |
| `core/crates/tf-model/` | Domain models (`Finding`, `Severity`, `ModuleManifest`, `SbomComponent`) + zero-dep JSON & TOML parsers. |
| `core/crates/tf-protocol/` | Proto3 binary wire codec matching `proto/v1/engine.proto` + JSON-RPC 2.0 stdio framing. |
| `core/crates/tf-kb/` | SemVer range matcher, 50 curated offline OSV/GHSA/RUSTSEC advisories, ATT&CK Mitigations, D3FEND, Sigma index. |
| `core/crates/tf-rules/` | Dynamic `manifest.toml` loader + 10 Rust static analyzers + custom TOML rules (`--rules`) + `gramfuzz:ignore`. |
| `core/crates/tf-plugin/` | SHA-256 verifier, fuel-metered pure-Rust **WebAssembly 1.0 VM** (`wasm_vm.rs`), and isolated `env_clear()` RPC runner. |
| `core/crates/tf-engine/` | Binary `gramfuzz-core` (`--serve-stdio`, `--proto-self-test`, standalone subcommands). |
| `orchestrator/cmd/gramfuzz/` | Unified CLI entry point (`gramfuzz`): `init`, `doctor`, `scan`, `sbom`, `compliance`, `coverage`, `modules`, `kb`, `sigma`, `report`, `plugin`, `baseline`, `diff`, `audit-verify`, `serve`, `version`. |
| `orchestrator/internal/` | `proto`, `bridge`, `scheduler` (DAG), `config` (`.gramfuzz.toml`), `passive` (TLS/HTTP/DNS), `policy`, `audit` (SHA-256 chain), `report` (SARIF 2.1.0 / HTML / JSON / MD), `server` (REST API + live rescan Web UI), `tui`. |
| `modules/` | Authoritative `manifest.toml` + `README.md` for all 11 defensive modules. |
| `kb/` | Offline Knowledge Base: `advisories/osv_curated.json`, `mitigations/d3fend_attack.json`, `sigma/*.yml`. |
| `plugins/` | Reference `wasm32-unknown-unknown` plugin (`example-wasm-rule`) and Go JSON-RPC plugin (`example-rpc-plugin`). |
| `proto/v1/` | Versioned `engine.proto` contract (`package gramfuzz.engine.v1`). |
| `samples/` | Synthetic static fixtures for hermetic E2E testing (excluded during self-dogfood scans). |
| `docs/` | `architecture.md`, `cli-reference.md`, `rules-and-modules.md`, `plugin-sdk.md`, `coverage.md`, `test-report.md`, `plan.md`. |

## Build, test, run

```bash
# Rust core + WASM plugin
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --release

# Go orchestrator (pass GOTOOLCHAIN=local when offline)
cd orchestrator
GOTOOLCHAIN=local go vet ./...
GOTOOLCHAIN=local go test -cover -count=1 ./...
GOTOOLCHAIN=local go build -o ../bin/gramfuzz ./cmd/gramfuzz

# End-to-end diagnostics & self-dogfooding
./bin/gramfuzz doctor --plugins plugins
./bin/gramfuzz scan . --exclude samples --fail-on low --out out/dogfood
```

> **Build gotcha (Windows offline proxy):** Always set `GOTOOLCHAIN=local` so Go uses the local Go 1.23 toolchain without hitting `proxy.golang.org`. If C: disk space is low, point `GOCACHE` and `GOTMPDIR` to a folder on `D:`.

## Guardrails

Strictly defensive only: static analysis, secret redaction, SBOM/SCA, read-only compliance checks, and Blue-Team detection coverage. Never add offensive exploits, payload builders, credential scrapers, or detection-evasion code, and never log raw matched secrets.
