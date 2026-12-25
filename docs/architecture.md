# System Architecture — `GramFuzz` v2.0.0

This document describes the technical design, cross-language contract, embedded WebAssembly 1.0 VM, execution model, and security invariants of **GramFuzz** (authored by [**thefear078**](https://github.com/thefear078)).

---

## 1. Architectural Overview

`GramFuzz` splits responsibilities cleanly between two memory-safe, zero-external-dependency runtimes:

- **Rust Core (`core/`, `gramfuzz-core`)**: High-throughput deterministic file walking, cryptographic primitives (SHA-256, HMAC-SHA256, Shannon entropy, secret redaction), SemVer range evaluation, structural static analyzers, custom TOML rule evaluation, and SHA-256 verified WASM 1.0 VM / isolated JSON-RPC plugin execution.
- **Go Orchestrator (`orchestrator/`, `gramfuzz`)**: Ergonomic CLI, `.gramfuzz.toml` configuration management, DAG task scheduler, subprocess lifecycle management, opt-in passive network compliance (TLS/HTTP/DNS), CI policy gates, baseline suppression/diffing, tamper-evident hash-chained audit logging, multi-format report exporters, ANSI TUI, and embedded SecOps Web Dashboard with live rescan.

```mermaid
flowchart TB
    subgraph Go["Go 1.23 Orchestrator (stdlib only)"]
        CLI["cmd/gramfuzz CLI"]
        CFG["internal/config (.gramfuzz.toml)"]
        SCHED["internal/scheduler (DAG)"]
        BRIDGE["internal/bridge (stdio RPC)"]
        PROTO_GO["internal/proto (Proto3 + JSON-RPC)"]
        PASSIVE["internal/passive (TLS/HTTP/DNS)"]
        POLICY["internal/policy (Gates / Baselines / Diff)"]
        AUDIT["internal/audit (SHA-256 Chain)"]
        REPORT["internal/report (SARIF / HTML / JSON / MD)"]
        SERVER["internal/server (REST API + Live Rescan UI)"]
    end

    subgraph Rust["Rust 1.94 Core Workspace (std only)"]
        ENGINE["tf-engine (gramfuzz-core)"]
        PROTO_RS["tf-protocol (Proto3 + JSON-RPC)"]
        RULES["tf-rules (10 Analyzers + Custom TOML)"]
        KB["tf-kb (50 OSV/GHSA + SemVer + D3FEND + 7 Sigma)"]
        PLUGIN["tf-plugin (WASM 1.0 VM + RPC Runner)"]
        CRYPTO["tf-crypto (SHA-256 / HMAC / Redaction)"]
        MODEL["tf-model (Domain + JSON + TOML)"]
    end

    CLI --> CFG
    CLI --> SCHED
    SCHED --> BRIDGE
    SCHED --> PASSIVE
    BRIDGE --> PROTO_GO
    PROTO_GO <-->|"stdin/stdout JSON-RPC 2.0 + Proto3 Wire v1"| PROTO_RS
    PROTO_RS --> ENGINE
    ENGINE --> RULES
    ENGINE --> PLUGIN
    RULES --> KB
    RULES --> CRYPTO
    RULES --> MODEL
    PLUGIN --> CRYPTO
    SCHED --> POLICY
    POLICY --> REPORT
    CLI --> AUDIT
    CLI --> SERVER
```

---

## 2. Versioned Cross-Language Contract (`proto/v1/engine.proto`)

The Go orchestrator and Rust core share a strict, versioned contract (`package gramfuzz.engine.v1`, `protocol_version = "1.0"`):

1. **Control Plane (JSON-RPC 2.0 over newline-delimited stdio):**
   - `engine.handshake` — negotiates `protocol_version` and enumerates supported engine capabilities.
   - `engine.scan` — runs enabled analyzers, custom TOML rules (`rules_path`), verified plugins (`plugins_path`), path exclusions (`exclude_paths`), and inline `gramfuzz:ignore` suppression filtering.
   - `engine.sbom` — parses 8 lockfile/SBOM formats and emits CycloneDX 1.5 JSON.
   - `engine.coverage` — computes Blue Team Sigma/ATT&CK/D3FEND coverage metrics.
   - `engine.verify_plugin` — verifies plugin SHA-256 digest and WASM sandbox invariants.
   - `engine.list_modules` — loads authoritative metadata from `modules/*/manifest.toml`.
   - `engine.kb_summary` & `engine.kb_search` — queries the 50-advisory offline Knowledge Base.
   - `engine.sigma_list` — returns full YAML definitions of all loaded Sigma rules.
2. **Binary Wire Format (Proto3 Parity & Fuzz Hardening):**
   - Both `tf-protocol` (Rust) and `internal/proto` (Go) implement identical Proto3 varint, 64-bit IEEE-754 fixed, and length-delimited encoders/decoders matching field numbers `1..14` in `proto/v1/engine.proto`, skipping unknown fields for forward compatibility.
   - Hardened against integer-wraparound length attacks via unsigned remaining-byte bounds checks and continuously verified by `TestCrossLanguageRustProto3Vector`, `FuzzDecodeFindingProto`, and `gramfuzz doctor`.

---

## 3. Embedded Pure-Rust WebAssembly 1.0 VM (`tf-plugin/src/wasm_vm.rs`)

Unlike tools that pull multi-hundred-crate JIT compilers or skip WASM execution offline, `tf-plugin` embeds a self-contained, deterministic **WebAssembly 1.0 MVP bytecode interpreter**:
- **Digest Gate**: Plugin binary SHA-256 must match `plugin.toml` before parsing.
- **Zero Host Imports**: Any WASM module importing WASI or external host functions is rejected at instantiation.
- **Linear Memory Sandbox**: Capped at 64 pages (`4 MiB`), bounds-checked on every `load`/`store` (`WasmTrap: memory access out of bounds`).
- **Instruction Fuel Budget**: Capped at `500,000` instructions per call (`WasmTrap: out of instruction fuel`) and `64` call frames (`WasmTrap: call stack overflow`).

---

## 4. Security Invariants & Self-Threat Model

| Threat | Defensive Control Implemented |
|---|---|
| **Secret leakage into reports or logs** | Every matched credential passes through `tf_crypto::redact_secret()` or `redact_db_uri()` before leaving `tf-rules`. Audit logs never record file contents or evidence literals. |
| **Tampered or supply-chain-compromised plugins** | Live SHA-256 verification before loading WASM or spawning RPC plugins. |
| **Malicious WASM infinite loops or OOB reads** | Deterministic instruction fuel metering, call-depth limit, and linear memory bounds checks in `wasm_vm.rs`. |
| **Environment secret theft by RPC plugins** | Subprocess RPC plugins execute with `Command::env_clear()`. |
| **Post-hoc tampering with scan audit logs** | Append-only SHA-256 hash-chained `audit.jsonl` verified by `gramfuzz audit-verify`. |
| **XSS / Clickjacking in reports & dashboard** | HTML reports escape all dynamic strings, use zero external CDNs, and set `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, and `Content-Security-Policy`. |
