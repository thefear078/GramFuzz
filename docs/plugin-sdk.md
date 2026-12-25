# Plugin SDK & Sandbox Specification — `GramFuzz` v2.0.0

`GramFuzz` supports two cryptographically verified plugin runtimes without requiring third-party runtime dependencies:

1. **WebAssembly (`kind = "wasm"`)**: Compiled to `wasm32-unknown-unknown`, validated by a pure-Rust WASM binary format parser **and executed live inside a fuel-metered, bounds-checked pure-Rust WebAssembly 1.0 virtual machine** (`tf-plugin/src/wasm_vm.rs`) with a 500,000-instruction fuel budget, 4 MiB linear memory cap, 64-frame call stack cap, and zero external host imports.
2. **Isolated Subprocess JSON-RPC 2.0 (`kind = "rpc"`)**: Any native executable speaking newline-delimited JSON-RPC 2.0 over stdin/stdout, executed with a cleared environment (`Command::env_clear()`).

---

## 1. Mandatory Integrity Verification (`plugin.toml`)

Every plugin directory MUST include a `plugin.toml` manifest with an exact lowercase SHA-256 digest of its entry binary:

```toml
id = "example-wasm-rule"
name = "Example WASM Debug Marker Rule"
version = "1.0.0"
kind = "wasm"
entry = "example_wasm_rule.wasm"
sha256 = "36a999e1bac1c71f1b8e3baec3e85bb366ecd59e21ecdb84490f48644f930f3b"
capabilities = ["line-check"]
```

If the binary's computed SHA-256 differs by even one bit from `plugin.toml`, `GramFuzz` rejects the plugin before inspecting or executing it.

Verify any plugin with:

```bash
./bin/gramfuzz plugin verify plugins/example-wasm-rule
```

---

## 2. WebAssembly Plugin ABI (`kind = "wasm"`)

### Required Exports
- `tf_plugin_api_version() -> u32` — must return `1`.
- `tf_check_line(ptr: *const u8, len: usize) -> u32` — returns `1` when a defensive rule triggers, `0` otherwise.

### Sandbox Import Policy
- Imports are parsed from WASM section `#2` (Import Section).
- WASI (`wasi_snapshot_preview1`) or arbitrary host filesystem/network imports are rejected at verification and VM instantiation time.

### Building & Signing a Rust WASM Plugin

```bash
cargo build --manifest-path plugins/example-wasm-rule/Cargo.toml \
  --target wasm32-unknown-unknown --release
cp plugins/example-wasm-rule/target/wasm32-unknown-unknown/release/example_wasm_rule.wasm \
  plugins/example-wasm-rule/example_wasm_rule.wasm
sha256sum plugins/example-wasm-rule/example_wasm_rule.wasm
```

---

## 3. Subprocess JSON-RPC 2.0 Plugin ABI (`kind = "rpc"`)

RPC plugins are spawned with `env_clear()` (no host secrets inherited) and receive newline-delimited JSON-RPC 2.0 requests on `stdin`:

### Request: `plugin.analyze`

```json
{"jsonrpc":"2.0","id":1,"method":"plugin.analyze","params":{"target_path":"/path/to/repo"}}
```

### Response

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "result": {
    "findings": [
      {
        "rule_id": "PLG-MISSING-SECURITY-MD",
        "title": "Target directory missing SECURITY.md disclosure policy",
        "description": "A SECURITY.md file documents responsible vulnerability disclosure.",
        "severity": "info",
        "file_path": "SECURITY.md",
        "line": 1,
        "evidence_redacted": "file absent",
        "remediation": "Add SECURITY.md to repository root.",
        "cwe": ["CWE-1059"]
      }
    ]
  }
}
```

See `plugins/example-wasm-rule/src/lib.rs` and `plugins/example-rpc-plugin/main.go` for complete reference implementations.
