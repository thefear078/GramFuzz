# CLI & REST API Reference — `GramFuzz` v2.0.0

## Exit Codes

| Exit Code | Meaning |
|---:|---|
| `0` | Success (and CI policy gate passed, if enabled) |
| `1` | Runtime error, verification failure, or CI policy gate violation (`--fail-on`, `--max-findings`, `--min-coverage`) |
| `2` | Invalid CLI usage or missing required arguments |

## Environment Variables

| Variable | Effect |
|---|---|
| `NO_COLOR` | When set to any non-empty value, disables ANSI color sequences in terminal output. |
| `GOTOOLCHAIN` | Set to `local` when building/testing Go offline to prevent toolchain auto-downloads. |

---

## Subcommands

### `gramfuzz init [dir]`
Scaffolds a starter `.gramfuzz.toml` configuration file and `.gramfuzzignore` exclusion file in `dir` (defaults to `.`).

### `gramfuzz doctor [--plugins <dir>]`
Runs a full end-to-end runtime health check:
1. Resolves `gramfuzz-core` binary.
2. Verifies JSON-RPC 2.0 handshake and protocol version (`v1.0`).
3. Verifies cross-language **Proto3 binary wire parity** (`gramfuzz-core --proto-self-test` decoded in Go).
4. Loads all 11 module manifests under `modules/`.
5. Loads the offline Knowledge Base (`kb/`).
6. Verifies SHA-256 digests and sandbox constraints for all plugins under `--plugins`.

### `gramfuzz scan <path> [flags]`
Runs static defensive analyzers, custom TOML rule packs, and verified WASM/RPC plugins against `<path>`.

| Flag | Default | Description |
|---|---|---|
| `--config <file>` | auto (`.gramfuzz.toml`) | Path to project TOML configuration file. CLI flags override config values. |
| `--modules <list>` | all | Comma-separated module IDs to run (e.g., `secrets-scanner,sast-code-patterns`). |
| `--rules <dir>` | `""` | Directory of custom declarative `.toml` defensive rules. |
| `--plugins <dir>` | `""` | Directory of SHA-256 verified WASM/RPC plugins. |
| `--exclude <list>` | `""` | Comma-separated relative paths or suffix globs (e.g., `samples,*.min.js`) to exclude in addition to `.gramfuzzignore`. |
| `--format <fmt>` | `all` | Report format: `all`, `json`, `sarif`, `html`, or `md`. |
| `--out <dir>` | `out` | Output directory for generated reports. |
| `--baseline <file>` | `""` | Path to `.gramfuzz-baseline.json` for suppressing accepted fingerprints. |
| `--fail-on <sev>` | `none` | Exit `1` if active findings exist at or above `critical`, `high`, `medium`, or `low`. |
| `--max-findings <n>` | `-1` | Exit `1` if total active findings exceed `n` (`-1` disables limit). |
| `--min-coverage <pct>` | `0` | Exit `1` if Blue Team Sigma detection coverage falls below `<pct>`. |
| `--dry-run` | `false` | Validate DAG plan without running analyzers. |
| `--audit-log <file>` | `""` | Append a SHA-256 hash-chained audit record to `<file>`. |

### `gramfuzz sbom <path> [--out sbom.cdx.json]`
Parses `Cargo.lock`, `go.mod`, `go.sum`, `package-lock.json`, `yarn.lock`, `requirements.txt`, `pyproject.toml`, and `*.cdx.json` into a **CycloneDX 1.5** JSON SBOM with embedded OSV/GHSA/RUSTSEC vulnerability matches.

### `gramfuzz kb [search <query>]`
Displays offline Knowledge Base counts (50 advisories, ATT&CK Mitigations, D3FEND techniques, Sigma rules, supported ecosystems) or searches offline advisories by package name, CVE/GHSA/RUSTSEC alias, CWE, ecosystem, or summary:

```bash
./bin/gramfuzz kb search CVE-2024-45337
./bin/gramfuzz kb search golang
```

### `gramfuzz sigma <list | export --out <dir>>`
Lists all built-in Blue Team Sigma detection rules or exports them as standalone `.yml` files ready for SIEM ingestion.

### `gramfuzz report <report.json> [--format all|html|sarif|md] [--out <dir>]`
Re-renders any existing JSON scan report into SARIF 2.1.0, interactive HTML, or Markdown.

### `gramfuzz compliance [--url <url>] [--domain <domain>] [--format all|json|sarif|html|md] [--out <path>] [--audit-log <file>]`
Opt-in, strictly **read-only** compliance check for owned infrastructure:
- `--url`: Single HTTP `GET` inspecting TLS version, certificate expiry/RSA key strength, HSTS (`max-age >= 15768000`), CSP, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, `Server` version banner, `X-Powered-By`, and `Set-Cookie` attributes (`Secure`, `HttpOnly`, `SameSite`).
- `--domain`: DNS TXT lookup checking SPF (`v=spf1`, rejecting `+all`) and DMARC (`_dmarc.<domain>`, warning on `p=none`).

### `gramfuzz coverage <path> [--out <file>]`
Calculates Blue Team detection coverage and outputs recommended Sigma rules, MITRE ATT&CK Mitigations, and high-risk domains needing hardening.

### `gramfuzz modules`
Lists all defensive modules dynamically loaded from `modules/*/manifest.toml`.

### `gramfuzz plugin verify <plugin-dir>`
Verifies `plugin.toml`, compares actual vs expected SHA-256 digest, and (for WASM plugins) validates `\0asm` binary sections, required exports, and import sandbox rules.

### `gramfuzz baseline create <report.json> [--out .gramfuzz-baseline.json] [--reason <text>]`
Creates a deterministic fingerprint suppression baseline from an existing JSON scan report.

### `gramfuzz diff <old-report.json> <new-report.json>`
Compares two JSON scan reports by finding fingerprint and prints `new`, `fixed`, and `unchanged` counts.

### `gramfuzz audit-verify <audit.jsonl>`
Recomputes every link in a SHA-256 hash-chained `audit.jsonl` file and exits `1` if any line was modified, deleted, or reordered.

### `gramfuzz serve [--addr 127.0.0.1:8088] [--report out/report.json] [--target <dir>] [--plugins <dir>]`
Starts the embedded local REST API and dark-mode SecOps Web Dashboard. Passing `--target` enables live browser-triggered rescans via `POST /api/v1/rescan`.

#### Local REST API Endpoints

| Endpoint | Method | Description |
|---|---|---|
| `/` | `GET` | Embedded SecOps Dashboard HTML UI (strict security headers, zero CDN, Live Rescan button, Sigma YAML browser). |
| `/api/v1/health` | `GET` | Service status, version, and `can_rescan` capability flag. |
| `/api/v1/report` | `GET` | Full loaded JSON scan report. |
| `/api/v1/findings` | `GET` | Findings array; supports optional `?severity=high&module=sast-code-patterns` query filters. |
| `/api/v1/sbom` | `GET` | Extracted SBOM components array. |
| `/api/v1/sigma` | `GET` | All loaded Sigma detection rules including full YAML text. |
| `/api/v1/modules` | `GET` | Loaded defensive module descriptors. |
| `/api/v1/kb` | `GET` | Offline Knowledge Base summary. |
| `/api/v1/coverage` | `GET` | Blue Team detection coverage report. |
| `/api/v1/rescan` | `POST` | Runs a live scan on `--target` via `gramfuzz-core` and atomically updates dashboard state. |

---

## Configuration File (`.gramfuzz.toml`)

```toml
fail_on = "high"
max_findings = -1
min_coverage = 0.0
format = "all"
out_dir = "out"
baseline = ".gramfuzz-baseline.json"
audit_log = "out/audit.jsonl"
plugins_dir = "plugins"
rules_dir = "samples/custom-rules"
enabled_modules = []
exclude_paths = ["vendor", "dist", "build"]
```
