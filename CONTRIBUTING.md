# Contributing to GramFuzz

Thank you for helping improve defensive security engineering in **GramFuzz** ([github.com/thefear078/GramFuzz](https://github.com/thefear078/GramFuzz))!

## Principles

1. **Defensive-Only Guardrail**: All modules, KB entries, Sigma rules, and plugins must remain strictly defensive (auditing, hardening, compliance, SBOM/SCA, detection). No offensive exploits, payload builders, credential scrapers, or evasion techniques.
2. **Zero External Runtime Dependencies**: Both the Rust core workspace and Go orchestrator rely purely on standard libraries so GramFuzz builds and runs completely offline in air-gapped environments.
3. **Secret Hygiene**: Always pass matched credential-like strings through `tf_crypto::redact_secret` before returning findings or writing audit logs.
4. **Single Source of Truth**: Module metadata lives in `modules/<id>/manifest.toml` and is enforced against `kb/` by `test_catalog_and_kb_drift_guard`.

## Local Quality Gates

```bash
# Rust core
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# Go orchestrator (use GOTOOLCHAIN=local when offline)
cd orchestrator
GOTOOLCHAIN=local go vet ./...
GOTOOLCHAIN=local go test -cover -count=1 ./...
```

## Pull Request Checklist

- [ ] Code compiles cleanly with zero warnings.
- [ ] Unit tests cover new analyzer rules or orchestrator behavior.
- [ ] Any new rule references a valid CWE, MITRE ATT&CK Mitigation or D3FEND control, and remediation step.
- [ ] No raw secrets or real keys appear in code, tests, or fixtures.
- [ ] Do not include third-party AI tooling attribution trailers in commit author fields.
