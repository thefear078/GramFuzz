## Summary
Describe the defensive improvement or bug fix.

## Verification Checklist
- [ ] `cargo fmt --all -- --check`
- [ ] `cargo clippy --workspace --all-targets -- -D warnings`
- [ ] `cargo test --workspace`
- [ ] `go vet ./...` and `go test -count=1 ./...`
- [ ] Strictly defensive (no offensive exploit or evasion code)
- [ ] No raw secrets committed
