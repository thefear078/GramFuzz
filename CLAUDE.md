# CLAUDE.md — Orientation for humans & AI agents

See [AGENTS.md](AGENTS.md) for the complete architectural map, module catalog rules, build/test commands, and defensive security invariants of **GramFuzz v2.0.0** (maintained by [**thefear078**](https://github.com/thefear078)).

## Quick Commands

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cd orchestrator && GOTOOLCHAIN=local go vet ./... && GOTOOLCHAIN=local go test -cover -count=1 ./...
```
