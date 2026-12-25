.PHONY: all build build-core build-wasm build-plugins build-orchestrator test lint e2e cross-compile clean

BIN_DIR := bin
GOTOOLCHAIN := local

all: build

build: build-core build-wasm build-plugins build-orchestrator

build-core:
	cargo build --release
	mkdir -p $(BIN_DIR)
	cp target/release/gramfuzz-core* $(BIN_DIR)/

build-wasm:
	cargo build --manifest-path plugins/example-wasm-rule/Cargo.toml --target wasm32-unknown-unknown --release
	cp plugins/example-wasm-rule/target/wasm32-unknown-unknown/release/example_wasm_rule.wasm plugins/example-wasm-rule/example_wasm_rule.wasm

build-plugins:
	cd plugins/example-rpc-plugin && GOTOOLCHAIN=$(GOTOOLCHAIN) go build -o example-rpc-plugin .

build-orchestrator:
	cd orchestrator && GOTOOLCHAIN=$(GOTOOLCHAIN) go build -o ../$(BIN_DIR)/gramfuzz ./cmd/gramfuzz

test:
	cargo test --workspace
	cd orchestrator && GOTOOLCHAIN=$(GOTOOLCHAIN) go test -v -count=1 ./...

lint:
	cargo fmt --all -- --check
	cargo clippy --workspace --all-targets -- -D warnings
	cd orchestrator && GOTOOLCHAIN=$(GOTOOLCHAIN) go vet ./...

e2e: build
	./$(BIN_DIR)/gramfuzz modules
	./$(BIN_DIR)/gramfuzz kb
	./$(BIN_DIR)/gramfuzz scan samples --format all --out out/e2e --plugins plugins --audit-log out/e2e/audit.jsonl
	./$(BIN_DIR)/gramfuzz sbom samples --out out/e2e/sbom.cdx.json
	./$(BIN_DIR)/gramfuzz audit-verify out/e2e/audit.jsonl

cross-compile:
	mkdir -p dist
	cd orchestrator && GOOS=linux   GOARCH=amd64 GOTOOLCHAIN=$(GOTOOLCHAIN) go build -o ../dist/gramfuzz-linux-amd64 ./cmd/gramfuzz
	cd orchestrator && GOOS=linux   GOARCH=arm64 GOTOOLCHAIN=$(GOTOOLCHAIN) go build -o ../dist/gramfuzz-linux-arm64 ./cmd/gramfuzz
	cd orchestrator && GOOS=darwin  GOARCH=amd64 GOTOOLCHAIN=$(GOTOOLCHAIN) go build -o ../dist/gramfuzz-darwin-amd64 ./cmd/gramfuzz
	cd orchestrator && GOOS=darwin  GOARCH=arm64 GOTOOLCHAIN=$(GOTOOLCHAIN) go build -o ../dist/gramfuzz-darwin-arm64 ./cmd/gramfuzz
	cd orchestrator && GOOS=windows GOARCH=amd64 GOTOOLCHAIN=$(GOTOOLCHAIN) go build -o ../dist/gramfuzz-windows-amd64.exe ./cmd/gramfuzz
	cd orchestrator && GOOS=windows GOARCH=arm64 GOTOOLCHAIN=$(GOTOOLCHAIN) go build -o ../dist/gramfuzz-windows-arm64.exe ./cmd/gramfuzz

clean:
	rm -rf $(BIN_DIR) out dist target plugins/example-wasm-rule/target
