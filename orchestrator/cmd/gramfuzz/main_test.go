package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLIIntegrationEndToEnd(t *testing.T) {
	// Ensure repo root is cwd so relative bin/, kb/, modules/, samples/, plugins/ resolve
	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	repoRoot, err := filepath.Abs(filepath.Join(origWD, "..", "..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(repoRoot); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chdir(origWD) }()

	t.Setenv("NO_COLOR", "1")
	tmp := t.TempDir()

	if code := runCLI([]string{"version"}); code != 0 {
		t.Fatalf("version failed with %d", code)
	}
	if code := runCLI([]string{"init", tmp}); code != 0 {
		t.Fatalf("init failed with %d", code)
	}
	if code := runCLI([]string{"doctor", "--plugins", "plugins"}); code != 0 {
		t.Fatalf("doctor failed with %d", code)
	}
	if code := runCLI([]string{"modules"}); code != 0 {
		t.Fatalf("modules failed with %d", code)
	}
	if code := runCLI([]string{"kb"}); code != 0 {
		t.Fatalf("kb failed with %d", code)
	}
	if code := runCLI([]string{"kb", "search", "CVE-2024-45337"}); code != 0 {
		t.Fatalf("kb search failed with %d", code)
	}
	if code := runCLI([]string{"sigma", "list"}); code != 0 {
		t.Fatalf("sigma list failed with %d", code)
	}
	if code := runCLI([]string{"sigma", "export", "--out", filepath.Join(tmp, "sigma")}); code != 0 {
		t.Fatalf("sigma export failed with %d", code)
	}

	outDir := filepath.Join(tmp, "out")
	auditFile := filepath.Join(outDir, "audit.jsonl")
	if code := runCLI([]string{"scan", "samples", "--dry-run", "--audit-log", auditFile}); code != 0 {
		t.Fatalf("dry-run scan failed with %d", code)
	}
	if code := runCLI([]string{
		"scan", "samples",
		"--format", "all",
		"--out", outDir,
		"--rules", filepath.Join("samples", "custom-rules"),
		"--plugins", "plugins",
		"--audit-log", auditFile,
	}); code != 0 {
		t.Fatalf("full scan failed with %d", code)
	}

	// Verify real compiled WASM plugin ACTUALLY executed and produced finding in report.json
	repRaw, err := os.ReadFile(filepath.Join(outDir, "report.json"))
	if err != nil {
		t.Fatalf("read report.json: %v", err)
	}
	if !strings.Contains(string(repRaw), "WASM-EXAMPLE_WASM_RULE") {
		t.Fatal("expected live WASM plugin finding WASM-EXAMPLE_WASM_RULE in report.json")
	}
	if !strings.Contains(string(repRaw), "SEC-DB-URI-CREDS") {
		t.Fatal("expected database URI credential finding SEC-DB-URI-CREDS in report.json")
	}

	if code := runCLI([]string{"report", filepath.Join(outDir, "report.json"), "--format", "html", "--out", filepath.Join(tmp, "rerender")}); code != 0 {
		t.Fatalf("report re-render failed with %d", code)
	}

	// Policy fail-on critical must return exit code 1
	if code := runCLI([]string{
		"scan", "samples",
		"--out", filepath.Join(tmp, "out-fail"),
		"--fail-on", "critical",
	}); code != 1 {
		t.Fatalf("expected exit code 1 for --fail-on critical, got %d", code)
	}

	baseFile := filepath.Join(tmp, "baseline.json")
	if code := runCLI([]string{"baseline", "create", filepath.Join(outDir, "report.json"), "--out", baseFile}); code != 0 {
		t.Fatalf("baseline create failed with %d", code)
	}
	supDir := filepath.Join(tmp, "out-sup")
	if code := runCLI([]string{
		"scan", "samples",
		"--baseline", baseFile,
		"--fail-on", "high",
		"--out", supDir,
		"--rules", filepath.Join("samples", "custom-rules"),
		"--plugins", "plugins",
		"--audit-log", auditFile,
	}); code != 0 {
		t.Fatalf("suppressed scan failed with %d", code)
	}
	if code := runCLI([]string{"diff", filepath.Join(outDir, "report.json"), filepath.Join(supDir, "report.json")}); code != 0 {
		t.Fatalf("diff failed with %d", code)
	}
	if code := runCLI([]string{"sbom", "samples", "--out", filepath.Join(tmp, "sbom.cdx.json")}); code != 0 {
		t.Fatalf("sbom failed with %d", code)
	}
	if code := runCLI([]string{"coverage", "samples", "--out", filepath.Join(tmp, "cov.json")}); code != 0 {
		t.Fatalf("coverage failed with %d", code)
	}
	if code := runCLI([]string{"plugin", "verify", filepath.Join("plugins", "example-wasm-rule")}); code != 0 {
		t.Fatalf("plugin verify wasm failed with %d", code)
	}
	if code := runCLI([]string{"audit-verify", auditFile}); code != 0 {
		t.Fatalf("audit-verify failed with %d", code)
	}
	if code := runCLI([]string{"unknown-subcmd"}); code != 2 {
		t.Fatalf("expected usage exit code 2, got %d", code)
	}
}
