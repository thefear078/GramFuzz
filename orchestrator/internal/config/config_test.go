package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestScaffoldAndLoad(t *testing.T) {
	dir := t.TempDir()
	if err := Scaffold(dir); err != nil {
		t.Fatalf("Scaffold failed: %v", err)
	}
	cfg, err := Load(filepath.Join(dir, ".gramfuzz.toml"))
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if cfg.FailOn != "high" || cfg.Format != "all" || len(cfg.ExcludePaths) != 3 {
		t.Fatalf("unexpected loaded config: %+v", cfg)
	}
	if _, err := os.Stat(filepath.Join(dir, ".gramfuzzignore")); err != nil {
		t.Fatalf("expected .gramfuzzignore to exist: %v", err)
	}
}

func TestLoadInvalidSyntax(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "bad.toml")
	_ = os.WriteFile(p, []byte("not_a_kv_line\n"), 0o644)
	if _, err := Load(p); err == nil {
		t.Fatal("expected parse error for invalid line")
	}

	p2 := filepath.Join(dir, "badnum.toml")
	_ = os.WriteFile(p2, []byte("max_findings = nope\n"), 0o644)
	if _, err := Load(p2); err == nil {
		t.Fatal("expected error for invalid max_findings")
	}
}
