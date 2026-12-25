package audit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAuditChainAndTamperDetection(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "audit.jsonl")

	if _, err := Append(p, Entry{Action: "scan", Target: "samples", FindingCount: 10, PolicyPassed: false}); err != nil {
		t.Fatalf("append 1 failed: %v", err)
	}
	if _, err := Append(p, Entry{Action: "scan", Target: "samples", FindingCount: 0, PolicyPassed: true}); err != nil {
		t.Fatalf("append 2 failed: %v", err)
	}
	n, err := Verify(p)
	if err != nil || n != 2 {
		t.Fatalf("expected 2 valid entries, got n=%d err=%v", n, err)
	}

	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	tampered := strings.Replace(string(raw), `"finding_count":10`, `"finding_count":0`, 1)
	if err := os.WriteFile(p, []byte(tampered), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(p); err == nil {
		t.Fatal("expected tampering error on modified audit log")
	}
}
