package proto

import (
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestProto3FindingRoundTrip(t *testing.T) {
	orig := Finding{
		ID:               "TF-100",
		RuleID:           "SEC-AWS-KEY",
		ModuleID:         "secrets-scanner",
		Title:            "Sample redacted finding",
		Description:      "Verifies Go Proto3 binary codec",
		Severity:         "critical",
		Score:            9.5,
		Confidence:       "confirmed",
		FilePath:         "samples/config/bot.env",
		Line:             8,
		EvidenceRedacted: "AKIA***REDACTED***MP",
		Fingerprint:      "abcdef0123456789",
		Remediation: Remediation{
			Summary:    "Move to secret manager",
			FixExample: "vault kv get ...",
			References: []string{"https://owasp.org"},
		},
		Defense: DefenseMapping{
			CWE:            []string{"CWE-798"},
			FrameworkRefs:  []string{"OWASP-A07"},
			MitigationRefs: []string{"M1027"},
			D3FENDRefs:     []string{"D3-CH"},
			SigmaRefs:      []string{"tf-sigma-secrets-001"},
		},
	}

	wire := EncodeFindingProto(orig)
	got, err := DecodeFindingProto(wire)
	if err != nil {
		t.Fatalf("DecodeFindingProto failed: %v", err)
	}
	if got.ID != orig.ID || got.Line != orig.Line || got.Fingerprint != orig.Fingerprint || got.Score != orig.Score {
		t.Fatalf("mismatch: got=%+v want=%+v", got, orig)
	}
	if len(got.Defense.CWE) != 1 || got.Defense.CWE[0] != "CWE-798" {
		t.Fatalf("defense CWE mismatch: %+v", got.Defense)
	}
}

func TestCrossLanguageRustProto3Vector(t *testing.T) {
	candidates := []string{
		filepath.Join("..", "..", "..", "bin", "gramfuzz-core.exe"),
		filepath.Join("..", "..", "..", "target", "release", "gramfuzz-core.exe"),
		filepath.Join("..", "..", "..", "target", "debug", "gramfuzz-core.exe"),
		filepath.Join("..", "..", "..", "bin", "gramfuzz-core"),
		filepath.Join("..", "..", "..", "target", "release", "gramfuzz-core"),
	}
	bin := ""
	for _, c := range candidates {
		if st, err := os.Stat(c); err == nil && !st.IsDir() {
			bin = c
			break
		}
	}
	if bin == "" {
		t.Skip("gramfuzz-core binary not found")
	}
	out, err := exec.Command(bin, "--proto-self-test").Output()
	if err != nil {
		t.Fatalf("--proto-self-test failed: %v", err)
	}
	rawHex := strings.TrimSpace(string(out))
	wire, err := hex.DecodeString(rawHex)
	if err != nil {
		t.Fatalf("invalid hex from rust core: %v", err)
	}
	f, err := DecodeFindingProto(wire)
	if err != nil {
		t.Fatalf("Go failed decoding Rust Proto3 bytes: %v", err)
	}
	if f.ID != "PROTO-001" || f.RuleID != "SEC-AWS-KEY" || f.Line != 4 || f.Severity != "high" {
		t.Fatalf("unexpected decoded Rust finding: %+v", f)
	}
}

func FuzzDecodeFindingProto(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{0x0a, 0x03, 'a', 'b', 'c'})
	f.Add([]byte{0x0a, 0xff, 0xff, 0xff})
	f.Add(EncodeFindingProto(Finding{ID: "F-1", RuleID: "R-1", Line: 42, Score: 7.8}))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = DecodeFindingProto(data)
	})
}
