package report

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/thefear078/GramFuzz/orchestrator/internal/proto"
)

func TestReportWriters(t *testing.T) {
	dir := t.TempDir()
	scan := proto.ScanResponse{
		ProtocolVersion: "1.0",
		TargetPath:      "samples",
		FilesScanned:    5,
		Findings: []proto.Finding{
			{
				ID:               "SEC-1",
				RuleID:           "SEC-AWS-KEY",
				ModuleID:         "secrets-scanner",
				Title:            "Redacted synthetic key",
				Description:      "Test description",
				Severity:         "critical",
				Score:            9.5,
				FilePath:         "samples/config/bot.env",
				Line:             8,
				EvidenceRedacted: "AKIA***REDACTED***MP",
				Fingerprint:      "fp-1",
				Remediation:      proto.Remediation{Summary: "Rotate key"},
				Defense:          proto.DefenseMapping{CWE: []string{"CWE-798"}, SigmaRefs: []string{"tf-sigma-secrets-001"}},
			},
		},
		Coverage: proto.CoverageReport{CoveragePercent: 66.7, CoveredControls: 4, TotalControls: 6},
	}

	rep := BuildFullReport("1.0.0", scan, 0, false)
	if err := WriteAll(dir, rep, "all"); err != nil {
		t.Fatalf("WriteAll failed: %v", err)
	}

	sarifBytes, err := os.ReadFile(filepath.Join(dir, "report.sarif.json"))
	if err != nil {
		t.Fatal(err)
	}
	var sarif map[string]any
	if err := json.Unmarshal(sarifBytes, &sarif); err != nil {
		t.Fatalf("invalid SARIF JSON: %v", err)
	}
	if sarif["version"] != "2.1.0" {
		t.Fatalf("unexpected SARIF version: %v", sarif["version"])
	}

	htmlBytes, err := os.ReadFile(filepath.Join(dir, "report.html"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(htmlBytes), "GramFuzz") || !strings.Contains(string(htmlBytes), "SEC-AWS-KEY") {
		t.Fatal("HTML report missing expected content")
	}
}
