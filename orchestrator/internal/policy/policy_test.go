package policy

import (
	"path/filepath"
	"testing"

	"github.com/thefear078/GramFuzz/orchestrator/internal/proto"
)

func TestGateBaselinePersistenceAndDiff(t *testing.T) {
	f1 := proto.Finding{RuleID: "R1", Severity: "critical", Fingerprint: "fp1"}
	f2 := proto.Finding{RuleID: "R2", Severity: "medium", Fingerprint: "fp2"}
	f3 := proto.Finding{RuleID: "R3", Severity: "info", Fingerprint: "fp3"}

	g := Evaluate([]proto.Finding{f1, f2, f3}, proto.CoverageReport{CoveragePercent: 40}, GateConfig{
		FailOn:      "high",
		MaxFindings: 1,
		MinCoverage: 60,
	})
	if g.Passed || len(g.Reasons) != 3 {
		t.Fatalf("expected 3 gate violations (fail-on, max, coverage), got passed=%v reasons=%v", g.Passed, g.Reasons)
	}

	dir := t.TempDir()
	basePath := filepath.Join(dir, "baseline.json")
	base := CreateBaseline([]proto.Finding{f1}, "", "")
	if err := SaveBaseline(basePath, base); err != nil {
		t.Fatalf("SaveBaseline failed: %v", err)
	}
	loaded, err := LoadBaseline(basePath)
	if err != nil {
		t.Fatalf("LoadBaseline failed: %v", err)
	}

	active, sup := ApplyBaseline([]proto.Finding{f1, f2}, loaded)
	if len(sup) != 1 || len(active) != 1 || active[0].Fingerprint != "fp2" {
		t.Fatalf("unexpected baseline filter result: active=%+v sup=%+v", active, sup)
	}

	gAfter := Evaluate(active, proto.CoverageReport{CoveragePercent: 80}, GateConfig{FailOn: "high", MaxFindings: -1})
	if !gAfter.Passed {
		t.Fatal("expected policy gate pass after suppressing critical finding")
	}

	d := Diff([]proto.Finding{f1, f2}, []proto.Finding{f2, f3})
	if len(d.New) != 1 || len(d.Fixed) != 1 || len(d.Unchanged) != 1 {
		t.Fatalf("unexpected diff: %+v", d)
	}
}
