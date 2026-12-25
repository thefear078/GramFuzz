package tui

import (
	"os"
	"strings"
	"testing"

	"github.com/thefear078/GramFuzz/orchestrator/internal/proto"
	"github.com/thefear078/GramFuzz/orchestrator/internal/report"
)

func TestBadgesAndProgressBar(t *testing.T) {
	t.Setenv("NO_COLOR", "1")
	if b := SeverityBadge("critical"); b != "[CRITICAL]" {
		t.Fatalf("expected plain badge with NO_COLOR, got %q", b)
	}
	if b := SeverityBadge("high"); b != "[HIGH]" {
		t.Fatalf("unexpected high badge: %q", b)
	}
	if b := SeverityBadge("medium"); b != "[MEDIUM]" {
		t.Fatalf("unexpected medium badge: %q", b)
	}
	if b := SeverityBadge("low"); b != "[LOW]" {
		t.Fatalf("unexpected low badge: %q", b)
	}
	if b := SeverityBadge("info"); b != "[INFO]" {
		t.Fatalf("unexpected info badge: %q", b)
	}

	_ = os.Unsetenv("NO_COLOR")
	if b := SeverityBadge("critical"); !strings.Contains(b, "\x1b[") {
		t.Fatalf("expected ANSI escape without NO_COLOR, got %q", b)
	}

	if got := progressBar(-10, 10); got != "[----------]" {
		t.Fatalf("unexpected low clamp: %q", got)
	}
	if got := progressBar(150, 10); got != "[##########]" {
		t.Fatalf("unexpected high clamp: %q", got)
	}
	if got := progressBar(50, 10); got != "[#####-----]" {
		t.Fatalf("unexpected 50%% bar: %q", got)
	}

	t.Setenv("NO_COLOR", "1")
	PrintSummary(report.FullReport{TargetPath: "samples", PolicyPass: true})
	PrintSummary(report.FullReport{TargetPath: "samples", PolicyPass: false})
	PrintModules([]proto.ModuleDescriptor{{ID: "secrets-scanner", Category: "appsec", Risk: "safe", DryRun: true, Name: "Secrets"}})
}
