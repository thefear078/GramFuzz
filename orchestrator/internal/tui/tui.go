// Package tui renders concise ANSI terminal summaries and respects NO_COLOR.
package tui

import (
	"fmt"
	"os"
	"strings"

	"github.com/thefear078/GramFuzz/orchestrator/internal/proto"
	"github.com/thefear078/GramFuzz/orchestrator/internal/report"
)

func colorEnabled() bool {
	return os.Getenv("NO_COLOR") == ""
}

func colorize(code, s string) string {
	if !colorEnabled() {
		return s
	}
	return "\x1b[" + code + "m" + s + "\x1b[0m"
}

func SeverityBadge(sev string) string {
	up := strings.ToUpper(sev)
	switch strings.ToLower(sev) {
	case "critical":
		return colorize("1;31", "["+up+"]")
	case "high":
		return colorize("31", "["+up+"]")
	case "medium":
		return colorize("33", "["+up+"]")
	case "low":
		return colorize("36", "["+up+"]")
	default:
		return colorize("90", "["+up+"]")
	}
}

func PrintSummary(rep report.FullReport) {
	fmt.Println(colorize("1;34", "GramFuzz — Defensive Security Audit Summary"))
	fmt.Printf("  Target:    %s (%d files scanned)\n", rep.TargetPath, rep.FilesCount)
	fmt.Printf("  Findings:  %s=%d  %s=%d  %s=%d  %s=%d  %s=%d  (total=%d, baseline=%d, inline=%d)\n",
		colorize("1;31", "CRIT"), rep.Counts.Critical,
		colorize("31", "HIGH"), rep.Counts.High,
		colorize("33", "MED"), rep.Counts.Medium,
		colorize("36", "LOW"), rep.Counts.Low,
		colorize("90", "INFO"), rep.Counts.Info,
		rep.Counts.Total, rep.Suppressed, rep.InlineSuppressed)
	fmt.Printf("  SBOM:      %d components indexed\n", len(rep.Components))
	fmt.Printf("  Coverage:  %s (%.1f%% — %d/%d Sigma controls mapped)\n",
		progressBar(rep.Coverage.CoveragePercent, 20),
		rep.Coverage.CoveragePercent,
		rep.Coverage.CoveredControls,
		rep.Coverage.TotalControls)
	if rep.PolicyPass {
		fmt.Printf("  Policy:    %s\n", colorize("1;32", "PASSED"))
	} else {
		fmt.Printf("  Policy:    %s\n", colorize("1;31", "FAILED"))
	}
}

func PrintModules(mods []proto.ModuleDescriptor) {
	fmt.Println(colorize("1;34", "ID                        CATEGORY       RISK   DRY-RUN  NAME"))
	for _, m := range mods {
		fmt.Printf("%-25s %-14s %-6s %-8v %s\n", m.ID, m.Category, m.Risk, m.DryRun, m.Name)
	}
}

func progressBar(pct float64, width int) string {
	if pct < 0 {
		pct = 0
	}
	if pct > 100 {
		pct = 100
	}
	filled := int((pct / 100.0) * float64(width))
	return "[" + strings.Repeat("#", filled) + strings.Repeat("-", width-filled) + "]"
}
