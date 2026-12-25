// Package policy implements CI policy gates, baseline suppression (feedback loop),
// and deterministic scan diffing.
package policy

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/thefear078/GramFuzz/orchestrator/internal/proto"
)

type GateConfig struct {
	FailOn      string
	MaxFindings int // < 0 means unlimited
	MinCoverage float64
}

type GateResult struct {
	Passed  bool     `json:"passed"`
	Reasons []string `json:"reasons"`
}

func severityRank(sev string) int {
	switch strings.ToLower(sev) {
	case "critical":
		return 5
	case "high":
		return 4
	case "medium", "moderate":
		return 3
	case "low":
		return 2
	case "info":
		return 1
	default:
		return 0
	}
}

// Evaluate enforces severity, finding count, and coverage thresholds.
func Evaluate(findings []proto.Finding, cov proto.CoverageReport, cfg GateConfig) GateResult {
	res := GateResult{Passed: true}
	if cfg.FailOn != "" && strings.ToLower(cfg.FailOn) != "none" {
		threshold := severityRank(cfg.FailOn)
		violations := 0
		for _, f := range findings {
			if severityRank(f.Severity) >= threshold {
				violations++
			}
		}
		if violations > 0 {
			res.Passed = false
			res.Reasons = append(res.Reasons, fmt.Sprintf("%d findings at or above severity %q", violations, cfg.FailOn))
		}
	}
	if cfg.MaxFindings >= 0 && len(findings) > cfg.MaxFindings {
		res.Passed = false
		res.Reasons = append(res.Reasons, fmt.Sprintf("finding count %d exceeds max %d", len(findings), cfg.MaxFindings))
	}
	if cfg.MinCoverage > 0 && cov.CoveragePercent < cfg.MinCoverage {
		res.Passed = false
		res.Reasons = append(res.Reasons, fmt.Sprintf("coverage %.1f%% below minimum %.1f%%", cov.CoveragePercent, cfg.MinCoverage))
	}
	return res
}

type Suppression struct {
	Fingerprint string `json:"fingerprint"`
	RuleID      string `json:"rule_id"`
	Reason      string `json:"reason"`
	Author      string `json:"author"`
	CreatedAt   string `json:"created_at"`
}

type Baseline struct {
	SchemaVersion string        `json:"schema_version"`
	Suppressions  []Suppression `json:"suppressions"`
}

func CreateBaseline(findings []proto.Finding, reason, author string) Baseline {
	if reason == "" {
		reason = "accepted baseline finding"
	}
	if author == "" {
		author = "thefear078"
	}
	ts := time.Now().UTC().Format(time.RFC3339)
	b := Baseline{SchemaVersion: "1.0"}
	for _, f := range findings {
		b.Suppressions = append(b.Suppressions, Suppression{
			Fingerprint: f.Fingerprint,
			RuleID:      f.RuleID,
			Reason:      reason,
			Author:      author,
			CreatedAt:   ts,
		})
	}
	return b
}

func SaveBaseline(path string, b Baseline) error {
	data, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o600)
}

func LoadBaseline(path string) (Baseline, error) {
	var b Baseline
	data, err := os.ReadFile(path)
	if err != nil {
		return b, err
	}
	err = json.Unmarshal(data, &b)
	return b, err
}

// ApplyBaseline filters findings matching baseline fingerprints.
func ApplyBaseline(findings []proto.Finding, b Baseline) (active []proto.Finding, suppressed []proto.Finding) {
	set := make(map[string]bool, len(b.Suppressions))
	for _, s := range b.Suppressions {
		set[s.Fingerprint] = true
	}
	for _, f := range findings {
		if set[f.Fingerprint] {
			suppressed = append(suppressed, f)
		} else {
			active = append(active, f)
		}
	}
	return active, suppressed
}

type DiffResult struct {
	New       []proto.Finding `json:"new"`
	Fixed     []proto.Finding `json:"fixed"`
	Unchanged []proto.Finding `json:"unchanged"`
}

// Diff compares two finding lists deterministically by fingerprint.
func Diff(oldFindings, newFindings []proto.Finding) DiffResult {
	oldMap := make(map[string]proto.Finding, len(oldFindings))
	newMap := make(map[string]proto.Finding, len(newFindings))
	for _, f := range oldFindings {
		oldMap[f.Fingerprint] = f
	}
	for _, f := range newFindings {
		newMap[f.Fingerprint] = f
	}
	var out DiffResult
	for _, f := range newFindings {
		if _, ok := oldMap[f.Fingerprint]; ok {
			out.Unchanged = append(out.Unchanged, f)
		} else {
			out.New = append(out.New, f)
		}
	}
	for _, f := range oldFindings {
		if _, ok := newMap[f.Fingerprint]; !ok {
			out.Fixed = append(out.Fixed, f)
		}
	}
	return out
}
