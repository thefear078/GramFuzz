package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/thefear078/GramFuzz/orchestrator/internal/proto"
	"github.com/thefear078/GramFuzz/orchestrator/internal/report"
)

func TestDashboardAllAPIEndpointsAndLiveRescan(t *testing.T) {
	rescanned := false
	h := NewHandler(State{
		Version: "1.2.0",
		Report: report.FullReport{
			Findings: []proto.Finding{
				{ID: "1", RuleID: "SEC-AWS-KEY", ModuleID: "secrets-scanner", Severity: "critical"},
				{ID: "2", RuleID: "SAST-PY-EVAL", ModuleID: "sast-code-patterns", Severity: "high"},
			},
			Components: []proto.Component{{Name: "lodash", Version: "4.17.18", Ecosystem: "npm"}},
			Coverage:   proto.CoverageReport{CoveragePercent: 100, CoveredControls: 7, TotalControls: 7},
		},
		Modules: []proto.ModuleDescriptor{{ID: "secrets-scanner", Name: "Secret Hygiene"}},
		KBSum:   proto.KBSummaryResponse{AdvisoryCount: 50, SigmaRuleCount: 7},
		Sigma:   []SigmaRule{{ID: "tf-sigma-secrets-001", Title: "Secret Detected", Level: "high", YAML: "title: Secret Detected\n"}},
		RescanFn: func(_ context.Context) (report.FullReport, error) {
			rescanned = true
			return report.FullReport{
				TargetPath: "live-target",
				Counts:     report.SeverityCounts{Total: 1, High: 1},
				Findings:   []proto.Finding{{ID: "LIVE-1", RuleID: "WASM-EXAMPLE_WASM_RULE", Severity: "medium"}},
			}, nil
		},
	})

	for _, tc := range []struct {
		method string
		path   string
		status int
		expect string
	}{
		{http.MethodGet, "/api/v1/health", http.StatusOK, `"can_rescan":true`},
		{http.MethodGet, "/api/v1/report", http.StatusOK, `"SEC-AWS-KEY"`},
		{http.MethodGet, "/api/v1/findings?severity=critical", http.StatusOK, `"SEC-AWS-KEY"`},
		{http.MethodGet, "/api/v1/findings?module=sast-code-patterns", http.StatusOK, `"SAST-PY-EVAL"`},
		{http.MethodGet, "/api/v1/sbom", http.StatusOK, `"lodash"`},
		{http.MethodGet, "/api/v1/modules", http.StatusOK, `"secrets-scanner"`},
		{http.MethodGet, "/api/v1/kb", http.StatusOK, `"advisory_count":50`},
		{http.MethodGet, "/api/v1/sigma", http.StatusOK, `"tf-sigma-secrets-001"`},
		{http.MethodGet, "/api/v1/coverage", http.StatusOK, `"coverage_percent":100`},
		{http.MethodGet, "/api/v1/rescan", http.StatusMethodNotAllowed, "POST required"},
		{http.MethodPost, "/api/v1/rescan", http.StatusOK, `"WASM-EXAMPLE_WASM_RULE"`},
		{http.MethodGet, "/missing", http.StatusNotFound, "404"},
	} {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != tc.status || !strings.Contains(rec.Body.String(), tc.expect) {
			t.Errorf("%s %s => %d %s (want %d containing %q)", tc.method, tc.path, rec.Code, rec.Body.String(), tc.status, tc.expect)
		}
	}
	if !rescanned {
		t.Fatal("expected RescanFn to execute on POST /api/v1/rescan")
	}

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Header().Get("X-Frame-Options") != "DENY" || rec.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("unexpected dashboard headers: %d %v", rec.Code, rec.Header())
	}
}
