package passive

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

type mockTXT map[string][]string

func (m mockTXT) LookupTXT(_ context.Context, name string) ([]string, error) {
	return m[name], nil
}

func TestPassiveHTTPAndTLS(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-Powered-By", "DemoFramework/1.0")
		w.Header().Set("Server", "nginx/1.18.0")
		w.Header().Set("Strict-Transport-Security", "max-age=60")
		w.Header().Set("Content-Security-Policy", "default-src 'self' 'unsafe-inline'")
		http.SetCookie(w, &http.Cookie{Name: "session", Value: "dummy"})
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	findings, err := AuditHTTPAndTLS(context.Background(), srv.URL, srv.Client(), nil, time.Now().UTC())
	if err != nil {
		t.Fatalf("AuditHTTPAndTLS failed: %v", err)
	}
	want := map[string]bool{
		"COMP-HDR-WEAK-HSTS":            false,
		"COMP-HDR-WEAK-CSP":             false,
		"COMP-HDR-MISSING-NOSNIFF":      false,
		"COMP-HDR-MISSING-PERMS-POLICY": false,
		"COMP-HDR-SERVER-VERSION":       false,
		"COMP-HDR-XPOWEREDBY":           false,
		"COMP-COOKIE-NO-SECURE":         false,
		"COMP-COOKIE-NO-HTTPONLY":       false,
		"COMP-COOKIE-NO-SAMESITE":       false,
	}
	for _, f := range findings {
		if _, ok := want[f.RuleID]; ok {
			want[f.RuleID] = true
		}
	}
	for rule, found := range want {
		if !found {
			t.Errorf("expected finding %s not emitted", rule)
		}
	}

	// Plaintext HTTP & Audit() entry point with both URL and Domain
	plainSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer plainSrv.Close()
	combined, err := Audit(context.Background(), Options{
		URL:         plainSrv.URL,
		Domain:      "missing.test",
		HTTPClient:  plainSrv.Client(),
		TXTResolver: mockTXT{},
	})
	if err != nil {
		t.Fatalf("Audit failed: %v", err)
	}
	foundPlain := false
	for _, f := range combined {
		if f.RuleID == "COMP-PLAINTEXT-HTTP" {
			foundPlain = true
		}
	}
	if !foundPlain {
		t.Fatal("expected COMP-PLAINTEXT-HTTP for http:// endpoint")
	}
}

func TestPassiveDNSChecks(t *testing.T) {
	res := mockTXT{
		"example.test":        {"v=spf1 +all"},
		"_dmarc.example.test": {"v=DMARC1; p=none"},
	}
	findings := AuditDNS(context.Background(), "example.test", res)
	if len(findings) != 2 {
		t.Fatalf("expected 2 DNS hygiene findings, got %d: %+v", len(findings), findings)
	}
}
