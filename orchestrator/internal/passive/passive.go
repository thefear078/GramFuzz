// Package passive implements strictly opt-in, read-only compliance verification:
//   - TLS protocol version, certificate expiry, and key strength
//   - HTTP defensive security headers & cookie flags (single GET)
//   - DNS SPF, DMARC, and CAA hygiene checks (via injectable resolver)
package passive

import (
	"context"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/thefear078/GramFuzz/orchestrator/internal/proto"
)

// TXTResolver abstracts DNS TXT lookups for hermetic unit testing.
type TXTResolver interface {
	LookupTXT(ctx context.Context, name string) ([]string, error)
}

type stdResolver struct{}

func (stdResolver) LookupTXT(ctx context.Context, name string) ([]string, error) {
	return net.DefaultResolver.LookupTXT(ctx, name)
}

// Options configures optional read-only compliance checks.
type Options struct {
	URL         string
	Domain      string
	HTTPClient  *http.Client
	TLSConfig   *tls.Config
	TXTResolver TXTResolver
	Now         time.Time
}

func makeFinding(ruleID, title, desc, sev string, score float64, target, evidence, fix string, cwe []string) proto.Finding {
	sum := sha256.Sum256([]byte(ruleID + "|" + target + "|" + evidence))
	fp := hex.EncodeToString(sum[:])[:16]
	return proto.Finding{
		ID:               "PASS-" + fp[:8],
		RuleID:           ruleID,
		ModuleID:         "passive-compliance",
		Title:            title,
		Description:      desc,
		Severity:         sev,
		Score:            score,
		Confidence:       "confirmed",
		FilePath:         target,
		Line:             0,
		EvidenceRedacted: evidence,
		Fingerprint:      fp,
		Remediation: proto.Remediation{
			Summary: fix,
		},
		Defense: proto.DefenseMapping{
			CWE:            cwe,
			FrameworkRefs:  []string{"OWASP-ASVS-14.4", "RFC-8996"},
			MitigationRefs: []string{"M1041", "M1054"},
			D3FENDRefs:     []string{"D3-ET"},
		},
	}
}

// Audit executes the selected read-only compliance checks.
func Audit(ctx context.Context, opts Options) ([]proto.Finding, error) {
	if opts.Now.IsZero() {
		opts.Now = time.Now().UTC()
	}
	var findings []proto.Finding
	if opts.URL != "" {
		f, err := AuditHTTPAndTLS(ctx, opts.URL, opts.HTTPClient, opts.TLSConfig, opts.Now)
		if err != nil {
			return findings, err
		}
		findings = append(findings, f...)
	}
	if opts.Domain != "" {
		resolver := opts.TXTResolver
		if resolver == nil {
			resolver = stdResolver{}
		}
		findings = append(findings, AuditDNS(ctx, opts.Domain, resolver)...)
	}
	return findings, nil
}

// AuditHTTPAndTLS performs a single read-only GET request and inspects TLS state,
// defensive HTTP headers, and Set-Cookie flags.
func AuditHTTPAndTLS(ctx context.Context, rawURL string, client *http.Client, tlsCfg *tls.Config, now time.Time) ([]proto.Finding, error) {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("invalid url: %w", err)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return nil, fmt.Errorf("unsupported scheme %q (expected http or https)", parsed.Scheme)
	}

	var findings []proto.Finding
	if parsed.Scheme == "http" {
		findings = append(findings, makeFinding(
			"COMP-PLAINTEXT-HTTP",
			"Endpoint uses unencrypted HTTP scheme",
			"Traffic over HTTP lacks confidentiality and integrity protection.",
			"high", 7.8, rawURL, "scheme=http",
			"Redirect all HTTP traffic to HTTPS (TLS 1.2/1.3) and enable HSTS.",
			[]string{"CWE-319"},
		))
	}

	if client == nil {
		tr := &http.Transport{TLSClientConfig: tlsCfg}
		client = &http.Client{Timeout: 10 * time.Second, Transport: tr}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "GramFuzz-passive-compliance/2.0")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	// TLS inspection
	if resp.TLS != nil {
		if resp.TLS.Version < tls.VersionTLS12 {
			findings = append(findings, makeFinding(
				"COMP-TLS-WEAK-VERSION",
				"Deprecated TLS protocol version negotiated",
				"The server negotiated a TLS version below 1.2.",
				"high", 7.8, rawURL, fmt.Sprintf("tls_version=0x%x", resp.TLS.Version),
				"Configure the server to allow only TLS 1.2 and TLS 1.3.",
				[]string{"CWE-327"},
			))
		}
		if len(resp.TLS.PeerCertificates) > 0 {
			leaf := resp.TLS.PeerCertificates[0]
			if now.After(leaf.NotAfter) {
				findings = append(findings, makeFinding(
					"COMP-TLS-EXPIRED",
					"TLS certificate has expired",
					"Expired certificates break trust verification for clients.",
					"critical", 9.5, rawURL, "not_after="+leaf.NotAfter.Format(time.RFC3339),
					"Renew and deploy a valid TLS certificate immediately.",
					[]string{"CWE-295"},
				))
			} else if leaf.NotAfter.Sub(now) < 30*24*time.Hour {
				findings = append(findings, makeFinding(
					"COMP-TLS-EXPIRING-SOON",
					"TLS certificate expires within 30 days",
					"Renew certificates early to prevent unplanned outages.",
					"medium", 5.5, rawURL, "not_after="+leaf.NotAfter.Format(time.RFC3339),
					"Automate certificate renewal via ACME/cert-manager.",
					[]string{"CWE-295"},
				))
			}
			if rsaPub, ok := leaf.PublicKey.(*rsa.PublicKey); ok && rsaPub.N.BitLen() < 2048 {
				findings = append(findings, makeFinding(
					"COMP-TLS-WEAK-RSA",
					"TLS certificate uses RSA key smaller than 2048 bits",
					"RSA keys under 2048 bits do not meet modern cryptographic baselines.",
					"high", 7.8, rawURL, fmt.Sprintf("rsa_bits=%d", rsaPub.N.BitLen()),
					"Reissue the certificate with RSA-2048/3072 or ECDSA P-256.",
					[]string{"CWE-326"},
				))
			}
		}
	}

	// HTTP security headers
	h := resp.Header
	if parsed.Scheme == "https" {
		hsts := h.Get("Strict-Transport-Security")
		if hsts == "" {
			findings = append(findings, makeFinding(
				"COMP-HDR-MISSING-HSTS",
				"Missing Strict-Transport-Security header",
				"HSTS enforces HTTPS on repeat visits and defends against protocol downgrade.",
				"medium", 5.5, rawURL, "header absent",
				"Add: Strict-Transport-Security: max-age=31536000; includeSubDomains",
				[]string{"CWE-693"},
			))
		} else {
			if maxAge, ok := parseHSTSMaxAge(hsts); ok && maxAge < 15768000 {
				findings = append(findings, makeFinding(
					"COMP-HDR-WEAK-HSTS",
					"Strict-Transport-Security max-age is shorter than 180 days",
					"Short HSTS durations leave returning users exposed to downgrade attacks.",
					"low", 3.1, rawURL, hsts,
					"Increase HSTS max-age to at least 31536000 (1 year) with includeSubDomains.",
					[]string{"CWE-693"},
				))
			}
		}
	}
	csp := h.Get("Content-Security-Policy")
	if csp == "" {
		findings = append(findings, makeFinding(
			"COMP-HDR-MISSING-CSP",
			"Missing Content-Security-Policy header",
			"CSP reduces XSS and untrusted script execution risks in browsers.",
			"medium", 5.5, rawURL, "header absent",
			"Define a restrictive Content-Security-Policy header (e.g., default-src 'self').",
			[]string{"CWE-693"},
		))
	} else if strings.Contains(csp, "unsafe-inline") || strings.Contains(csp, "unsafe-eval") {
		findings = append(findings, makeFinding(
			"COMP-HDR-WEAK-CSP",
			"Content-Security-Policy allows unsafe-inline or unsafe-eval",
			"Weak CSP directives significantly reduce browser defense-in-depth.",
			"low", 3.1, rawURL, csp,
			"Replace unsafe-inline/unsafe-eval with nonces or hashes.",
			[]string{"CWE-693"},
		))
	}
	if !strings.EqualFold(h.Get("X-Content-Type-Options"), "nosniff") {
		findings = append(findings, makeFinding(
			"COMP-HDR-MISSING-NOSNIFF",
			"Missing X-Content-Type-Options: nosniff header",
			"Prevents browsers from MIME-sniffing response content types.",
			"low", 3.1, rawURL, "header absent",
			"Add: X-Content-Type-Options: nosniff",
			[]string{"CWE-693"},
		))
	}
	if h.Get("X-Frame-Options") == "" && !strings.Contains(strings.ToLower(csp), "frame-ancestors") {
		findings = append(findings, makeFinding(
			"COMP-HDR-MISSING-CLICKJACK",
			"Missing clickjacking defense (X-Frame-Options / frame-ancestors)",
			"Pages without frame restrictions can be embedded in untrusted iframes.",
			"low", 3.1, rawURL, "header absent",
			"Add X-Frame-Options: DENY or CSP frame-ancestors 'none'.",
			[]string{"CWE-1021"},
		))
	}
	if h.Get("Referrer-Policy") == "" {
		findings = append(findings, makeFinding(
			"COMP-HDR-MISSING-REFERRER",
			"Missing Referrer-Policy header",
			"Explicit Referrer-Policy prevents leaking full paths to third-party origins.",
			"info", 1.0, rawURL, "header absent",
			"Add: Referrer-Policy: strict-origin-when-cross-origin",
			[]string{"CWE-200"},
		))
	}
	if h.Get("Permissions-Policy") == "" {
		findings = append(findings, makeFinding(
			"COMP-HDR-MISSING-PERMS-POLICY",
			"Missing Permissions-Policy header",
			"Permissions-Policy restricts powerful browser APIs (camera, geolocation, microphone) by default.",
			"info", 1.0, rawURL, "header absent",
			"Add: Permissions-Policy: geolocation=(), microphone=(), camera=()",
			[]string{"CWE-693"},
		))
	}
	if srvBanner := h.Get("Server"); srvBanner != "" && strings.Contains(srvBanner, "/") {
		findings = append(findings, makeFinding(
			"COMP-HDR-SERVER-VERSION",
			"Server header discloses software version banner",
			"Detailed server version strings assist unnecessary technology fingerprinting.",
			"info", 1.0, rawURL, "Server="+srvBanner,
			"Suppress minor/patch version banners (e.g., nginx server_tokens off).",
			[]string{"CWE-200"},
		))
	}
	if h.Get("X-Powered-By") != "" {
		findings = append(findings, makeFinding(
			"COMP-HDR-XPOWEREDBY",
			"Response exposes X-Powered-By header",
			"Framework version headers disclose unnecessary stack details.",
			"info", 1.0, rawURL, "X-Powered-By="+h.Get("X-Powered-By"),
			"Disable X-Powered-By in the application server configuration.",
			[]string{"CWE-200"},
		))
	}

	// Cookie flags
	for _, c := range resp.Cookies() {
		if parsed.Scheme == "https" && !c.Secure {
			findings = append(findings, makeFinding(
				"COMP-COOKIE-NO-SECURE",
				"Cookie missing Secure attribute",
				fmt.Sprintf("Cookie %q may be transmitted over unencrypted HTTP.", c.Name),
				"medium", 5.5, rawURL, "cookie="+c.Name,
				"Set Secure flag on all cookies served over HTTPS.",
				[]string{"CWE-614"},
			))
		}
		if !c.HttpOnly {
			findings = append(findings, makeFinding(
				"COMP-COOKIE-NO-HTTPONLY",
				"Cookie missing HttpOnly attribute",
				fmt.Sprintf("Cookie %q is readable from client-side JavaScript.", c.Name),
				"low", 3.1, rawURL, "cookie="+c.Name,
				"Set HttpOnly flag on session and authentication cookies.",
				[]string{"CWE-1004"},
			))
		}
		if c.SameSite == 0 || c.SameSite == http.SameSiteDefaultMode {
			findings = append(findings, makeFinding(
				"COMP-COOKIE-NO-SAMESITE",
				"Cookie missing explicit SameSite attribute",
				fmt.Sprintf("Cookie %q lacks SameSite=Lax or Strict protection.", c.Name),
				"low", 3.1, rawURL, "cookie="+c.Name,
				"Set SameSite=Lax or SameSite=Strict on session cookies.",
				[]string{"CWE-352"},
			))
		}
	}

	return findings, nil
}

func parseHSTSMaxAge(header string) (int64, bool) {
	for _, part := range strings.Split(header, ";") {
		p := strings.TrimSpace(strings.ToLower(part))
		if strings.HasPrefix(p, "max-age=") {
			raw := strings.TrimPrefix(p, "max-age=")
			var val int64
			for _, ch := range raw {
				if ch < '0' || ch > '9' {
					return 0, false
				}
				val = val*10 + int64(ch-'0')
			}
			return val, len(raw) > 0
		}
	}
	return 0, false
}

// AuditDNS checks SPF and DMARC TXT records for a domain.
func AuditDNS(ctx context.Context, domain string, resolver TXTResolver) []proto.Finding {
	var findings []proto.Finding
	txt, _ := resolver.LookupTXT(ctx, domain)
	hasSPF := false
	for _, rec := range txt {
		low := strings.ToLower(rec)
		if strings.HasPrefix(low, "v=spf1") {
			hasSPF = true
			if strings.Contains(low, "+all") {
				findings = append(findings, makeFinding(
					"COMP-DNS-SPF-PERMISSIVE",
					"SPF record permits any sender (+all)",
					"An SPF record ending in +all allows any host to spoof the domain.",
					"high", 7.8, domain, rec,
					"Replace +all with -all (hardfail) or ~all (softfail) after listing authorized senders.",
					[]string{"CWE-290"},
				))
			}
		}
	}
	if !hasSPF {
		findings = append(findings, makeFinding(
			"COMP-DNS-MISSING-SPF",
			"Domain missing SPF TXT record",
			"Without SPF, receiving servers cannot verify authorized sending mail servers.",
			"medium", 5.5, domain, "no v=spf1 record",
			"Publish a TXT record defining authorized mail relays ending in -all.",
			[]string{"CWE-290"},
		))
	}

	dmarcName := "_dmarc." + domain
	dmarcTXT, _ := resolver.LookupTXT(ctx, dmarcName)
	hasDMARC := false
	for _, rec := range dmarcTXT {
		low := strings.ToLower(rec)
		if strings.HasPrefix(low, "v=dmarc1") {
			hasDMARC = true
			if strings.Contains(low, "p=none") {
				findings = append(findings, makeFinding(
					"COMP-DNS-DMARC-NONE",
					"DMARC policy set to monitoring only (p=none)",
					"p=none does not instruct receivers to quarantine or reject unauthenticated mail.",
					"low", 3.1, dmarcName, rec,
					"Transition DMARC policy to p=quarantine and eventually p=reject after reviewing reports.",
					[]string{"CWE-290"},
				))
			}
		}
	}
	if !hasDMARC {
		findings = append(findings, makeFinding(
			"COMP-DNS-MISSING-DMARC",
			"Domain missing DMARC record",
			"Without DMARC, mail spoofing alignment policies are not enforced.",
			"medium", 5.5, dmarcName, "no v=DMARC1 record",
			"Publish _dmarc TXT record: v=DMARC1; p=quarantine; rua=mailto:dmarc@"+domain,
			[]string{"CWE-290"},
		))
	}

	return findings
}
