// Package report exports defensive scan results to SARIF 2.1.0, CycloneDX 1.5,
// self-contained interactive HTML (with SVG charts, SBOM tab & Blue Team coverage),
// JSON, and Markdown formats.
package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/thefear078/GramFuzz/orchestrator/internal/proto"
)

type FullReport struct {
	Tool             string               `json:"tool"`
	Version          string               `json:"version"`
	GeneratedAt      string               `json:"generated_at"`
	TargetPath       string               `json:"target_path"`
	FilesCount       uint32               `json:"files_scanned"`
	Findings         []proto.Finding      `json:"findings"`
	Suppressed       int                  `json:"suppressed_count"`
	InlineSuppressed uint32               `json:"inline_suppressed"`
	Components       []proto.Component    `json:"components"`
	Coverage         proto.CoverageReport `json:"coverage"`
	Counts           SeverityCounts       `json:"counts"`
	PolicyPass       bool                 `json:"policy_passed"`
}

type SeverityCounts struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	Info     int `json:"info"`
	Total    int `json:"total"`
}

func ComputeCounts(findings []proto.Finding) SeverityCounts {
	var c SeverityCounts
	for _, f := range findings {
		switch strings.ToLower(f.Severity) {
		case "critical":
			c.Critical++
		case "high":
			c.High++
		case "medium":
			c.Medium++
		case "low":
			c.Low++
		default:
			c.Info++
		}
	}
	c.Total = len(findings)
	return c
}

func BuildFullReport(version string, scan proto.ScanResponse, suppressed int, policyPass bool) FullReport {
	return FullReport{
		Tool:             "GramFuzz",
		Version:          version,
		GeneratedAt:      time.Now().UTC().Format(time.RFC3339),
		TargetPath:       scan.TargetPath,
		FilesCount:       scan.FilesScanned,
		Findings:         scan.Findings,
		Suppressed:       suppressed,
		InlineSuppressed: scan.InlineSuppressed,
		Components:       scan.Components,
		Coverage:         scan.Coverage,
		Counts:           ComputeCounts(scan.Findings),
		PolicyPass:       policyPass,
	}
}

func WriteAll(outDir string, rep FullReport, format string) error {
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return err
	}
	f := strings.ToLower(format)
	all := f == "" || f == "all"
	if all || f == "json" {
		if err := WriteJSON(filepath.Join(outDir, "report.json"), rep); err != nil {
			return err
		}
	}
	if all || f == "sarif" {
		if err := WriteSARIF(filepath.Join(outDir, "report.sarif.json"), rep); err != nil {
			return err
		}
	}
	if all || f == "html" {
		if err := WriteHTML(filepath.Join(outDir, "report.html"), rep); err != nil {
			return err
		}
	}
	if all || f == "md" || f == "markdown" {
		if err := WriteMarkdown(filepath.Join(outDir, "report.md"), rep); err != nil {
			return err
		}
	}
	return nil
}

func WriteJSON(path string, rep FullReport) error {
	b, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o644)
}

// WriteSARIF writes a valid SARIF 2.1.0 report compatible with GitHub Code Scanning.
func WriteSARIF(path string, rep FullReport) error {
	ruleSeen := make(map[string]bool)
	var rules []map[string]any
	var results []map[string]any

	for _, f := range rep.Findings {
		if !ruleSeen[f.RuleID] {
			ruleSeen[f.RuleID] = true
			tags := append([]string{"security"}, f.Defense.CWE...)
			tags = append(tags, f.Defense.MitigationRefs...)
			tags = append(tags, f.Defense.D3FENDRefs...)
			helpMD := fmt.Sprintf("**Remediation:** %s", f.Remediation.Summary)
			if f.Remediation.FixExample != "" {
				helpMD += fmt.Sprintf("\n\n**Fix Example:**\n```\n%s\n```", f.Remediation.FixExample)
			}
			rules = append(rules, map[string]any{
				"id":               f.RuleID,
				"name":             f.RuleID,
				"shortDescription": map[string]string{"text": f.Title},
				"fullDescription":  map[string]string{"text": f.Description},
				"help": map[string]string{
					"text":     f.Remediation.Summary,
					"markdown": helpMD,
				},
				"properties": map[string]any{
					"tags":              tags,
					"security-severity": fmt.Sprintf("%.1f", f.Score),
					"precision":         f.Confidence,
				},
			})
		}
		level := "note"
		switch strings.ToLower(f.Severity) {
		case "critical", "high":
			level = "error"
		case "medium":
			level = "warning"
		}
		line := f.Line
		if line == 0 {
			line = 1
		}
		results = append(results, map[string]any{
			"ruleId":  f.RuleID,
			"level":   level,
			"message": map[string]string{"text": fmt.Sprintf("%s — %s", f.Title, f.Remediation.Summary)},
			"locations": []map[string]any{
				{
					"physicalLocation": map[string]any{
						"artifactLocation": map[string]string{"uri": f.FilePath},
						"region":           map[string]any{"startLine": line},
					},
				},
			},
			"partialFingerprints": map[string]string{
				"primaryLocationLineHash": f.Fingerprint,
			},
		})
	}

	sarif := map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []map[string]any{
			{
				"tool": map[string]any{
					"driver": map[string]any{
						"name":    "GramFuzz",
						"version": rep.Version,
						"rules":   rules,
					},
				},
				"results": results,
			},
		},
	}

	b, err := json.MarshalIndent(sarif, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o644)
}

func WriteMarkdown(path string, rep FullReport) error {
	var buf bytes.Buffer
	fmt.Fprintf(&buf, "# GramFuzz Defensive Security Report\n\n")
	fmt.Fprintf(&buf, "- **Target:** `%s`\n", rep.TargetPath)
	fmt.Fprintf(&buf, "- **Version:** `%s`\n", rep.Version)
	fmt.Fprintf(&buf, "- **Generated:** %s\n", rep.GeneratedAt)
	fmt.Fprintf(&buf, "- **Files Scanned:** %d\n", rep.FilesCount)
	fmt.Fprintf(&buf, "- **Inline Suppressions:** %d\n", rep.InlineSuppressed)
	fmt.Fprintf(&buf, "- **SBOM Components:** %d\n", len(rep.Components))
	fmt.Fprintf(&buf, "- **Detection Coverage:** %.1f%% (%d/%d Sigma controls mapped)\n", rep.Coverage.CoveragePercent, rep.Coverage.CoveredControls, rep.Coverage.TotalControls)
	fmt.Fprintf(&buf, "- **Policy Gate:** %v\n\n", map[bool]string{true: "PASSED", false: "FAILED"}[rep.PolicyPass])

	fmt.Fprintf(&buf, "## Severity Summary\n\n")
	fmt.Fprintf(&buf, "| Critical | High | Medium | Low | Info | Total | Baseline Suppressed |\n")
	fmt.Fprintf(&buf, "|---:|---:|---:|---:|---:|---:|---:|\n")
	fmt.Fprintf(&buf, "| %d | %d | %d | %d | %d | %d | %d |\n\n",
		rep.Counts.Critical, rep.Counts.High, rep.Counts.Medium, rep.Counts.Low, rep.Counts.Info, rep.Counts.Total, rep.Suppressed)

	fmt.Fprintf(&buf, "## Findings\n\n")
	fmt.Fprintf(&buf, "| Severity | Rule | Location | Title | Remediation |\n")
	fmt.Fprintf(&buf, "|---|---|---|---|---|\n")
	for _, f := range rep.Findings {
		fmt.Fprintf(&buf, "| **%s** | `%s` | `%s:%d` | %s | %s |\n",
			strings.ToUpper(f.Severity), f.RuleID, f.FilePath, f.Line, f.Title, f.Remediation.Summary)
	}
	return os.WriteFile(path, buf.Bytes(), 0o644)
}

// WriteHTML writes a self-contained, zero-CDN interactive dark-mode SecOps HTML report
// featuring SVG severity bars, tabbed Findings / SBOM / Blue Team views, and JSON export.
func WriteHTML(path string, rep FullReport) error {
	rawJSON, err := json.Marshal(rep)
	if err != nil {
		return err
	}
	escapedTitle := html.EscapeString(rep.TargetPath)
	page := fmt.Sprintf(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>GramFuzz Security Report — %s</title>
<style>
  :root { --bg:#0b1020; --panel:#121a30; --panel2:#0f172a; --border:#243252; --text:#e6edf7; --muted:#93a4c3;
          --crit:#ff4d6d; --high:#ff8c42; --med:#f4c430; --low:#4cc9f0; --info:#8b9bb4; --ok:#2ecc71; --acc:#60a5fa; }
  * { box-sizing:border-box; }
  body { margin:0; font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif; background:var(--bg); color:var(--text); }
  header { padding:22px 32px; border-bottom:1px solid var(--border); background:var(--panel2); display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px; }
  h1 { margin:0; font-size:20px; letter-spacing:.4px; }
  .badge { padding:5px 12px; border-radius:999px; font-size:12px; font-weight:700; text-transform:uppercase; }
  .pass { background:rgba(46,204,113,.15); color:var(--ok); border:1px solid var(--ok); }
  .fail { background:rgba(255,77,109,.15); color:var(--crit); border:1px solid var(--crit); }
  main { max-width:1320px; margin:24px auto; padding:0 24px 48px; }
  .grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(160px,1fr)); gap:14px; margin-bottom:20px; }
  .card { background:var(--panel); border:1px solid var(--border); border-radius:10px; padding:16px; }
  .card .lbl { color:var(--muted); font-size:11px; text-transform:uppercase; letter-spacing:.6px; }
  .card .val { font-size:26px; font-weight:700; margin-top:6px; }
  .tabs { display:flex; gap:8px; margin-bottom:18px; border-bottom:1px solid var(--border); padding-bottom:10px; flex-wrap:wrap; }
  .tab { background:var(--panel); border:1px solid var(--border); color:var(--muted); padding:8px 16px; border-radius:8px; cursor:pointer; font-weight:600; font-size:13px; }
  .tab.active { background:#1d2d50; color:var(--text); border-color:var(--acc); }
  .btn { background:#1d2d50; border:1px solid var(--border); color:var(--text); padding:7px 12px; border-radius:8px; cursor:pointer; font-size:12px; }
  .btn:hover { border-color:var(--acc); }
  .controls { display:flex; gap:10px; flex-wrap:wrap; margin-bottom:16px; }
  input, select { background:var(--panel); border:1px solid var(--border); color:var(--text); padding:8px 12px; border-radius:8px; font-size:14px; }
  input { flex:1; min-width:220px; }
  .finding { background:var(--panel); border:1px solid var(--border); border-radius:10px; padding:14px 16px; margin-bottom:10px; }
  .finding-head { display:flex; justify-content:space-between; align-items:center; gap:10px; flex-wrap:wrap; }
  .sev-critical { border-left:4px solid var(--crit); }
  .sev-high { border-left:4px solid var(--high); }
  .sev-medium { border-left:4px solid var(--med); }
  .sev-low { border-left:4px solid var(--low); }
  .sev-info { border-left:4px solid var(--info); }
  .meta { color:var(--muted); font-size:12px; margin-top:6px; }
  pre { background:#0a0f1d; border:1px solid var(--border); padding:8px 10px; border-radius:6px; overflow:auto; font-size:12px; color:#cbd5e1; white-space:pre-wrap; }
  .tags span { display:inline-block; background:#1c2947; color:#b8c7e0; padding:2px 8px; border-radius:6px; font-size:11px; margin:4px 4px 0 0; }
  table { width:100%%; border-collapse:collapse; background:var(--panel); border:1px solid var(--border); border-radius:10px; overflow:hidden; }
  th, td { padding:10px 12px; border-bottom:1px solid var(--border); text-align:left; font-size:13px; }
  th { background:var(--panel2); color:var(--muted); font-size:11px; text-transform:uppercase; }
  .hidden { display:none; }
</style>
</head>
<body>
<header>
  <div>
    <h1>GramFuzz — Defensive Security Posture Report</h1>
    <div class="meta">Target: %s • Offline Zero-Dependency SecOps Engine</div>
  </div>
  <div style="display:flex;gap:10px;align-items:center">
    <button class="btn" id="dlBtn">Download JSON</button>
    <span class="badge %s">%s</span>
  </div>
</header>
<main>
  <div class="grid" id="kpis"></div>
  <div class="card" style="margin-bottom:20px" id="chartBox"></div>
  <div class="tabs">
    <button class="tab active" data-tab="findings">Findings</button>
    <button class="tab" data-tab="sbom">SBOM Inventory</button>
    <button class="tab" data-tab="defense">Blue Team Coverage</button>
  </div>
  <section id="tab-findings">
    <div class="controls">
      <input id="q" placeholder="Search rule, file, title, CWE, Sigma...">
      <select id="sev">
        <option value="">All severities</option>
        <option value="critical">Critical</option>
        <option value="high">High</option>
        <option value="medium">Medium</option>
        <option value="low">Low</option>
        <option value="info">Info</option>
      </select>
      <select id="mod"><option value="">All modules</option></select>
    </div>
    <div id="list"></div>
  </section>
  <section id="tab-sbom" class="hidden"></section>
  <section id="tab-defense" class="hidden"></section>
</main>
<script>
const REPORT = %s;
function esc(s){ return String(s||'').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }
const kpis = [
  ['Critical', REPORT.counts.critical, '#ff4d6d'],
  ['High', REPORT.counts.high, '#ff8c42'],
  ['Medium', REPORT.counts.medium, '#f4c430'],
  ['Low / Info', REPORT.counts.low + REPORT.counts.info, '#4cc9f0'],
  ['SBOM Components', (REPORT.components || []).length, '#a78bfa'],
  ['Sigma Coverage', REPORT.coverage.coverage_percent.toFixed(1) + '%%', '#2ecc71']
];
document.getElementById('kpis').innerHTML = kpis.map(k =>
  '<div class="card"><div class="lbl">' + k[0] + '</div><div class="val" style="color:' + k[2] + '">' + k[1] + '</div></div>'
).join('');

// Pure SVG horizontal severity distribution bar
const total = Math.max(1, REPORT.counts.total);
const segs = [
  ['Critical', REPORT.counts.critical, '#ff4d6d'],
  ['High', REPORT.counts.high, '#ff8c42'],
  ['Medium', REPORT.counts.medium, '#f4c430'],
  ['Low', REPORT.counts.low, '#4cc9f0'],
  ['Info', REPORT.counts.info, '#8b9bb4']
];
let x = 0;
const rects = segs.map(s => {
  const w = (s[1] / total) * 1000;
  const r = '<rect x="' + x.toFixed(1) + '" y="0" width="' + w.toFixed(1) + '" height="16" fill="' + s[2] + '"><title>' + s[0] + ': ' + s[1] + '</title></rect>';
  x += w;
  return r;
}).join('');
document.getElementById('chartBox').innerHTML =
  '<div class="lbl" style="margin-bottom:8px">Severity Distribution (' + REPORT.counts.total + ' active, ' + (REPORT.suppressed_count||0) + ' baseline suppressed, ' + (REPORT.inline_suppressed||0) + ' inline suppressed)</div>' +
  '<svg viewBox="0 0 1000 16" width="100%%" height="16" style="border-radius:8px;overflow:hidden;background:#0a0f1d">' + rects + '</svg>';

const modSel = document.getElementById('mod');
const mods = [...new Set((REPORT.findings || []).map(f => f.module_id))].sort();
mods.forEach(m => { const o = document.createElement('option'); o.value = m; o.textContent = m; modSel.appendChild(o); });

function renderFindings(){
  const q = document.getElementById('q').value.toLowerCase();
  const sev = document.getElementById('sev').value;
  const mod = modSel.value;
  const rows = (REPORT.findings || []).filter(f => {
    if (sev && f.severity !== sev) return false;
    if (mod && f.module_id !== mod) return false;
    if (!q) return true;
    const blob = [f.rule_id,f.title,f.file_path,f.module_id,(f.defense?.cwe||[]).join(' '),(f.defense?.sigma_refs||[]).join(' ')].join(' ').toLowerCase();
    return blob.includes(q);
  });
  document.getElementById('list').innerHTML = rows.map(f =>
    '<div class="finding sev-' + esc(f.severity) + '">' +
      '<div class="finding-head"><strong>[' + esc(f.severity.toUpperCase()) + '] ' + esc(f.title) + '</strong><span><code>' + esc(f.rule_id) + '</code></span></div>' +
      '<div class="meta">' + esc(f.file_path) + ':' + f.line + ' • module: ' + esc(f.module_id) + ' • fp: ' + esc(f.fingerprint) + '</div>' +
      '<p>' + esc(f.description) + '</p>' +
      '<pre>Evidence: ' + esc(f.evidence_redacted) + '\nRemediation: ' + esc(f.remediation?.summary || '') + (f.remediation?.fix_example ? '\nFix Example: ' + esc(f.remediation.fix_example) : '') + '</pre>' +
      '<div class="tags">' +
        (f.defense?.cwe||[]).map(c => '<span>' + esc(c) + '</span>').join('') +
        (f.defense?.mitigation_refs||[]).map(m => '<span>' + esc(m) + '</span>').join('') +
        (f.defense?.d3fend_refs||[]).map(d => '<span>' + esc(d) + '</span>').join('') +
        (f.defense?.sigma_refs||[]).map(s => '<span>Sigma: ' + esc(s) + '</span>').join('') +
      '</div></div>'
  ).join('') || '<div class="card">No matching findings.</div>';
}

document.getElementById('tab-sbom').innerHTML =
  '<table><thead><tr><th>Ecosystem</th><th>Package</th><th>Version</th><th>PURL</th><th>Source</th></tr></thead><tbody>' +
  ((REPORT.components||[]).map(c => '<tr><td>'+esc(c.ecosystem)+'</td><td><strong>'+esc(c.name)+'</strong></td><td>'+esc(c.version)+'</td><td><code>'+esc(c.purl)+'</code></td><td>'+esc(c.source_file)+'</td></tr>').join('') || '<tr><td colspan="5">No SBOM components detected.</td></tr>') +
  '</tbody></table>';

document.getElementById('tab-defense').innerHTML =
  '<div class="grid">' +
    '<div class="card"><div class="lbl">Recommended Sigma Rules</div><div class="tags" style="margin-top:8px">' + ((REPORT.coverage.recommended_sigma_rules||[]).map(s => '<span>'+esc(s)+'</span>').join('') || 'None') + '</div></div>' +
    '<div class="card"><div class="lbl">MITRE ATT&CK Mitigations</div><div class="tags" style="margin-top:8px">' + ((REPORT.coverage.recommended_mitigations||[]).map(m => '<span>'+esc(m)+'</span>').join('') || 'None') + '</div></div>' +
    '<div class="card"><div class="lbl">High-Risk Domains Requiring Hardening</div><div class="tags" style="margin-top:8px">' + ((REPORT.coverage.uncovered_domains||[]).map(u => '<span>'+esc(u)+'</span>').join('') || 'None') + '</div></div>' +
  '</div>';

document.querySelectorAll('.tab').forEach(btn => btn.addEventListener('click', () => {
  document.querySelectorAll('.tab').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
  ['findings','sbom','defense'].forEach(t => document.getElementById('tab-' + t).classList.toggle('hidden', t !== btn.dataset.tab));
}));
document.getElementById('dlBtn').addEventListener('click', () => {
  const blob = new Blob([JSON.stringify(REPORT, null, 2)], {type: 'application/json'});
  const a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = 'gramfuzz-report.json'; a.click();
});
document.getElementById('q').addEventListener('input', renderFindings);
document.getElementById('sev').addEventListener('change', renderFindings);
modSel.addEventListener('change', renderFindings);
renderFindings();
</script>
</body>
</html>`, escapedTitle, escapedTitle,
		map[bool]string{true: "pass", false: "fail"}[rep.PolicyPass],
		map[bool]string{true: "POLICY PASSED", false: "POLICY FAILED"}[rep.PolicyPass],
		string(rawJSON))

	return os.WriteFile(path, []byte(page), 0o644)
}
