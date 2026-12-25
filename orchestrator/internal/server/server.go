// Package server provides a local REST API (/api/v1/*) and embedded
// dark-mode SecOps Web Dashboard supporting live rescans, SBOM inspection,
// filtered findings queries, and Sigma YAML rule browsing.
package server

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"sync"

	"github.com/thefear078/GramFuzz/orchestrator/internal/proto"
	"github.com/thefear078/GramFuzz/orchestrator/internal/report"
)

type SigmaRule struct {
	ID       string   `json:"id"`
	Title    string   `json:"title"`
	Level    string   `json:"level"`
	Category string   `json:"category"`
	Tags     []string `json:"tags"`
	Path     string   `json:"path"`
	YAML     string   `json:"yaml"`
}

type State struct {
	Version  string
	Report   report.FullReport
	Modules  []proto.ModuleDescriptor
	KBSum    proto.KBSummaryResponse
	Sigma    []SigmaRule
	RescanFn func(ctx context.Context) (report.FullReport, error)
}

func NewHandler(initial State) http.Handler {
	var mu sync.RWMutex
	st := initial
	mux := http.NewServeMux()

	mux.HandleFunc("/api/v1/health", func(w http.ResponseWriter, _ *http.Request) {
		mu.RLock()
		ver := st.Version
		canRescan := st.RescanFn != nil
		mu.RUnlock()
		writeJSON(w, http.StatusOK, map[string]any{
			"status":     "ok",
			"service":    "GramFuzz",
			"version":    ver,
			"can_rescan": canRescan,
		})
	})
	mux.HandleFunc("/api/v1/report", func(w http.ResponseWriter, _ *http.Request) {
		mu.RLock()
		rep := st.Report
		mu.RUnlock()
		writeJSON(w, http.StatusOK, rep)
	})
	mux.HandleFunc("/api/v1/findings", func(w http.ResponseWriter, r *http.Request) {
		sev := strings.ToLower(r.URL.Query().Get("severity"))
		mod := strings.ToLower(r.URL.Query().Get("module"))
		mu.RLock()
		findings := st.Report.Findings
		mu.RUnlock()
		out := make([]proto.Finding, 0, len(findings))
		for _, f := range findings {
			if sev != "" && strings.ToLower(f.Severity) != sev {
				continue
			}
			if mod != "" && strings.ToLower(f.ModuleID) != mod {
				continue
			}
			out = append(out, f)
		}
		writeJSON(w, http.StatusOK, out)
	})
	mux.HandleFunc("/api/v1/sbom", func(w http.ResponseWriter, _ *http.Request) {
		mu.RLock()
		comps := st.Report.Components
		mu.RUnlock()
		writeJSON(w, http.StatusOK, comps)
	})
	mux.HandleFunc("/api/v1/modules", func(w http.ResponseWriter, _ *http.Request) {
		mu.RLock()
		mods := st.Modules
		mu.RUnlock()
		writeJSON(w, http.StatusOK, mods)
	})
	mux.HandleFunc("/api/v1/kb", func(w http.ResponseWriter, _ *http.Request) {
		mu.RLock()
		kb := st.KBSum
		mu.RUnlock()
		writeJSON(w, http.StatusOK, kb)
	})
	mux.HandleFunc("/api/v1/sigma", func(w http.ResponseWriter, _ *http.Request) {
		mu.RLock()
		rules := st.Sigma
		mu.RUnlock()
		writeJSON(w, http.StatusOK, rules)
	})
	mux.HandleFunc("/api/v1/coverage", func(w http.ResponseWriter, _ *http.Request) {
		mu.RLock()
		cov := st.Report.Coverage
		mu.RUnlock()
		writeJSON(w, http.StatusOK, cov)
	})
	mux.HandleFunc("/api/v1/rescan", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
			return
		}
		mu.RLock()
		fn := st.RescanFn
		mu.RUnlock()
		if fn == nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "live rescan disabled (pass --target)"})
			return
		}
		rep, err := fn(r.Context())
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		mu.Lock()
		st.Report = rep
		mu.Unlock()
		writeJSON(w, http.StatusOK, rep)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'self' 'unsafe-inline'")
		_, _ = w.Write([]byte(dashboardHTML))
	})

	return mux
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

const dashboardHTML = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>GramFuzz — SecOps Dashboard</title>
<style>
  body { margin:0; font-family:system-ui,sans-serif; background:#0b1020; color:#e6edf7; }
  header { padding:18px 28px; background:#0f172a; border-bottom:1px solid #243252; display:flex; justify-content:space-between; align-items:center; gap:12px; }
  main { max-width:1280px; margin:24px auto; padding:0 20px 48px; }
  .grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(170px,1fr)); gap:14px; }
  .card { background:#121a30; border:1px solid #243252; border-radius:10px; padding:16px; }
  .lbl { color:#93a4c3; font-size:11px; text-transform:uppercase; }
  .val { font-size:26px; font-weight:700; margin-top:4px; }
  table { width:100%; border-collapse:collapse; margin-top:14px; background:#121a30; border-radius:10px; overflow:hidden; }
  th, td { padding:10px 12px; border-bottom:1px solid #243252; text-align:left; font-size:13px; }
  th { color:#93a4c3; background:#0f172a; font-size:11px; text-transform:uppercase; }
  pre { background:#0a0f1d; border:1px solid #243252; border-radius:8px; padding:12px; overflow:auto; font-size:12px; color:#cbd5e1; }
  .btn { background:#1d2d50; border:1px solid #3b82f6; color:#e6edf7; padding:7px 14px; border-radius:8px; cursor:pointer; font-weight:600; }
  .btn:disabled { opacity:.5; cursor:not-allowed; }
  h3 { margin-top:28px; }
</style></head>
<body>
<header>
  <div><strong>GramFuzz</strong> — Local Defensive SecOps Dashboard</div>
  <div><span id="status" style="margin-right:12px;color:#93a4c3;font-size:13px"></span><button class="btn" id="rescanBtn" disabled>Run Live Rescan</button></div>
</header>
<main>
  <div class="grid" id="kpis"></div>
  <h3>Active Findings</h3>
  <table><thead><tr><th>Severity</th><th>Rule</th><th>Location</th><th>Title</th></tr></thead><tbody id="findings"></tbody></table>
  <h3>SBOM Inventory</h3>
  <table><thead><tr><th>Ecosystem</th><th>Package</th><th>Version</th><th>PURL</th></tr></thead><tbody id="sbom"></tbody></table>
  <h3>Sigma Detection Rules (Blue Team)</h3>
  <div id="sigma"></div>
  <h3>Loaded Defensive Modules</h3>
  <table><thead><tr><th>ID</th><th>Category</th><th>Risk</th><th>Name</th></tr></thead><tbody id="mods"></tbody></table>
</main>
<script>
function esc(s){ return String(s||'').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }
function loadAll(){
  Promise.all([
    fetch('/api/v1/health').then(r=>r.json()),
    fetch('/api/v1/report').then(r=>r.json()),
    fetch('/api/v1/kb').then(r=>r.json()),
    fetch('/api/v1/modules').then(r=>r.json()),
    fetch('/api/v1/sigma').then(r=>r.json())
  ]).then(([health, rep, kb, mods, sigma]) => {
    document.getElementById('rescanBtn').disabled = !health.can_rescan;
    const kpis = [
      ['Total Findings', rep.counts ? rep.counts.total : 0],
      ['Critical / High', ((rep.counts?.critical||0) + (rep.counts?.high||0))],
      ['SBOM Packages', (rep.components||[]).length],
      ['Coverage', ((rep.coverage?.coverage_percent||0).toFixed(1) + '%')],
      ['KB Advisories', kb.advisory_count||0],
      ['Sigma Rules', kb.sigma_rule_count||0]
    ];
    document.getElementById('kpis').innerHTML = kpis.map(k => '<div class="card"><div class="lbl">'+k[0]+'</div><div class="val">'+k[1]+'</div></div>').join('');
    document.getElementById('findings').innerHTML = (rep.findings||[]).slice(0,50).map(f => '<tr><td>'+esc(f.severity)+'</td><td><code>'+esc(f.rule_id)+'</code></td><td>'+esc(f.file_path)+':'+f.line+'</td><td>'+esc(f.title)+'</td></tr>').join('') || '<tr><td colspan="4">No findings loaded.</td></tr>';
    document.getElementById('sbom').innerHTML = (rep.components||[]).map(c => '<tr><td>'+esc(c.ecosystem)+'</td><td>'+esc(c.name)+'</td><td>'+esc(c.version)+'</td><td><code>'+esc(c.purl)+'</code></td></tr>').join('') || '<tr><td colspan="4">No SBOM components loaded.</td></tr>';
    document.getElementById('sigma').innerHTML = (sigma||[]).map(s => '<details class="card" style="margin-bottom:8px"><summary><strong>'+esc(s.id)+'</strong> — '+esc(s.title)+' ('+esc(s.level)+')</summary><pre>'+esc(s.yaml)+'</pre></details>').join('') || '<div class="card">No Sigma rules loaded.</div>';
    document.getElementById('mods').innerHTML = (mods||[]).map(m => '<tr><td>'+esc(m.id)+'</td><td>'+esc(m.category)+'</td><td>'+esc(m.risk)+'</td><td>'+esc(m.name)+'</td></tr>').join('');
  });
}
document.getElementById('rescanBtn').addEventListener('click', () => {
  const st = document.getElementById('status');
  st.textContent = 'Scanning...';
  fetch('/api/v1/rescan', {method:'POST'}).then(r=>r.json()).then(() => {
    st.textContent = 'Updated ' + new Date().toLocaleTimeString();
    loadAll();
  }).catch(e => { st.textContent = 'Error: ' + e; });
});
loadAll();
</script>
</body></html>`
