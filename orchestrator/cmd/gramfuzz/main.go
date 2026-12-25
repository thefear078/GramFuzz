package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/thefear078/GramFuzz/orchestrator/internal/audit"
	"github.com/thefear078/GramFuzz/orchestrator/internal/bridge"
	"github.com/thefear078/GramFuzz/orchestrator/internal/config"
	"github.com/thefear078/GramFuzz/orchestrator/internal/passive"
	"github.com/thefear078/GramFuzz/orchestrator/internal/policy"
	"github.com/thefear078/GramFuzz/orchestrator/internal/proto"
	"github.com/thefear078/GramFuzz/orchestrator/internal/report"
	"github.com/thefear078/GramFuzz/orchestrator/internal/scheduler"
	"github.com/thefear078/GramFuzz/orchestrator/internal/server"
	"github.com/thefear078/GramFuzz/orchestrator/internal/tui"
)

const version = "2.0.0"

func main() {
	os.Exit(runCLI(os.Args[1:]))
}

func runCLI(args []string) int {
	if len(args) < 1 {
		printUsage()
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	var err error
	exitCode := 0
	switch args[0] {
	case "version":
		fmt.Printf("GramFuzz v%s (defensive platform; protocol v%s)\n", version, proto.ProtocolVersion)
	case "init":
		err = cmdInit(args[1:])
	case "doctor":
		err = cmdDoctor(ctx, args[1:])
	case "modules":
		err = cmdModules(ctx)
	case "kb":
		err = cmdKB(ctx, args[1:])
	case "sigma":
		err = cmdSigma(ctx, args[1:])
	case "report":
		err = cmdReport(args[1:])
	case "scan":
		exitCode, err = cmdScan(ctx, args[1:])
	case "sbom":
		err = cmdSBOM(ctx, args[1:])
	case "coverage":
		err = cmdCoverage(ctx, args[1:])
	case "compliance":
		err = cmdCompliance(ctx, args[1:])
	case "plugin":
		err = cmdPlugin(ctx, args[1:])
	case "baseline":
		err = cmdBaseline(args[1:])
	case "diff":
		err = cmdDiff(args[1:])
	case "audit-verify":
		err = cmdAuditVerify(args[1:])
	case "serve":
		err = cmdServe(ctx, args[1:])
	default:
		printUsage()
		return 2
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	return exitCode
}

func printUsage() {
	fmt.Println(`GramFuzz — Defensive Security Posture, SBOM/SCA & Blue-Team Platform

Usage:
  gramfuzz init [dir]
  gramfuzz doctor [--plugins plugins]
  gramfuzz scan <path> [flags]
  gramfuzz sbom <path> [--out sbom.cdx.json]
  gramfuzz compliance [--url https://...] [--domain example.com] [--format all|json|sarif|html|md] [--out dir]
  gramfuzz coverage <path> [--out file]
  gramfuzz modules
  gramfuzz kb [search <query>]
  gramfuzz sigma <list|export --out dir>
  gramfuzz report <report.json> [--format all|html|sarif|md] [--out dir]
  gramfuzz plugin verify <plugin-dir>
  gramfuzz baseline create <report.json> --out .gramfuzz-baseline.json
  gramfuzz diff <old-report.json> <new-report.json>
  gramfuzz audit-verify <audit.jsonl>
  gramfuzz serve [--addr 127.0.0.1:8088] [--report report.json] [--target dir]
  gramfuzz version`)
}

func resolveAssetDir(name string) string {
	for _, cand := range []string{name, filepath.Join("..", name), filepath.Join("..", "..", name)} {
		if st, err := os.Stat(cand); err == nil && st.IsDir() {
			return cand
		}
	}
	if exe, err := os.Executable(); err == nil {
		for _, rel := range []string{
			filepath.Join(filepath.Dir(exe), name),
			filepath.Join(filepath.Dir(exe), "..", name),
		} {
			if st, err := os.Stat(rel); err == nil && st.IsDir() {
				return rel
			}
		}
	}
	return name
}

func openBridge(ctx context.Context) (*bridge.Client, proto.HandshakeResponse, error) {
	bin, err := bridge.ResolveCoreBinary()
	if err != nil {
		return nil, proto.HandshakeResponse{}, err
	}
	return bridge.Start(ctx, bin)
}

func cmdInit(args []string) error {
	dir := "."
	if len(args) > 0 && args[0] != "" {
		dir = args[0]
	}
	if err := config.Scaffold(dir); err != nil {
		return err
	}
	fmt.Printf("Scaffolded .gramfuzz.toml and .gramfuzzignore in %s\n", dir)
	return nil
}

func cmdDoctor(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	pluginsDir := fs.String("plugins", resolveAssetDir("plugins"), "directory of plugins to verify")
	if err := fs.Parse(args); err != nil {
		return err
	}

	bin, err := bridge.ResolveCoreBinary()
	if err != nil {
		return err
	}
	fmt.Printf("[OK] Core binary resolved: %s\n", bin)

	// 1. Handshake
	c, hs, err := bridge.Start(ctx, bin)
	if err != nil {
		return err
	}
	defer c.Close()
	fmt.Printf("[OK] RPC handshake: server=%s engine=v%s protocol=v%s (%d capabilities)\n",
		hs.ServerName, hs.EngineVersion, hs.ProtocolVersion, len(hs.Capabilities))

	// 2. Cross-language Proto3 wire test
	rawHex, err := exec.CommandContext(ctx, bin, "--proto-self-test").Output()
	if err != nil {
		return fmt.Errorf("proto self-test failed: %w", err)
	}
	wire, err := hex.DecodeString(strings.TrimSpace(string(rawHex)))
	if err != nil {
		return fmt.Errorf("invalid proto hex: %w", err)
	}
	decoded, err := proto.DecodeFindingProto(wire)
	if err != nil || decoded.ID != "PROTO-001" {
		return fmt.Errorf("proto3 wire parity check failed: err=%v id=%s", err, decoded.ID)
	}
	fmt.Printf("[OK] Proto3 binary wire parity verified (Rust -> Go decoded ID=%s, %d bytes)\n", decoded.ID, len(wire))

	// 3. Modules
	var mods []proto.ModuleDescriptor
	if err := c.Call(ctx, "engine.list_modules", map[string]any{"modules_path": resolveAssetDir("modules")}, &mods); err != nil {
		return err
	}
	fmt.Printf("[OK] Modules catalog loaded: %d defensive modules\n", len(mods))

	// 4. KB
	var kb proto.KBSummaryResponse
	if err := c.Call(ctx, "engine.kb_summary", map[string]any{"kb_path": resolveAssetDir("kb")}, &kb); err != nil {
		return err
	}
	fmt.Printf("[OK] Offline KB loaded: %d advisories, %d mitigations, %d D3FEND, %d Sigma rules\n",
		kb.AdvisoryCount, kb.MitigationCount, kb.D3FENDCount, kb.SigmaRuleCount)

	// 5. Plugins (if directory exists)
	if entries, err := os.ReadDir(*pluginsDir); err == nil {
		verified := 0
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			pdir := filepath.Join(*pluginsDir, e.Name())
			if _, statErr := os.Stat(filepath.Join(pdir, "plugin.toml")); statErr != nil {
				continue
			}
			var ver proto.PluginVerifyResponse
			if err := c.Call(ctx, "engine.verify_plugin", map[string]any{"plugin_dir": pdir}, &ver); err != nil {
				return fmt.Errorf("plugin %s check failed: %w", e.Name(), err)
			}
			if !ver.DigestValid || !ver.SandboxValid {
				return fmt.Errorf("plugin %s failed verification: %v", ver.ID, ver.Errors)
			}
			fmt.Printf("[OK] Plugin verified: %s (%s) sha256=%s...\n", ver.ID, ver.Kind, ver.ActualSHA256[:12])
			verified++
		}
		if verified == 0 {
			fmt.Println("[INFO] No plugins found in plugin directory")
		}
	}

	fmt.Println("All diagnostic checks passed.")
	return nil
}

func cmdModules(ctx context.Context) error {
	c, _, err := openBridge(ctx)
	if err != nil {
		return err
	}
	defer c.Close()
	var mods []proto.ModuleDescriptor
	if err := c.Call(ctx, "engine.list_modules", map[string]any{
		"modules_path": resolveAssetDir("modules"),
	}, &mods); err != nil {
		return err
	}
	tui.PrintModules(mods)
	return nil
}

func cmdKB(ctx context.Context, args []string) error {
	c, _, err := openBridge(ctx)
	if err != nil {
		return err
	}
	defer c.Close()

	if len(args) >= 1 && args[0] == "search" {
		query := ""
		if len(args) >= 2 {
			query = strings.Join(args[1:], " ")
		}
		var hits []struct {
			ID            string   `json:"id"`
			Aliases       []string `json:"aliases"`
			Ecosystem     string   `json:"ecosystem"`
			Package       string   `json:"package"`
			AffectedRange string   `json:"affected_range"`
			FixedVersion  string   `json:"fixed_version"`
			Severity      string   `json:"severity"`
			Summary       string   `json:"summary"`
		}
		if err := c.Call(ctx, "engine.kb_search", map[string]any{
			"kb_path": resolveAssetDir("kb"),
			"query":   query,
		}, &hits); err != nil {
			return err
		}
		fmt.Printf("Matched %d offline advisories for %q:\n", len(hits), query)
		for _, h := range hits {
			fmt.Printf("  %-22s %-8s %-8s %-28s affected=%-16s fixed=%s\n",
				h.ID, strings.ToUpper(h.Severity), h.Ecosystem, h.Package, h.AffectedRange, h.FixedVersion)
		}
		return nil
	}

	var sum proto.KBSummaryResponse
	if err := c.Call(ctx, "engine.kb_summary", map[string]any{
		"kb_path": resolveAssetDir("kb"),
	}, &sum); err != nil {
		return err
	}
	fmt.Printf("Knowledge Base Summary (offline):\n")
	fmt.Printf("  Advisories (OSV/GHSA/RUSTSEC): %d\n", sum.AdvisoryCount)
	fmt.Printf("  MITRE ATT&CK Mitigations:      %d\n", sum.MitigationCount)
	fmt.Printf("  MITRE D3FEND Techniques:       %d\n", sum.D3FENDCount)
	fmt.Printf("  Sigma Detection Rules:         %d\n", sum.SigmaRuleCount)
	fmt.Printf("  Ecosystems:                    %s\n", strings.Join(sum.Ecosystems, ", "))
	return nil
}

func cmdSigma(ctx context.Context, args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: gramfuzz sigma <list|export --out dir>")
	}
	c, _, err := openBridge(ctx)
	if err != nil {
		return err
	}
	defer c.Close()

	var rules []server.SigmaRule
	if err := c.Call(ctx, "engine.sigma_list", map[string]any{
		"kb_path": resolveAssetDir("kb"),
	}, &rules); err != nil {
		return err
	}

	switch args[0] {
	case "list":
		fmt.Printf("%-24s %-8s %-18s %s\n", "ID", "LEVEL", "CATEGORY", "TITLE")
		for _, r := range rules {
			fmt.Printf("%-24s %-8s %-18s %s\n", r.ID, r.Level, r.Category, r.Title)
		}
		return nil
	case "export":
		fs := flag.NewFlagSet("sigma export", flag.ContinueOnError)
		outDir := fs.String("out", "out/sigma", "destination directory for Sigma YAML files")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if err := os.MkdirAll(*outDir, 0o755); err != nil {
			return err
		}
		for _, r := range rules {
			dest := filepath.Join(*outDir, r.ID+".yml")
			if err := os.WriteFile(dest, []byte(r.YAML), 0o644); err != nil {
				return err
			}
		}
		fmt.Printf("Exported %d Sigma detection rules to %s\n", len(rules), *outDir)
		return nil
	default:
		return fmt.Errorf("unknown sigma subcommand %q (expected list or export)", args[0])
	}
}

func cmdReport(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: gramfuzz report <report.json> [--format all|html|sarif|md] [--out dir]")
	}
	src := args[0]
	fs := flag.NewFlagSet("report", flag.ContinueOnError)
	format := fs.String("format", "all", "format: all|html|sarif|md|json")
	outDir := fs.String("out", "out/rendered", "output directory")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	raw, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	var rep report.FullReport
	if err := json.Unmarshal(raw, &rep); err != nil {
		return err
	}
	if err := report.WriteAll(*outDir, rep, *format); err != nil {
		return err
	}
	fmt.Printf("Rendered %s (%s) to %s\n", src, *format, *outDir)
	return nil
}

func cmdScan(ctx context.Context, args []string) (int, error) {
	if len(args) < 1 {
		return 2, fmt.Errorf("scan requires a target path")
	}
	target := args[0]
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "optional path to .gramfuzz.toml")
	modulesFlag := fs.String("modules", "", "comma-separated module IDs (default: all)")
	format := fs.String("format", "", "output format: all|json|sarif|html|md")
	outDir := fs.String("out", "", "output directory for reports")
	baselinePath := fs.String("baseline", "", "path to baseline suppression JSON")
	failOn := fs.String("fail-on", "", "fail policy on severity: none|critical|high|medium|low")
	maxFindings := fs.Int("max-findings", -2, "maximum allowed findings (-1 unlimited)")
	minCoverage := fs.Float64("min-coverage", -1, "minimum defensive coverage percentage")
	dryRun := fs.Bool("dry-run", false, "plan DAG tasks without running analyzers")
	pluginsDir := fs.String("plugins", "", "optional directory of SHA-256 verified plugins")
	rulesDir := fs.String("rules", "", "optional directory of custom TOML rule packs")
	excludeFlag := fs.String("exclude", "", "comma-separated relative paths/globs to exclude")
	auditLog := fs.String("audit-log", "", "optional path to hash-chained audit.jsonl")
	if err := fs.Parse(args[1:]); err != nil {
		return 2, err
	}

	projCfg := config.Default()
	loadCfgPath := *cfgPath
	if loadCfgPath == "" {
		if _, err := os.Stat(filepath.Join(target, ".gramfuzz.toml")); err == nil {
			loadCfgPath = filepath.Join(target, ".gramfuzz.toml")
		}
	}
	if loadCfgPath != "" {
		loaded, err := config.Load(loadCfgPath)
		if err != nil {
			return 1, fmt.Errorf("loading config: %w", err)
		}
		projCfg = loaded
	}

	if *format != "" {
		projCfg.Format = *format
	}
	if *outDir != "" {
		projCfg.OutDir = *outDir
	}
	if *baselinePath != "" {
		projCfg.Baseline = *baselinePath
	}
	if *failOn != "" {
		projCfg.FailOn = *failOn
	}
	if *maxFindings != -2 {
		projCfg.MaxFindings = *maxFindings
	}
	if *minCoverage >= 0 {
		projCfg.MinCoverage = *minCoverage
	}
	if *pluginsDir != "" {
		projCfg.PluginsDir = *pluginsDir
	}
	if *rulesDir != "" {
		projCfg.RulesDir = *rulesDir
	}
	if *auditLog != "" {
		projCfg.AuditLog = *auditLog
	}

	enabled := projCfg.EnabledModules
	if *modulesFlag != "" {
		enabled = nil
		for _, m := range strings.Split(*modulesFlag, ",") {
			if t := strings.TrimSpace(m); t != "" {
				enabled = append(enabled, t)
			}
		}
	}
	excludes := append([]string(nil), projCfg.ExcludePaths...)
	if *excludeFlag != "" {
		for _, e := range strings.Split(*excludeFlag, ",") {
			if t := strings.TrimSpace(e); t != "" {
				excludes = append(excludes, t)
			}
		}
	}

	var scanRes proto.ScanResponse
	c, _, err := openBridge(ctx)
	if err != nil {
		return 1, err
	}
	defer c.Close()

	tasks := []scheduler.Task{
		{
			ID: "core-scan",
			Run: func(ctx context.Context) error {
				return c.Call(ctx, "engine.scan", map[string]any{
					"target_path":     target,
					"kb_path":         resolveAssetDir("kb"),
					"modules_path":    resolveAssetDir("modules"),
					"plugins_path":    projCfg.PluginsDir,
					"rules_path":      projCfg.RulesDir,
					"enabled_modules": enabled,
					"exclude_paths":   excludes,
					"dry_run":         *dryRun,
				}, &scanRes)
			},
		},
		{
			ID:        "policy-eval",
			DependsOn: []string{"core-scan"},
			Run:       func(_ context.Context) error { return nil },
		},
	}

	results, err := scheduler.Execute(ctx, tasks, 2, *dryRun)
	if err != nil {
		return 1, err
	}
	for _, r := range results {
		if r.Err != nil {
			return 1, r.Err
		}
	}
	if *dryRun {
		fmt.Printf("DRY-RUN execution plan (%d DAG tasks validated, zero analyzers run):\n", len(results))
		for _, r := range results {
			fmt.Printf("  - %s (skipped=%v)\n", r.ID, r.Skipped)
		}
		if projCfg.AuditLog != "" {
			_, _ = audit.Append(projCfg.AuditLog, audit.Entry{
				Action: "scan", Target: target, DryRun: true, Modules: enabled, PolicyPassed: true,
			})
		}
		return 0, nil
	}

	suppressed := 0
	if projCfg.Baseline != "" {
		b, err := policy.LoadBaseline(projCfg.Baseline)
		if err != nil {
			return 1, fmt.Errorf("loading baseline: %w", err)
		}
		active, sup := policy.ApplyBaseline(scanRes.Findings, b)
		scanRes.Findings = active
		suppressed = len(sup)
	}

	gate := policy.Evaluate(scanRes.Findings, scanRes.Coverage, policy.GateConfig{
		FailOn:      projCfg.FailOn,
		MaxFindings: projCfg.MaxFindings,
		MinCoverage: projCfg.MinCoverage,
	})

	rep := report.BuildFullReport(version, scanRes, suppressed, gate.Passed)
	if err := report.WriteAll(projCfg.OutDir, rep, projCfg.Format); err != nil {
		return 1, err
	}
	tui.PrintSummary(rep)
	fmt.Printf("  Reports:   %s\n", projCfg.OutDir)
	for _, r := range gate.Reasons {
		fmt.Printf("  Policy violation: %s\n", r)
	}

	if projCfg.AuditLog != "" {
		if _, err := audit.Append(projCfg.AuditLog, audit.Entry{
			Action:       "scan",
			Target:       target,
			DryRun:       *dryRun,
			Modules:      enabled,
			FindingCount: len(scanRes.Findings),
			PolicyPassed: gate.Passed,
		}); err != nil {
			return 1, fmt.Errorf("writing audit log: %w", err)
		}
	}

	if !gate.Passed {
		return 1, nil
	}
	return 0, nil
}

func cmdSBOM(ctx context.Context, args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("sbom requires a target path")
	}
	target := args[0]
	fs := flag.NewFlagSet("sbom", flag.ContinueOnError)
	outFile := fs.String("out", "sbom.cdx.json", "output CycloneDX 1.5 JSON path")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	c, _, err := openBridge(ctx)
	if err != nil {
		return err
	}
	defer c.Close()

	var bom json.RawMessage
	if err := c.Call(ctx, "engine.sbom", map[string]any{
		"target_path": target,
		"kb_path":     resolveAssetDir("kb"),
	}, &bom); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(*outFile), 0o755); err != nil && filepath.Dir(*outFile) != "." {
		return err
	}
	var pretty any
	_ = json.Unmarshal(bom, &pretty)
	b, _ := json.MarshalIndent(pretty, "", "  ")
	if err := os.WriteFile(*outFile, b, 0o644); err != nil {
		return err
	}
	fmt.Printf("CycloneDX 1.5 SBOM written to %s\n", *outFile)
	return nil
}

func cmdCoverage(ctx context.Context, args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("coverage requires a target path")
	}
	target := args[0]
	fs := flag.NewFlagSet("coverage", flag.ContinueOnError)
	outFile := fs.String("out", "", "optional JSON output file")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	c, _, err := openBridge(ctx)
	if err != nil {
		return err
	}
	defer c.Close()

	var cov proto.CoverageReport
	if err := c.Call(ctx, "engine.coverage", map[string]any{
		"target_path": target,
		"kb_path":     resolveAssetDir("kb"),
	}, &cov); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(cov, "", "  ")
	if *outFile != "" {
		if err := os.WriteFile(*outFile, b, 0o644); err != nil {
			return err
		}
		fmt.Printf("Coverage report written to %s\n", *outFile)
		return nil
	}
	fmt.Println(string(b))
	return nil
}

func cmdCompliance(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("compliance", flag.ContinueOnError)
	targetURL := fs.String("url", "", "owned HTTPS/HTTP URL for read-only header/TLS check")
	domain := fs.String("domain", "", "owned domain for read-only SPF/DMARC check")
	format := fs.String("format", "", "optional report format: all|json|sarif|html|md")
	outPath := fs.String("out", "", "output directory (when --format set) or JSON file path")
	auditLog := fs.String("audit-log", "", "optional path to hash-chained audit.jsonl")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *targetURL == "" && *domain == "" {
		return fmt.Errorf("provide --url and/or --domain")
	}
	findings, err := passive.Audit(ctx, passive.Options{URL: *targetURL, Domain: *domain})
	if err != nil {
		return err
	}
	target := *targetURL
	if target == "" {
		target = *domain
	}
	if *auditLog != "" {
		_, _ = audit.Append(*auditLog, audit.Entry{
			Action:       "compliance",
			Target:       target,
			Modules:      []string{"passive-compliance"},
			FindingCount: len(findings),
			PolicyPassed: len(findings) == 0,
		})
	}
	if *format != "" {
		dir := *outPath
		if dir == "" {
			dir = "out/compliance"
		}
		rep := report.BuildFullReport(version, proto.ScanResponse{
			ProtocolVersion: proto.ProtocolVersion,
			TargetPath:      target,
			Findings:        findings,
		}, 0, len(findings) == 0)
		if err := report.WriteAll(dir, rep, *format); err != nil {
			return err
		}
		tui.PrintSummary(rep)
		return nil
	}
	b, _ := json.MarshalIndent(findings, "", "  ")
	if *outPath != "" {
		return os.WriteFile(*outPath, b, 0o644)
	}
	fmt.Println(string(b))
	return nil
}

func cmdPlugin(ctx context.Context, args []string) error {
	if len(args) < 2 || args[0] != "verify" {
		return fmt.Errorf("usage: gramfuzz plugin verify <plugin-dir>")
	}
	c, _, err := openBridge(ctx)
	if err != nil {
		return err
	}
	defer c.Close()
	var ver proto.PluginVerifyResponse
	if err := c.Call(ctx, "engine.verify_plugin", map[string]any{
		"plugin_dir": args[1],
	}, &ver); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(ver, "", "  ")
	fmt.Println(string(b))
	if !ver.DigestValid || !ver.SandboxValid {
		return fmt.Errorf("plugin %s failed verification", ver.ID)
	}
	return nil
}

func cmdBaseline(args []string) error {
	if len(args) < 2 || args[0] != "create" {
		return fmt.Errorf("usage: gramfuzz baseline create <report.json> --out <baseline.json>")
	}
	reportPath := args[1]
	fs := flag.NewFlagSet("baseline", flag.ContinueOnError)
	outPath := fs.String("out", ".gramfuzz-baseline.json", "output baseline path")
	reason := fs.String("reason", "accepted baseline", "suppression reason")
	if err := fs.Parse(args[2:]); err != nil {
		return err
	}
	raw, err := os.ReadFile(reportPath)
	if err != nil {
		return err
	}
	var rep report.FullReport
	if err := json.Unmarshal(raw, &rep); err != nil {
		return err
	}
	b := policy.CreateBaseline(rep.Findings, *reason, "thefear078")
	if err := policy.SaveBaseline(*outPath, b); err != nil {
		return err
	}
	fmt.Printf("Baseline created with %d suppressions at %s\n", len(b.Suppressions), *outPath)
	return nil
}

func cmdDiff(args []string) error {
	if len(args) < 2 {
		return fmt.Errorf("usage: gramfuzz diff <old-report.json> <new-report.json>")
	}
	readRep := func(p string) (report.FullReport, error) {
		var r report.FullReport
		b, err := os.ReadFile(p)
		if err != nil {
			return r, err
		}
		return r, json.Unmarshal(b, &r)
	}
	oldRep, err := readRep(args[0])
	if err != nil {
		return err
	}
	newRep, err := readRep(args[1])
	if err != nil {
		return err
	}
	d := policy.Diff(oldRep.Findings, newRep.Findings)
	fmt.Printf("Diff summary: new=%d fixed=%d unchanged=%d\n", len(d.New), len(d.Fixed), len(d.Unchanged))
	return nil
}

func cmdAuditVerify(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: gramfuzz audit-verify <audit.jsonl>")
	}
	n, err := audit.Verify(args[0])
	if err != nil {
		return err
	}
	fmt.Printf("Audit chain OK: %d entries verified\n", n)
	return nil
}

func cmdServe(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	addr := fs.String("addr", "127.0.0.1:8088", "listen address")
	reportPath := fs.String("report", "out/report.json", "path to JSON report")
	targetPath := fs.String("target", "", "optional target directory enabling live POST /api/v1/rescan")
	pluginsDir := fs.String("plugins", "", "optional plugins directory for live rescan")
	if err := fs.Parse(args); err != nil {
		return err
	}
	state := server.State{Version: version}
	if b, err := os.ReadFile(*reportPath); err == nil {
		_ = json.Unmarshal(b, &state.Report)
	}
	if c, _, err := openBridge(ctx); err == nil {
		_ = c.Call(ctx, "engine.list_modules", map[string]any{"modules_path": resolveAssetDir("modules")}, &state.Modules)
		_ = c.Call(ctx, "engine.kb_summary", map[string]any{"kb_path": resolveAssetDir("kb")}, &state.KBSum)
		_ = c.Call(ctx, "engine.sigma_list", map[string]any{"kb_path": resolveAssetDir("kb")}, &state.Sigma)
		_ = c.Close()
	}
	if *targetPath != "" {
		t := *targetPath
		p := *pluginsDir
		state.RescanFn = func(rctx context.Context) (report.FullReport, error) {
			c, _, err := openBridge(rctx)
			if err != nil {
				return report.FullReport{}, err
			}
			defer c.Close()
			var scanRes proto.ScanResponse
			if err := c.Call(rctx, "engine.scan", map[string]any{
				"target_path":  t,
				"kb_path":      resolveAssetDir("kb"),
				"modules_path": resolveAssetDir("modules"),
				"plugins_path": p,
			}, &scanRes); err != nil {
				return report.FullReport{}, err
			}
			return report.BuildFullReport(version, scanRes, 0, true), nil
		}
	}
	fmt.Printf("GramFuzz dashboard listening on http://%s\n", *addr)
	srv := &http.Server{
		Addr:              *addr,
		Handler:           server.NewHandler(state),
		ReadHeaderTimeout: 5 * time.Second,
	}
	return srv.ListenAndServe()
}
