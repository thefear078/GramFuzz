// Package config loads and scaffolds `.gramfuzz.toml` project configuration
// and `.gramfuzzignore` path exclusion files without external dependencies.
package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// ProjectConfig represents `.gramfuzz.toml` settings.
type ProjectConfig struct {
	FailOn         string
	MaxFindings    int
	MinCoverage    float64
	Format         string
	OutDir         string
	Baseline       string
	AuditLog       string
	PluginsDir     string
	RulesDir       string
	EnabledModules []string
	ExcludePaths   []string
}

func Default() ProjectConfig {
	return ProjectConfig{
		FailOn:      "none",
		MaxFindings: -1,
		MinCoverage: 0,
		Format:      "all",
		OutDir:      "out",
	}
}

// Load parses a `.gramfuzz.toml` file into ProjectConfig.
func Load(path string) (ProjectConfig, error) {
	cfg := Default()
	data, err := os.ReadFile(path)
	if err != nil {
		return cfg, err
	}
	for idx, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(stripComment(raw))
		if line == "" || strings.HasPrefix(line, "[") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return cfg, fmt.Errorf("%s:%d: expected key = value", path, idx+1)
		}
		key := strings.TrimSpace(k)
		val := strings.TrimSpace(v)
		switch key {
		case "fail_on":
			cfg.FailOn = unquote(val)
		case "format":
			cfg.Format = unquote(val)
		case "out_dir":
			cfg.OutDir = unquote(val)
		case "baseline":
			cfg.Baseline = unquote(val)
		case "audit_log":
			cfg.AuditLog = unquote(val)
		case "plugins_dir":
			cfg.PluginsDir = unquote(val)
		case "rules_dir":
			cfg.RulesDir = unquote(val)
		case "max_findings":
			n, err := strconv.Atoi(val)
			if err != nil {
				return cfg, fmt.Errorf("%s:%d: invalid max_findings: %w", path, idx+1, err)
			}
			cfg.MaxFindings = n
		case "min_coverage":
			f, err := strconv.ParseFloat(val, 64)
			if err != nil {
				return cfg, fmt.Errorf("%s:%d: invalid min_coverage: %w", path, idx+1, err)
			}
			cfg.MinCoverage = f
		case "enabled_modules":
			cfg.EnabledModules = parseArray(val)
		case "exclude_paths":
			cfg.ExcludePaths = parseArray(val)
		}
	}
	return cfg, nil
}

// Scaffold writes starter `.gramfuzz.toml` and `.gramfuzzignore` files into dir.
func Scaffold(dir string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tomlContent := `# GramFuzz defensive security configuration
fail_on = "high"
max_findings = -1
min_coverage = 0.0
format = "all"
out_dir = "out"
baseline = ""
audit_log = "out/audit.jsonl"
plugins_dir = ""
rules_dir = ""
enabled_modules = []
exclude_paths = ["vendor", "dist", "build"]
`
	ignoreContent := `# Paths excluded from static analysis by GramFuzz
vendor/
dist/
build/
*.min.js
`
	if err := os.WriteFile(filepath.Join(dir, ".gramfuzz.toml"), []byte(tomlContent), 0o644); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, ".gramfuzzignore"), []byte(ignoreContent), 0o644)
}

func stripComment(line string) string {
	inQuotes := false
	for i := 0; i < len(line); i++ {
		if line[i] == '"' {
			inQuotes = !inQuotes
		} else if line[i] == '#' && !inQuotes {
			return line[:i]
		}
	}
	return line
}

func unquote(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && ((s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'')) {
		return s[1 : len(s)-1]
	}
	return s
}

func parseArray(s string) []string {
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, "[") || !strings.HasSuffix(s, "]") {
		return nil
	}
	inner := strings.TrimSpace(s[1 : len(s)-1])
	if inner == "" {
		return nil
	}
	var out []string
	for _, part := range strings.Split(inner, ",") {
		if item := unquote(part); item != "" {
			out = append(out, item)
		}
	}
	return out
}
