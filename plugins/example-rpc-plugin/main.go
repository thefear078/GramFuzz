package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

type rpcRequest struct {
	JSONRPC string                 `json:"jsonrpc"`
	ID      int64                  `json:"id"`
	Method  string                 `json:"method"`
	Params  map[string]interface{} `json:"params"`
}

type pluginFinding struct {
	RuleID           string   `json:"rule_id"`
	Title            string   `json:"title"`
	Description      string   `json:"description"`
	Severity         string   `json:"severity"`
	FilePath         string   `json:"file_path"`
	Line             int      `json:"line"`
	EvidenceRedacted string   `json:"evidence_redacted"`
	Remediation      string   `json:"remediation"`
	CWE              []string `json:"cwe"`
}

func main() {
	scanner := bufio.NewScanner(os.Stdin)
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" {
			continue
		}
		var req rpcRequest
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			continue
		}
		switch req.Method {
		case "plugin.handshake":
			writeResult(req.ID, map[string]interface{}{
				"id":          "example-rpc-plugin",
				"version":     "1.0.0",
				"api_version": "1.0",
			})
		case "plugin.analyze":
			target, _ := req.Params["target_path"].(string)
			if target == "" {
				target = "."
			}
			findings := checkGovernance(target)
			writeResult(req.ID, map[string]interface{}{
				"findings": findings,
			})
		default:
			writeResult(req.ID, map[string]interface{}{"error": "unknown method"})
		}
	}
}

func checkGovernance(target string) []pluginFinding {
	var out []pluginFinding
	checks := []struct {
		file  string
		rule  string
		title string
		desc  string
		fix   string
	}{
		{
			file:  "SECURITY.md",
			rule:  "PLG-MISSING-SECURITY-MD",
			title: "Target directory missing SECURITY.md disclosure policy",
			desc:  "A SECURITY.md file provides a clear private reporting channel for security defects.",
			fix:   "Add SECURITY.md documenting supported versions and vulnerability reporting contacts.",
		},
		{
			file:  ".editorconfig",
			rule:  "PLG-MISSING-EDITORCONFIG",
			title: "Target directory missing .editorconfig hygiene file",
			desc:  "Consistent encoding and trailing newline rules reduce diff noise during security code reviews.",
			fix:   "Add a root .editorconfig defining utf-8, lf, and indent settings.",
		},
	}
	for _, chk := range checks {
		if _, err := os.Stat(filepath.Join(target, chk.file)); os.IsNotExist(err) {
			out = append(out, pluginFinding{
				RuleID:           chk.rule,
				Title:            chk.title,
				Description:      chk.desc,
				Severity:         "info",
				FilePath:         chk.file,
				Line:             1,
				EvidenceRedacted: "file absent",
				Remediation:      chk.fix,
				CWE:              []string{"CWE-1059"},
			})
		}
	}
	return out
}

func writeResult(id int64, result interface{}) {
	payload := map[string]interface{}{
		"jsonrpc": "2.0",
		"id":      id,
		"result":  result,
	}
	b, err := json.Marshal(payload)
	if err != nil {
		return
	}
	fmt.Println(string(b))
}
