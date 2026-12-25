//! User-defined declarative TOML defensive rule packs (`--rules <dir>`).
//! Allows teams to author custom static checks without recompiling Rust.

use crate::{make_finding, FindingSpec, ScannedFile};
use std::fs;
use std::path::Path;
use tf_kb::KnowledgeBase;
use tf_model::toml::parse_toml;
use tf_model::{Confidence, Finding, Severity};

#[derive(Clone, Debug)]
pub struct CustomRule {
    pub id: String,
    pub title: String,
    pub description: String,
    pub severity: Severity,
    pub file_suffix: String,
    pub contains: String,
    pub not_contains: String,
    pub cwe: Vec<String>,
    pub remediation: String,
}

pub fn load_custom_rules(dir: &Path) -> Vec<CustomRule> {
    let mut rules = Vec::new();
    let Ok(entries) = fs::read_dir(dir) else {
        return rules;
    };
    let mut paths: Vec<_> = entries
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("toml"))
        .collect();
    paths.sort();

    for p in paths {
        let Ok(raw) = fs::read_to_string(&p) else {
            continue;
        };
        let Ok(doc) = parse_toml(&raw) else {
            continue;
        };
        let Some(id) = doc.get_str("id") else {
            continue;
        };
        let Some(contains) = doc.get_str("contains") else {
            continue;
        };
        rules.push(CustomRule {
            id: id.to_string(),
            title: doc.get_str("title").unwrap_or("Custom Rule Match").into(),
            description: doc.get_str("description").unwrap_or_default().into(),
            severity: Severity::parse(doc.get_str("severity").unwrap_or("medium")),
            file_suffix: doc.get_str("file_suffix").unwrap_or_default().into(),
            contains: contains.to_string(),
            not_contains: doc.get_str("not_contains").unwrap_or_default().into(),
            cwe: doc.get_string_array("cwe"),
            remediation: doc
                .get_str("remediation")
                .unwrap_or("Remediate according to internal security baseline.")
                .into(),
        });
    }
    rules
}

pub fn scan_custom_rules(
    files: &[ScannedFile],
    rules: &[CustomRule],
    kb: &KnowledgeBase,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut seq = 1u32;

    for rule in rules {
        for file in files {
            if !rule.file_suffix.is_empty()
                && !file
                    .rel_path
                    .to_ascii_lowercase()
                    .ends_with(&rule.file_suffix.to_ascii_lowercase())
            {
                continue;
            }
            for (idx, line) in file.content.lines().enumerate() {
                if line.contains(&rule.contains)
                    && (rule.not_contains.is_empty() || !line.contains(&rule.not_contains))
                {
                    let cwe_refs: Vec<&str> = rule.cwe.iter().map(String::as_str).collect();
                    findings.push(make_finding(
                        kb,
                        FindingSpec {
                            id: format!("CUST-{seq:04}"),
                            rule_id: &rule.id,
                            module_id: "custom-rules",
                            title: &rule.title,
                            description: &rule.description,
                            severity: rule.severity,
                            confidence: Confidence::High,
                            file_path: &file.rel_path,
                            line: (idx + 1) as u32,
                            evidence: line.trim().into(),
                            cwe: &cwe_refs,
                            cve_refs: &[],
                            frameworks: &["Custom-Policy"],
                            sigma_refs: &[],
                            remediation: &rule.remediation,
                            fix_example: "",
                            references: &[],
                        },
                    ));
                    seq += 1;
                }
            }
        }
    }

    findings
}
