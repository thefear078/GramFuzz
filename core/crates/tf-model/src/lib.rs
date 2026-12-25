//! Core domain models for `GramFuzz`.

pub mod json;
pub mod toml;

use crate::json::{str_vec_to_json, JsonValue};
use std::collections::BTreeMap;

/// Normalized cross-platform path separator (`/`).
pub fn normalize_path(path: &str) -> String {
    path.replace('\\', "/")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }

    pub fn score(self) -> f64 {
        match self {
            Severity::Info => 1.0,
            Severity::Low => 3.1,
            Severity::Medium => 5.5,
            Severity::High => 7.8,
            Severity::Critical => 9.5,
        }
    }

    pub fn parse(s: &str) -> Self {
        match s.to_ascii_lowercase().as_str() {
            "critical" => Severity::Critical,
            "high" => Severity::High,
            "medium" | "moderate" => Severity::Medium,
            "low" => Severity::Low,
            _ => Severity::Info,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Confidence {
    Confirmed,
    High,
    Medium,
    Low,
}

impl Confidence {
    pub fn as_str(self) -> &'static str {
        match self {
            Confidence::Confirmed => "confirmed",
            Confidence::High => "high",
            Confidence::Medium => "medium",
            Confidence::Low => "low",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Remediation {
    pub summary: String,
    pub fix_example: String,
    pub references: Vec<String>,
}

impl Remediation {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("summary".into(), JsonValue::String(self.summary.clone()));
        m.insert(
            "fix_example".into(),
            JsonValue::String(self.fix_example.clone()),
        );
        m.insert("references".into(), str_vec_to_json(&self.references));
        JsonValue::Object(m)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct DefenseMapping {
    pub cwe: Vec<String>,
    pub cve_refs: Vec<String>,
    pub framework_refs: Vec<String>,
    pub mitigation_refs: Vec<String>,
    pub d3fend_refs: Vec<String>,
    pub sigma_refs: Vec<String>,
}

impl DefenseMapping {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("cwe".into(), str_vec_to_json(&self.cwe));
        m.insert("cve_refs".into(), str_vec_to_json(&self.cve_refs));
        m.insert(
            "framework_refs".into(),
            str_vec_to_json(&self.framework_refs),
        );
        m.insert(
            "mitigation_refs".into(),
            str_vec_to_json(&self.mitigation_refs),
        );
        m.insert("d3fend_refs".into(), str_vec_to_json(&self.d3fend_refs));
        m.insert("sigma_refs".into(), str_vec_to_json(&self.sigma_refs));
        JsonValue::Object(m)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Finding {
    pub id: String,
    pub rule_id: String,
    pub module_id: String,
    pub title: String,
    pub description: String,
    pub severity: Severity,
    pub confidence: Confidence,
    pub file_path: String,
    pub line: u32,
    pub evidence_redacted: String,
    pub fingerprint: String,
    pub remediation: Remediation,
    pub defense: DefenseMapping,
}

impl Finding {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("id".into(), JsonValue::String(self.id.clone()));
        m.insert("rule_id".into(), JsonValue::String(self.rule_id.clone()));
        m.insert(
            "module_id".into(),
            JsonValue::String(self.module_id.clone()),
        );
        m.insert("title".into(), JsonValue::String(self.title.clone()));
        m.insert(
            "description".into(),
            JsonValue::String(self.description.clone()),
        );
        m.insert(
            "severity".into(),
            JsonValue::String(self.severity.as_str().into()),
        );
        m.insert("score".into(), JsonValue::Number(self.severity.score()));
        m.insert(
            "confidence".into(),
            JsonValue::String(self.confidence.as_str().into()),
        );
        m.insert(
            "file_path".into(),
            JsonValue::String(normalize_path(&self.file_path)),
        );
        m.insert("line".into(), JsonValue::Number(self.line as f64));
        m.insert(
            "evidence_redacted".into(),
            JsonValue::String(self.evidence_redacted.clone()),
        );
        m.insert(
            "fingerprint".into(),
            JsonValue::String(self.fingerprint.clone()),
        );
        m.insert("remediation".into(), self.remediation.to_json());
        m.insert("defense".into(), self.defense.to_json());
        JsonValue::Object(m)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct ModuleManifest {
    pub id: String,
    pub name: String,
    pub category: String,
    pub phase: String,
    pub risk: String,
    pub dry_run: bool,
    pub description: String,
    pub frameworks: Vec<String>,
    pub cwe: Vec<String>,
    pub mitigations: Vec<String>,
    pub d3fend: Vec<String>,
    pub sigma_rules: Vec<String>,
    pub inputs: Vec<String>,
    pub outputs: Vec<String>,
    pub tests: Vec<String>,
}

impl ModuleManifest {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("id".into(), JsonValue::String(self.id.clone()));
        m.insert("name".into(), JsonValue::String(self.name.clone()));
        m.insert("category".into(), JsonValue::String(self.category.clone()));
        m.insert("phase".into(), JsonValue::String(self.phase.clone()));
        m.insert("risk".into(), JsonValue::String(self.risk.clone()));
        m.insert("dry_run".into(), JsonValue::Bool(self.dry_run));
        m.insert(
            "description".into(),
            JsonValue::String(self.description.clone()),
        );
        m.insert("frameworks".into(), str_vec_to_json(&self.frameworks));
        m.insert("cwe".into(), str_vec_to_json(&self.cwe));
        m.insert("mitigations".into(), str_vec_to_json(&self.mitigations));
        m.insert("d3fend".into(), str_vec_to_json(&self.d3fend));
        m.insert("sigma_rules".into(), str_vec_to_json(&self.sigma_rules));
        m.insert("inputs".into(), str_vec_to_json(&self.inputs));
        m.insert("outputs".into(), str_vec_to_json(&self.outputs));
        m.insert("tests".into(), str_vec_to_json(&self.tests));
        JsonValue::Object(m)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct SbomComponent {
    pub name: String,
    pub version: String,
    pub ecosystem: String,
    pub purl: String,
    pub source_file: String,
}

impl SbomComponent {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("name".into(), JsonValue::String(self.name.clone()));
        m.insert("version".into(), JsonValue::String(self.version.clone()));
        m.insert(
            "ecosystem".into(),
            JsonValue::String(self.ecosystem.clone()),
        );
        m.insert("purl".into(), JsonValue::String(self.purl.clone()));
        m.insert(
            "source_file".into(),
            JsonValue::String(normalize_path(&self.source_file)),
        );
        JsonValue::Object(m)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct CoverageReport {
    pub coverage_percent: f64,
    pub covered_controls: u32,
    pub total_controls: u32,
    pub recommended_sigma_rules: Vec<String>,
    pub recommended_mitigations: Vec<String>,
    pub uncovered_domains: Vec<String>,
}

impl CoverageReport {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert(
            "coverage_percent".into(),
            JsonValue::Number(self.coverage_percent),
        );
        m.insert(
            "covered_controls".into(),
            JsonValue::Number(self.covered_controls as f64),
        );
        m.insert(
            "total_controls".into(),
            JsonValue::Number(self.total_controls as f64),
        );
        m.insert(
            "recommended_sigma_rules".into(),
            str_vec_to_json(&self.recommended_sigma_rules),
        );
        m.insert(
            "recommended_mitigations".into(),
            str_vec_to_json(&self.recommended_mitigations),
        );
        m.insert(
            "uncovered_domains".into(),
            str_vec_to_json(&self.uncovered_domains),
        );
        JsonValue::Object(m)
    }
}

#[derive(Clone, Debug, Default)]
pub struct ScanSummary {
    pub critical: u32,
    pub high: u32,
    pub medium: u32,
    pub low: u32,
    pub info: u32,
    pub total: u32,
    pub risk_score: f64,
}

impl ScanSummary {
    pub fn from_findings(findings: &[Finding]) -> Self {
        let mut s = Self::default();
        let mut max_score = 0.0_f64;
        for f in findings {
            match f.severity {
                Severity::Critical => s.critical += 1,
                Severity::High => s.high += 1,
                Severity::Medium => s.medium += 1,
                Severity::Low => s.low += 1,
                Severity::Info => s.info += 1,
            }
            if f.severity.score() > max_score {
                max_score = f.severity.score();
            }
        }
        s.total = findings.len() as u32;
        s.risk_score = max_score;
        s
    }

    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("critical".into(), JsonValue::Number(self.critical as f64));
        m.insert("high".into(), JsonValue::Number(self.high as f64));
        m.insert("medium".into(), JsonValue::Number(self.medium as f64));
        m.insert("low".into(), JsonValue::Number(self.low as f64));
        m.insert("info".into(), JsonValue::Number(self.info as f64));
        m.insert("total".into(), JsonValue::Number(self.total as f64));
        m.insert("risk_score".into(), JsonValue::Number(self.risk_score));
        JsonValue::Object(m)
    }
}
