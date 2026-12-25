//! Offline Knowledge Base loader and SemVer vulnerability range matcher.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use tf_model::json::{parse_json, str_vec_to_json, JsonValue};
use tf_model::Severity;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SemVer {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    pub pre: Option<String>,
}

impl SemVer {
    pub fn parse(raw: &str) -> Option<Self> {
        let cleaned = raw
            .trim()
            .trim_start_matches('v')
            .trim_start_matches('V')
            .split('+')
            .next()?;
        let (core, pre) = match cleaned.split_once('-') {
            Some((c, p)) => (c, Some(p.to_string())),
            None => (cleaned, None),
        };
        let mut parts = core.split('.');
        let major = parts.next()?.parse::<u64>().ok()?;
        let minor = parts.next().unwrap_or("0").parse::<u64>().ok()?;
        let patch = parts.next().unwrap_or("0").parse::<u64>().ok()?;
        Some(Self {
            major,
            minor,
            patch,
            pre,
        })
    }
}

impl Ord for SemVer {
    fn cmp(&self, other: &Self) -> Ordering {
        self.major
            .cmp(&other.major)
            .then_with(|| self.minor.cmp(&other.minor))
            .then_with(|| self.patch.cmp(&other.patch))
            .then_with(|| match (&self.pre, &other.pre) {
                (None, None) => Ordering::Equal,
                (None, Some(_)) => Ordering::Greater,
                (Some(_), None) => Ordering::Less,
                (Some(a), Some(b)) => compare_prerelease(a, b),
            })
    }
}

impl PartialOrd for SemVer {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

fn compare_prerelease(a: &str, b: &str) -> Ordering {
    let mut pa = a.split('.');
    let mut pb = b.split('.');
    loop {
        match (pa.next(), pb.next()) {
            (None, None) => return Ordering::Equal,
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(sa), Some(sb)) => {
                if sa == sb {
                    continue;
                }
                match (sa.parse::<u64>(), sb.parse::<u64>()) {
                    (Ok(na), Ok(nb)) => return na.cmp(&nb),
                    (Ok(_), Err(_)) => return Ordering::Less,
                    (Err(_), Ok(_)) => return Ordering::Greater,
                    (Err(_), Err(_)) => return sa.cmp(sb),
                }
            }
        }
    }
}

/// Evaluates comma-separated SemVer range expressions such as `>=1.0.0, <1.4.2`.
pub fn matches_range(version: &str, expr: &str) -> bool {
    let Some(ver) = SemVer::parse(version) else {
        return false;
    };
    let clauses: Vec<&str> = expr
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if clauses.is_empty() {
        return false;
    }
    for clause in clauses {
        let (op, target_str) = if let Some(rest) = clause.strip_prefix(">=") {
            (">=", rest.trim())
        } else if let Some(rest) = clause.strip_prefix("<=") {
            ("<=", rest.trim())
        } else if let Some(rest) = clause.strip_prefix('>') {
            (">", rest.trim())
        } else if let Some(rest) = clause.strip_prefix('<') {
            ("<", rest.trim())
        } else if let Some(rest) = clause.strip_prefix("==") {
            ("=", rest.trim())
        } else if let Some(rest) = clause.strip_prefix('=') {
            ("=", rest.trim())
        } else {
            ("=", clause)
        };
        let Some(target) = SemVer::parse(target_str) else {
            return false;
        };
        let ok = match op {
            ">=" => ver >= target,
            "<=" => ver <= target,
            ">" => ver > target,
            "<" => ver < target,
            "=" => ver == target,
            _ => false,
        };
        if !ok {
            return false;
        }
    }
    true
}

#[derive(Clone, Debug)]
pub struct Advisory {
    pub id: String,
    pub aliases: Vec<String>,
    pub ecosystem: String,
    pub package: String,
    pub affected_range: String,
    pub fixed_version: String,
    pub severity: Severity,
    pub cwe: Vec<String>,
    pub summary: String,
    pub reference: String,
}

#[derive(Clone, Debug)]
pub struct DefenseControl {
    pub id: String,
    pub kind: String, // "mitigation" | "d3fend"
    pub name: String,
    pub description: String,
    pub cwes: Vec<String>,
    pub modules: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct SigmaRuleMeta {
    pub id: String,
    pub title: String,
    pub level: String,
    pub category: String,
    pub tags: Vec<String>,
    pub path: String,
    pub content: String,
}

#[derive(Clone, Debug, Default)]
pub struct KnowledgeBase {
    pub advisories: Vec<Advisory>,
    pub controls: Vec<DefenseControl>,
    pub sigma_rules: Vec<SigmaRuleMeta>,
}

impl KnowledgeBase {
    pub fn load_from_dir(kb_dir: &Path) -> Result<Self, String> {
        let mut kb = Self::default();

        let adv_path = kb_dir.join("advisories").join("osv_curated.json");
        if adv_path.exists() {
            let text = fs::read_to_string(&adv_path)
                .map_err(|e| format!("failed to read {}: {e}", adv_path.display()))?;
            let json = parse_json(&text).map_err(|e| e.to_string())?;
            if let Some(items) = json.get("advisories").and_then(JsonValue::as_array) {
                for item in items {
                    kb.advisories.push(Advisory {
                        id: item.get_str("id").unwrap_or_default().into(),
                        aliases: item.get_string_array("aliases"),
                        ecosystem: item
                            .get_str("ecosystem")
                            .unwrap_or_default()
                            .to_ascii_lowercase(),
                        package: item.get_str("package").unwrap_or_default().into(),
                        affected_range: item.get_str("affected_range").unwrap_or_default().into(),
                        fixed_version: item.get_str("fixed_version").unwrap_or_default().into(),
                        severity: Severity::parse(item.get_str("severity").unwrap_or("medium")),
                        cwe: item.get_string_array("cwe"),
                        summary: item.get_str("summary").unwrap_or_default().into(),
                        reference: item.get_str("reference").unwrap_or_default().into(),
                    });
                }
            }
        }

        let def_path = kb_dir.join("mitigations").join("d3fend_attack.json");
        if def_path.exists() {
            let text = fs::read_to_string(&def_path)
                .map_err(|e| format!("failed to read {}: {e}", def_path.display()))?;
            let json = parse_json(&text).map_err(|e| e.to_string())?;
            for (section, kind) in [("mitigations", "mitigation"), ("d3fend", "d3fend")] {
                if let Some(items) = json.get(section).and_then(JsonValue::as_array) {
                    for item in items {
                        kb.controls.push(DefenseControl {
                            id: item.get_str("id").unwrap_or_default().into(),
                            kind: kind.into(),
                            name: item.get_str("name").unwrap_or_default().into(),
                            description: item.get_str("description").unwrap_or_default().into(),
                            cwes: item.get_string_array("cwes"),
                            modules: item.get_string_array("modules"),
                        });
                    }
                }
            }
        }

        let sigma_dir = kb_dir.join("sigma");
        if sigma_dir.is_dir() {
            let mut entries: Vec<_> = fs::read_dir(&sigma_dir)
                .map_err(|e| format!("failed to read {}: {e}", sigma_dir.display()))?
                .filter_map(Result::ok)
                .map(|e| e.path())
                .filter(|p| {
                    matches!(
                        p.extension().and_then(|s| s.to_str()),
                        Some("yml") | Some("yaml")
                    )
                })
                .collect();
            entries.sort();
            for p in entries {
                if let Ok(content) = fs::read_to_string(&p) {
                    kb.sigma_rules.push(parse_sigma_meta(&content, &p));
                }
            }
        }

        Ok(kb)
    }

    pub fn match_advisories(
        &self,
        ecosystem: &str,
        package: &str,
        version: &str,
    ) -> Vec<&Advisory> {
        let eco = ecosystem.to_ascii_lowercase();
        let pkg = package.to_ascii_lowercase();
        self.advisories
            .iter()
            .filter(|a| {
                a.ecosystem == eco
                    && a.package.to_ascii_lowercase() == pkg
                    && matches_range(version, &a.affected_range)
            })
            .collect()
    }

    pub fn mitigations_for_cwe(&self, cwes: &[String]) -> (Vec<String>, Vec<String>) {
        let mut mitigations = BTreeSet::new();
        let mut d3fend = BTreeSet::new();
        for ctrl in &self.controls {
            if ctrl.cwes.iter().any(|c| cwes.contains(c)) {
                if ctrl.kind == "mitigation" {
                    mitigations.insert(format!("{} ({})", ctrl.id, ctrl.name));
                } else {
                    d3fend.insert(format!("{} ({})", ctrl.id, ctrl.name));
                }
            }
        }
        (
            mitigations.into_iter().collect(),
            d3fend.into_iter().collect(),
        )
    }

    pub fn summary_json(&self) -> JsonValue {
        let mit_count = self
            .controls
            .iter()
            .filter(|c| c.kind == "mitigation")
            .count();
        let d3_count = self.controls.iter().filter(|c| c.kind == "d3fend").count();
        let ecosystems: BTreeSet<String> = self
            .advisories
            .iter()
            .map(|a| a.ecosystem.clone())
            .collect();
        let eco_vec: Vec<String> = ecosystems.into_iter().collect();

        let mut m = BTreeMap::new();
        m.insert(
            "advisory_count".into(),
            JsonValue::Number(self.advisories.len() as f64),
        );
        m.insert(
            "mitigation_count".into(),
            JsonValue::Number(mit_count as f64),
        );
        m.insert("d3fend_count".into(), JsonValue::Number(d3_count as f64));
        m.insert(
            "sigma_rule_count".into(),
            JsonValue::Number(self.sigma_rules.len() as f64),
        );
        m.insert("ecosystems".into(), str_vec_to_json(&eco_vec));
        JsonValue::Object(m)
    }

    /// Searches advisories by package name, ID/alias (CVE/GHSA/RUSTSEC), CWE, ecosystem, or summary.
    pub fn search_advisories(&self, query: &str) -> JsonValue {
        let q = query.trim().to_ascii_lowercase();
        let mut out = Vec::new();
        for a in &self.advisories {
            let hit = q.is_empty()
                || a.id.to_ascii_lowercase().contains(&q)
                || a.package.to_ascii_lowercase().contains(&q)
                || a.ecosystem.to_ascii_lowercase().contains(&q)
                || a.summary.to_ascii_lowercase().contains(&q)
                || a.aliases
                    .iter()
                    .any(|x| x.to_ascii_lowercase().contains(&q))
                || a.cwe.iter().any(|x| x.to_ascii_lowercase().contains(&q));
            if hit {
                let mut m = BTreeMap::new();
                m.insert("id".into(), JsonValue::String(a.id.clone()));
                m.insert("aliases".into(), str_vec_to_json(&a.aliases));
                m.insert("ecosystem".into(), JsonValue::String(a.ecosystem.clone()));
                m.insert("package".into(), JsonValue::String(a.package.clone()));
                m.insert(
                    "affected_range".into(),
                    JsonValue::String(a.affected_range.clone()),
                );
                m.insert(
                    "fixed_version".into(),
                    JsonValue::String(a.fixed_version.clone()),
                );
                m.insert(
                    "severity".into(),
                    JsonValue::String(a.severity.as_str().into()),
                );
                m.insert("cwe".into(), str_vec_to_json(&a.cwe));
                m.insert("summary".into(), JsonValue::String(a.summary.clone()));
                m.insert("reference".into(), JsonValue::String(a.reference.clone()));
                out.push(JsonValue::Object(m));
            }
        }
        JsonValue::Array(out)
    }

    /// Exports all loaded Sigma detection rules with their full YAML content.
    pub fn sigma_rules_json(&self) -> JsonValue {
        let mut out = Vec::new();
        for s in &self.sigma_rules {
            let mut m = BTreeMap::new();
            m.insert("id".into(), JsonValue::String(s.id.clone()));
            m.insert("title".into(), JsonValue::String(s.title.clone()));
            m.insert("level".into(), JsonValue::String(s.level.clone()));
            m.insert("category".into(), JsonValue::String(s.category.clone()));
            m.insert("tags".into(), str_vec_to_json(&s.tags));
            m.insert("path".into(), JsonValue::String(s.path.clone()));
            m.insert("yaml".into(), JsonValue::String(s.content.clone()));
            out.push(JsonValue::Object(m));
        }
        JsonValue::Array(out)
    }
}

fn parse_sigma_meta(content: &str, path: &Path) -> SigmaRuleMeta {
    let mut meta = SigmaRuleMeta {
        id: path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("unknown")
            .into(),
        title: String::new(),
        level: "medium".into(),
        category: "security".into(),
        tags: Vec::new(),
        path: path.to_string_lossy().replace('\\', "/"),
        content: content.to_string(),
    };
    let mut in_tags = false;
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("id:") {
            in_tags = false;
            meta.id = rest.trim().trim_matches('"').trim_matches('\'').into();
        } else if let Some(rest) = trimmed.strip_prefix("title:") {
            in_tags = false;
            meta.title = rest.trim().trim_matches('"').trim_matches('\'').into();
        } else if let Some(rest) = trimmed.strip_prefix("level:") {
            in_tags = false;
            meta.level = rest.trim().trim_matches('"').trim_matches('\'').into();
        } else if let Some(rest) = trimmed.strip_prefix("category:") {
            in_tags = false;
            meta.category = rest.trim().trim_matches('"').trim_matches('\'').into();
        } else if trimmed == "tags:" {
            in_tags = true;
        } else if in_tags && trimmed.starts_with("- ") {
            meta.tags.push(trimmed[2..].trim().into());
        } else if !line.starts_with(' ') && !line.starts_with('\t') {
            in_tags = false;
        }
    }
    meta
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_semver_comparison_and_ranges() {
        assert!(matches_range("1.2.3", ">=1.0.0, <1.3.0"));
        assert!(!matches_range("1.3.0", ">=1.0.0, <1.3.0"));
        assert!(matches_range("v4.17.20", "<4.17.21"));
        assert!(!matches_range("4.17.21", "<4.17.21"));
        assert!(matches_range("2.0.0-alpha.1", "<2.0.0"));
        assert!(!matches_range("2.0.0-alpha.1", ">=2.0.0"));
        assert!(matches_range("0.21.0", ">=0.18.0, <=0.21.0"));
        assert!(!matches_range("not-a-version", "<2.0.0"));
    }

    #[test]
    fn test_sigma_meta_parse() {
        let yaml = r#"
title: Privileged Container Created
id: tf-sigma-k8s-001
level: high
logsource:
  category: kubernetes_audit
tags:
  - attack.privilege_escalation
  - defense.container_hardening
"#;
        let meta = parse_sigma_meta(yaml, Path::new("kb/sigma/k8s.yml"));
        assert_eq!(meta.id, "tf-sigma-k8s-001");
        assert_eq!(meta.title, "Privileged Container Created");
        assert_eq!(meta.level, "high");
        assert_eq!(meta.category, "kubernetes_audit");
        assert_eq!(meta.tags.len(), 2);
    }

    #[test]
    fn test_load_real_workspace_kb_and_match_advisories() {
        let kb_dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("..")
            .join("kb");
        let kb = KnowledgeBase::load_from_dir(&kb_dir).expect("load real kb");
        assert!(kb.advisories.len() >= 50);
        assert!(kb.sigma_rules.len() >= 7);
        assert!(!kb.match_advisories("npm", "lodash", "4.17.18").is_empty());
        assert!(kb.match_advisories("npm", "lodash", "4.17.21").is_empty());
        assert!(!kb.match_advisories("cargo", "sqlx", "0.7.4").is_empty());
        assert!(kb.match_advisories("cargo", "sqlx", "0.8.1").is_empty());
        let search_hits = kb.search_advisories("CVE-2024-45337");
        assert_eq!(search_hits.as_array().map(|a| a.len()), Some(1));
        let sigma_json = kb.sigma_rules_json();
        assert!(sigma_json.as_array().map(|a| a.len()).unwrap_or(0) >= 7);
        let (mits, d3s) = kb.mitigations_for_cwe(&["CWE-798".into()]);
        assert!(!mits.is_empty());
        assert!(!d3s.is_empty());
    }
}
