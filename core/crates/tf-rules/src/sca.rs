//! Software Composition Analysis (SCA) & SBOM extraction for
//! `Cargo.lock`, `go.mod`, `package-lock.json`, and `requirements.txt`.

use crate::{make_finding, FindingSpec, ScannedFile};
use std::collections::{BTreeMap, BTreeSet};
use tf_kb::KnowledgeBase;
use tf_model::json::{parse_json, JsonValue};
use tf_model::{Confidence, Finding, SbomComponent};

pub fn scan_sca(files: &[ScannedFile], kb: &KnowledgeBase) -> (Vec<SbomComponent>, Vec<Finding>) {
    let mut components = Vec::new();
    let mut seen_purl = BTreeSet::new();

    for file in files {
        let name = file
            .rel_path
            .rsplit('/')
            .next()
            .unwrap_or(&file.rel_path)
            .to_ascii_lowercase();
        let parsed = match name.as_str() {
            "cargo.lock" => parse_cargo_lock(&file.content, &file.rel_path),
            "go.mod" => parse_go_mod(&file.content, &file.rel_path),
            "go.sum" => parse_go_sum(&file.content, &file.rel_path),
            "package-lock.json" => parse_package_lock(&file.content, &file.rel_path),
            "yarn.lock" => parse_yarn_lock(&file.content, &file.rel_path),
            "requirements.txt" => parse_requirements(&file.content, &file.rel_path),
            "pyproject.toml" => parse_pyproject(&file.content, &file.rel_path),
            _ if name.ends_with(".cdx.json") => parse_cyclonedx(&file.content, &file.rel_path),
            _ => Vec::new(),
        };
        for comp in parsed {
            if seen_purl.insert(comp.purl.clone()) {
                components.push(comp);
            }
        }
    }

    let mut findings = Vec::new();
    let mut seq = 1u32;
    for comp in &components {
        for adv in kb.match_advisories(&comp.ecosystem, &comp.name, &comp.version) {
            let mut cve_refs = adv.aliases.clone();
            if !cve_refs.contains(&adv.id) {
                cve_refs.insert(0, adv.id.clone());
            }
            let cwe_refs: Vec<&str> = adv.cwe.iter().map(String::as_str).collect();
            let cve_strs: Vec<&str> = cve_refs.iter().map(String::as_str).collect();
            let fix = if adv.fixed_version.is_empty() {
                "Upgrade to the latest patched release.".to_string()
            } else {
                format!(
                    "Upgrade {} to version {} or later.",
                    comp.name, adv.fixed_version
                )
            };
            findings.push(make_finding(
                kb,
                FindingSpec {
                    id: format!("SCA-{seq:04}"),
                    rule_id: "SCA-VULN-DEP",
                    module_id: "sca-sbom-osv",
                    title: &format!("Vulnerable dependency: {} {}", comp.name, comp.version),
                    description: &adv.summary,
                    severity: adv.severity,
                    confidence: Confidence::Confirmed,
                    file_path: &comp.source_file,
                    line: 1,
                    evidence: comp.purl.clone(),
                    cwe: &cwe_refs,
                    cve_refs: &cve_strs,
                    frameworks: &["OWASP-A06", "SLSA-L2"],
                    sigma_refs: &[],
                    remediation: &fix,
                    fix_example: &format!("{} >= {}", comp.name, adv.fixed_version),
                    references: &[&adv.reference],
                },
            ));
            seq += 1;
        }
    }

    (components, findings)
}

/// Builds a CycloneDX 1.5 JSON representation of the scanned SBOM.
pub fn build_cyclonedx_json(components: &[SbomComponent], findings: &[Finding]) -> JsonValue {
    let mut root = BTreeMap::new();
    root.insert("bomFormat".into(), JsonValue::String("CycloneDX".into()));
    root.insert("specVersion".into(), JsonValue::String("1.5".into()));
    root.insert("version".into(), JsonValue::Number(1.0));

    let mut comp_arr = Vec::new();
    for c in components {
        let mut cm = BTreeMap::new();
        cm.insert("type".into(), JsonValue::String("library".into()));
        cm.insert("name".into(), JsonValue::String(c.name.clone()));
        cm.insert("version".into(), JsonValue::String(c.version.clone()));
        cm.insert("purl".into(), JsonValue::String(c.purl.clone()));
        cm.insert("bom-ref".into(), JsonValue::String(c.purl.clone()));
        comp_arr.push(JsonValue::Object(cm));
    }
    root.insert("components".into(), JsonValue::Array(comp_arr));

    let mut vuln_arr = Vec::new();
    for f in findings {
        if f.module_id != "sca-sbom-osv" {
            continue;
        }
        let mut vm = BTreeMap::new();
        let id = f
            .defense
            .cve_refs
            .first()
            .cloned()
            .unwrap_or_else(|| f.id.clone());
        vm.insert("id".into(), JsonValue::String(id));
        vm.insert(
            "description".into(),
            JsonValue::String(f.description.clone()),
        );
        let mut rating = BTreeMap::new();
        rating.insert(
            "severity".into(),
            JsonValue::String(f.severity.as_str().into()),
        );
        rating.insert("score".into(), JsonValue::Number(f.severity.score()));
        vm.insert(
            "ratings".into(),
            JsonValue::Array(vec![JsonValue::Object(rating)]),
        );
        let mut affect = BTreeMap::new();
        affect.insert("ref".into(), JsonValue::String(f.evidence_redacted.clone()));
        vm.insert(
            "affects".into(),
            JsonValue::Array(vec![JsonValue::Object(affect)]),
        );
        vuln_arr.push(JsonValue::Object(vm));
    }
    root.insert("vulnerabilities".into(), JsonValue::Array(vuln_arr));

    JsonValue::Object(root)
}

fn parse_cargo_lock(content: &str, path: &str) -> Vec<SbomComponent> {
    let mut out = Vec::new();
    let mut cur_name: Option<String> = None;
    let mut cur_ver: Option<String> = None;
    for line in content.lines() {
        let t = line.trim();
        if t == "[[package]]" {
            if let (Some(n), Some(v)) = (cur_name.take(), cur_ver.take()) {
                out.push(make_component("cargo", n, v, path));
            }
        } else if let Some(rest) = t.strip_prefix("name = ") {
            cur_name = Some(rest.trim_matches('"').to_string());
        } else if let Some(rest) = t.strip_prefix("version = ") {
            cur_ver = Some(rest.trim_matches('"').to_string());
        }
    }
    if let (Some(n), Some(v)) = (cur_name, cur_ver) {
        out.push(make_component("cargo", n, v, path));
    }
    out
}

fn parse_go_mod(content: &str, path: &str) -> Vec<SbomComponent> {
    let mut out = Vec::new();
    let mut in_require = false;
    for line in content.lines() {
        let t = line.split("//").next().unwrap_or("").trim();
        if t.is_empty() {
            continue;
        }
        if t.starts_with("require (") || t == "require(" {
            in_require = true;
            continue;
        }
        if in_require && t == ")" {
            in_require = false;
            continue;
        }
        let body = if in_require {
            Some(t)
        } else {
            t.strip_prefix("require ").map(str::trim)
        };
        if let Some(entry) = body {
            let mut parts = entry.split_whitespace();
            if let (Some(name), Some(ver)) = (parts.next(), parts.next()) {
                out.push(make_component(
                    "golang",
                    name.to_string(),
                    ver.trim_start_matches('v').to_string(),
                    path,
                ));
            }
        }
    }
    out
}

fn parse_package_lock(content: &str, path: &str) -> Vec<SbomComponent> {
    let mut out = Vec::new();
    let Ok(json) = parse_json(content) else {
        return out;
    };
    if let Some(deps) = json.get("dependencies").and_then(JsonValue::as_object) {
        for (name, info) in deps {
            if let Some(ver) = info.get_str("version") {
                out.push(make_component("npm", name.clone(), ver.to_string(), path));
            }
        }
    }
    if let Some(pkgs) = json.get("packages").and_then(JsonValue::as_object) {
        for (pkg_key, info) in pkgs {
            if let Some(name) = pkg_key.strip_prefix("node_modules/") {
                if let Some(ver) = info.get_str("version") {
                    out.push(make_component(
                        "npm",
                        name.to_string(),
                        ver.to_string(),
                        path,
                    ));
                }
            }
        }
    }
    out
}

fn parse_requirements(content: &str, path: &str) -> Vec<SbomComponent> {
    let mut out = Vec::new();
    for line in content.lines() {
        let t = line.split('#').next().unwrap_or("").trim();
        if t.is_empty() || t.starts_with('-') {
            continue;
        }
        if let Some((name, ver)) = t.split_once("==") {
            let clean_name = name.trim().split('[').next().unwrap_or(name).trim();
            out.push(make_component(
                "pypi",
                clean_name.to_string(),
                ver.trim().to_string(),
                path,
            ));
        }
    }
    out
}

fn parse_go_sum(content: &str, path: &str) -> Vec<SbomComponent> {
    let mut out = Vec::new();
    for line in content.lines() {
        let mut parts = line.split_whitespace();
        let (Some(name), Some(ver)) = (parts.next(), parts.next()) else {
            continue;
        };
        if ver.ends_with("/go.mod") {
            continue;
        }
        out.push(make_component(
            "golang",
            name.to_string(),
            ver.trim_start_matches('v').to_string(),
            path,
        ));
    }
    out
}

fn parse_yarn_lock(content: &str, path: &str) -> Vec<SbomComponent> {
    let mut out = Vec::new();
    let mut cur_name: Option<String> = None;
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if !line.starts_with(' ') && trimmed.ends_with(':') {
            let header = trimmed.trim_end_matches(':').trim_matches('"');
            let first = header
                .split(',')
                .next()
                .unwrap_or(header)
                .trim()
                .trim_matches('"');
            let name = if let Some(rest) = first.strip_prefix('@') {
                rest.split_once('@')
                    .map(|(n, _)| format!("@{n}"))
                    .unwrap_or_else(|| first.to_string())
            } else {
                first
                    .split_once('@')
                    .map(|(n, _)| n)
                    .unwrap_or(first)
                    .to_string()
            };
            cur_name = Some(name);
        } else if let Some(rest) = trimmed.strip_prefix("version ") {
            if let Some(n) = cur_name.take() {
                let ver = rest.trim().trim_matches('"').to_string();
                if !ver.is_empty() {
                    out.push(make_component("npm", n, ver, path));
                }
            }
        }
    }
    out
}

fn parse_pyproject(content: &str, path: &str) -> Vec<SbomComponent> {
    let mut out = Vec::new();
    for line in content.lines() {
        let t = line
            .trim()
            .trim_end_matches(',')
            .trim_matches('"')
            .trim_matches('\'');
        if let Some((name, ver)) = t.split_once("==") {
            let clean = name.trim().split('[').next().unwrap_or(name).trim();
            if !clean.is_empty()
                && clean
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
            {
                out.push(make_component(
                    "pypi",
                    clean.to_string(),
                    ver.trim().to_string(),
                    path,
                ));
            }
        }
    }
    out
}

fn parse_cyclonedx(content: &str, path: &str) -> Vec<SbomComponent> {
    let mut out = Vec::new();
    let Ok(json) = parse_json(content) else {
        return out;
    };
    let Some(comps) = json.get("components").and_then(JsonValue::as_array) else {
        return out;
    };
    for c in comps {
        let Some(name) = c.get_str("name") else {
            continue;
        };
        let Some(ver) = c.get_str("version") else {
            continue;
        };
        let eco = c
            .get_str("purl")
            .and_then(|p| p.strip_prefix("pkg:"))
            .and_then(|r| r.split('/').next())
            .unwrap_or("generic");
        out.push(make_component(eco, name.to_string(), ver.to_string(), path));
    }
    out
}

fn make_component(eco: &str, name: String, version: String, path: &str) -> SbomComponent {
    let encoded_name = if name.starts_with('@') {
        name.replacen('@', "%40", 1)
    } else {
        name.clone()
    };
    let purl = format!("pkg:{eco}/{encoded_name}@{version}");
    SbomComponent {
        name,
        version,
        ecosystem: eco.into(),
        purl,
        source_file: path.replace('\\', "/"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parsers_extract_components() {
        let cargo = "[[package]]\nname = \"openssl\"\nversion = \"0.10.45\"\n";
        assert_eq!(parse_cargo_lock(cargo, "Cargo.lock").len(), 1);

        let gomod = "module ex\nrequire (\n\tgolang.org/x/net v0.17.0 // indirect\n)\n";
        let g = parse_go_mod(gomod, "go.mod");
        assert_eq!(g.len(), 1);
        assert_eq!(g[0].version, "0.17.0");

        let req = "requests==2.30.0\n# comment\nPyYAML==5.3.1\n";
        assert_eq!(parse_requirements(req, "requirements.txt").len(), 2);

        let npm = r#"{"dependencies":{"lodash":{"version":"4.17.20"}}}"#;
        let n = parse_package_lock(npm, "package-lock.json");
        assert_eq!(n.len(), 1);
        assert_eq!(n[0].purl, "pkg:npm/lodash@4.17.20");

        let gosum = "golang.org/x/net v0.15.0 h1:abc=\ngolang.org/x/net v0.15.0/go.mod h1:def=\n";
        let gs = parse_go_sum(gosum, "go.sum");
        assert_eq!(gs.len(), 1);
        assert_eq!(gs[0].version, "0.15.0");

        let yarn = "\"@babel/core@^7.20.0\":\n  version \"7.22.1\"\n";
        let y = parse_yarn_lock(yarn, "yarn.lock");
        assert_eq!(y.len(), 1);
        assert_eq!(y[0].purl, "pkg:npm/%40babel/core@7.22.1");

        let pyproj = "dependencies = [\n  \"requests==2.30.0\",\n]\n";
        let pp = parse_pyproject(pyproj, "pyproject.toml");
        assert_eq!(pp.len(), 1);
        assert_eq!(pp[0].name, "requests");

        let cdx = r#"{"bomFormat":"CycloneDX","components":[{"name":"sqlx","version":"0.7.4","purl":"pkg:cargo/sqlx@0.7.4"}]}"#;
        let c = parse_cyclonedx(cdx, "bom.cdx.json");
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].ecosystem, "cargo");
    }
}
