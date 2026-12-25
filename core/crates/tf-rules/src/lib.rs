//! Declarative module registry and execution orchestrator for all 10 Rust defensive analyzers
//! plus custom TOML rule packs, `.gramfuzzignore` exclusions, and inline suppressions.

pub mod custom;
pub mod iac;
pub mod sast;
pub mod sca;
pub mod secrets;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use tf_crypto::compute_fingerprint;
use tf_kb::KnowledgeBase;
use tf_model::json::{str_vec_to_json, JsonValue};
use tf_model::toml::parse_toml;
use tf_model::{
    normalize_path, Confidence, CoverageReport, DefenseMapping, Finding, ModuleManifest,
    Remediation, SbomComponent, Severity,
};

const SKIP_DIRS: &[&str] = &[
    ".git",
    "target",
    "node_modules",
    ".gocache",
    ".gotmp",
    "bin",
    "out",
    "dist",
];
const MAX_FILE_BYTES: u64 = 512 * 1024;

#[derive(Clone, Debug)]
pub struct ScannedFile {
    pub rel_path: String,
    pub content: String,
}

#[derive(Clone, Debug, Default)]
pub struct ScanOptions<'a> {
    pub enabled_modules: &'a [String],
    pub plugins_dir: Option<&'a Path>,
    pub rules_dir: Option<&'a Path>,
    pub exclude_paths: &'a [String],
    pub dry_run: bool,
}

pub struct FindingSpec<'a> {
    pub id: String,
    pub rule_id: &'a str,
    pub module_id: &'a str,
    pub title: &'a str,
    pub description: &'a str,
    pub severity: Severity,
    pub confidence: Confidence,
    pub file_path: &'a str,
    pub line: u32,
    pub evidence: String,
    pub cwe: &'a [&'a str],
    pub cve_refs: &'a [&'a str],
    pub frameworks: &'a [&'a str],
    pub sigma_refs: &'a [&'a str],
    pub remediation: &'a str,
    pub fix_example: &'a str,
    pub references: &'a [&'a str],
}

pub fn make_finding(kb: &KnowledgeBase, spec: FindingSpec<'_>) -> Finding {
    let norm_path = normalize_path(spec.file_path);
    let cwes: Vec<String> = spec.cwe.iter().map(|s| (*s).to_string()).collect();
    let (mitigation_refs, d3fend_refs) = kb.mitigations_for_cwe(&cwes);
    let fp = compute_fingerprint(spec.rule_id, &norm_path, spec.line, &spec.evidence);

    Finding {
        id: spec.id,
        rule_id: spec.rule_id.into(),
        module_id: spec.module_id.into(),
        title: spec.title.into(),
        description: spec.description.into(),
        severity: spec.severity,
        confidence: spec.confidence,
        file_path: norm_path,
        line: spec.line,
        evidence_redacted: spec.evidence,
        fingerprint: fp,
        remediation: Remediation {
            summary: spec.remediation.into(),
            fix_example: spec.fix_example.into(),
            references: spec.references.iter().map(|s| (*s).to_string()).collect(),
        },
        defense: DefenseMapping {
            cwe: cwes,
            cve_refs: spec.cve_refs.iter().map(|s| (*s).to_string()).collect(),
            framework_refs: spec.frameworks.iter().map(|s| (*s).to_string()).collect(),
            mitigation_refs,
            d3fend_refs,
            sigma_refs: spec.sigma_refs.iter().map(|s| (*s).to_string()).collect(),
        },
    }
}

/// Loads all `modules/*/manifest.toml` descriptors from disk.
pub fn load_modules(modules_dir: &Path) -> Vec<ModuleManifest> {
    let mut manifests = Vec::new();
    let Ok(entries) = fs::read_dir(modules_dir) else {
        return manifests;
    };
    let mut paths: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|e| e.path().join("manifest.toml"))
        .filter(|p| p.exists())
        .collect();
    paths.sort();

    for p in paths {
        if let Ok(raw) = fs::read_to_string(&p) {
            if let Ok(doc) = parse_toml(&raw) {
                manifests.push(ModuleManifest {
                    id: doc.get_str("id").unwrap_or("unknown").into(),
                    name: doc.get_str("name").unwrap_or("Unnamed Module").into(),
                    category: doc.get_str("category").unwrap_or("defensive").into(),
                    phase: doc.get_str("phase").unwrap_or("audit").into(),
                    risk: doc.get_str("risk").unwrap_or("safe").into(),
                    dry_run: doc.get_bool("dry_run").unwrap_or(true),
                    description: doc.get_str("description").unwrap_or_default().into(),
                    frameworks: doc.get_string_array("frameworks"),
                    cwe: doc.get_string_array("cwe"),
                    mitigations: doc.get_string_array("mitigations"),
                    d3fend: doc.get_string_array("d3fend"),
                    sigma_rules: doc.get_string_array("sigma_rules"),
                    inputs: doc.get_string_array("inputs"),
                    outputs: doc.get_string_array("outputs"),
                    tests: doc.get_string_array("tests"),
                });
            }
        }
    }
    manifests
}

/// Walks a directory safely (skipping VCS/build dirs, `.gramfuzzignore` entries,
/// CLI `exclude_paths`, binaries, and oversized files).
pub fn collect_files(root: &Path) -> Vec<ScannedFile> {
    collect_files_with_excludes(root, &[])
}

pub fn collect_files_with_excludes(root: &Path, cli_excludes: &[String]) -> Vec<ScannedFile> {
    let mut excludes: Vec<String> = cli_excludes
        .iter()
        .map(|s| normalize_path(s.trim().trim_end_matches('/')))
        .filter(|s| !s.is_empty())
        .collect();

    let ignore_file = root.join(".gramfuzzignore");
    if let Ok(raw) = fs::read_to_string(&ignore_file) {
        for line in raw.lines() {
            let t = line.trim();
            if t.is_empty() || t.starts_with('#') {
                continue;
            }
            excludes.push(normalize_path(t.trim_end_matches('/')));
        }
    }

    let mut out = Vec::new();
    walk(root, root, &excludes, &mut out);
    out.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    out
}

fn is_excluded(rel: &str, excludes: &[String]) -> bool {
    for pat in excludes {
        if rel == pat
            || rel.starts_with(&format!("{pat}/"))
            || (pat.starts_with("*.") && rel.ends_with(&pat[1..]))
            || (pat.contains('/') && rel.contains(pat.as_str()))
        {
            return true;
        }
    }
    false
}

fn walk(root: &Path, dir: &Path, excludes: &[String], out: &mut Vec<ScannedFile>) {
    if dir.is_file() {
        read_one(root, dir, excludes, out);
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.filter_map(Result::ok) {
        let p = entry.path();
        if let Some(name) = p.file_name().and_then(|s| s.to_str()) {
            if SKIP_DIRS.contains(&name) {
                continue;
            }
        }
        let rel = p
            .strip_prefix(root)
            .unwrap_or(&p)
            .to_string_lossy()
            .replace('\\', "/");
        if is_excluded(&rel, excludes) {
            continue;
        }
        if p.is_dir() {
            walk(root, &p, excludes, out);
        } else if p.is_file() {
            read_one(root, &p, excludes, out);
        }
    }
}

fn read_one(root: &Path, file: &Path, excludes: &[String], out: &mut Vec<ScannedFile>) {
    let Ok(meta) = fs::metadata(file) else {
        return;
    };
    if meta.len() > MAX_FILE_BYTES {
        return;
    }
    let Ok(bytes) = fs::read(file) else {
        return;
    };
    if bytes.contains(&0) {
        return;
    }
    let Ok(content) = String::from_utf8(bytes) else {
        return;
    };
    let rel = if root == file {
        file.file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("file")
            .to_string()
    } else {
        file.strip_prefix(root)
            .unwrap_or(file)
            .to_string_lossy()
            .replace('\\', "/")
    };
    if is_excluded(&rel, excludes) {
        return;
    }
    out.push(ScannedFile {
        rel_path: rel,
        content,
    });
}

/// Checks if a line (or the line immediately preceding it) contains an explicit
/// `gramfuzz:ignore <RULE_ID>` or `gramfuzz:ignore ALL` directive.
fn is_inline_suppressed(files: &[ScannedFile], file_path: &str, line: u32, rule_id: &str) -> bool {
    if line == 0 {
        return false;
    }
    let Some(file) = files.iter().find(|f| f.rel_path == file_path) else {
        return false;
    };
    let lines: Vec<&str> = file.content.lines().collect();
    let idx = (line - 1) as usize;
    let check_line = |l: &str| -> bool {
        let Some(pos) = l.find("gramfuzz:ignore") else {
            return false;
        };
        let rest = l[pos + "gramfuzz:ignore".len()..].trim();
        rest.split(|c: char| c.is_whitespace() || c == ',' || c == ';')
            .any(|tok| tok == "ALL" || tok.eq_ignore_ascii_case(rule_id))
    };

    if idx < lines.len() && check_line(lines[idx]) {
        return true;
    }
    if idx > 0 && idx - 1 < lines.len() && check_line(lines[idx - 1]) {
        return true;
    }
    false
}

#[derive(Clone, Debug)]
pub struct ScanResult {
    pub target_path: String,
    pub files_scanned: u32,
    pub findings: Vec<Finding>,
    pub inline_suppressed: u32,
    pub components: Vec<SbomComponent>,
    pub coverage: CoverageReport,
}

impl ScanResult {
    pub fn to_json(&self, protocol_version: &str) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert(
            "protocol_version".into(),
            JsonValue::String(protocol_version.into()),
        );
        m.insert(
            "target_path".into(),
            JsonValue::String(normalize_path(&self.target_path)),
        );
        m.insert(
            "files_scanned".into(),
            JsonValue::Number(self.files_scanned as f64),
        );
        m.insert(
            "inline_suppressed".into(),
            JsonValue::Number(self.inline_suppressed as f64),
        );
        m.insert(
            "findings".into(),
            JsonValue::Array(self.findings.iter().map(Finding::to_json).collect()),
        );
        m.insert(
            "components".into(),
            JsonValue::Array(self.components.iter().map(SbomComponent::to_json).collect()),
        );
        m.insert("coverage".into(), self.coverage.to_json());
        JsonValue::Object(m)
    }
}

pub fn run_scan(
    target_path: &Path,
    kb: &KnowledgeBase,
    enabled_modules: &[String],
    plugins_dir: Option<&Path>,
    dry_run: bool,
) -> ScanResult {
    run_scan_with_options(
        target_path,
        kb,
        ScanOptions {
            enabled_modules,
            plugins_dir,
            rules_dir: None,
            exclude_paths: &[],
            dry_run,
        },
    )
}

pub fn run_scan_with_options(
    target_path: &Path,
    kb: &KnowledgeBase,
    opts: ScanOptions<'_>,
) -> ScanResult {
    let files = collect_files_with_excludes(target_path, opts.exclude_paths);
    let mut raw_findings = Vec::new();
    let mut components = Vec::new();

    if !opts.dry_run {
        let run_all = opts.enabled_modules.is_empty();
        let is_on = |id: &str| run_all || opts.enabled_modules.iter().any(|m| m == id);

        if is_on("secrets-scanner") {
            raw_findings.extend(secrets::scan_secrets(&files, kb));
        }
        if is_on("bot-config-audit") {
            raw_findings.extend(secrets::scan_bot_configs(&files, kb));
        }
        if is_on("iac-docker") {
            raw_findings.extend(iac::scan_docker(&files, kb));
        }
        if is_on("iac-kubernetes") {
            raw_findings.extend(iac::scan_kubernetes(&files, kb));
        }
        if is_on("iac-terraform") {
            raw_findings.extend(iac::scan_terraform(&files, kb));
        }
        if is_on("cicd-hardening") {
            raw_findings.extend(iac::scan_cicd(&files, kb));
        }
        if is_on("web-config-audit") {
            raw_findings.extend(iac::scan_web_configs(&files, kb));
        }
        if is_on("sast-code-patterns") {
            raw_findings.extend(sast::scan_sast(&files, kb));
        }
        if is_on("sca-sbom-osv") {
            let (comps, sca_findings) = sca::scan_sca(&files, kb);
            components = comps;
            raw_findings.extend(sca_findings);
        }
        if let Some(rd) = opts.rules_dir {
            if rd.is_dir() {
                let custom_rules = custom::load_custom_rules(rd);
                raw_findings.extend(custom::scan_custom_rules(&files, &custom_rules, kb));
            }
        }
        if let Some(pd) = opts.plugins_dir {
            if pd.is_dir() {
                raw_findings.extend(tf_plugin::run_plugins(pd, target_path));
            }
        }
    }

    let mut findings = Vec::with_capacity(raw_findings.len());
    let mut inline_suppressed = 0u32;
    for f in raw_findings {
        if is_inline_suppressed(&files, &f.file_path, f.line, &f.rule_id) {
            inline_suppressed += 1;
        } else {
            findings.push(f);
        }
    }

    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.file_path.cmp(&b.file_path))
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
    });

    let coverage = compute_coverage(&findings, kb);

    ScanResult {
        target_path: target_path.to_string_lossy().replace('\\', "/"),
        files_scanned: files.len() as u32,
        findings,
        inline_suppressed,
        components,
        coverage,
    }
}

/// Blue Team detection matrix: correlates findings against ATT&CK Mitigations,
/// D3FEND techniques, and Sigma rules to report defensive control coverage.
pub fn compute_coverage(findings: &[Finding], kb: &KnowledgeBase) -> CoverageReport {
    let mut rec_sigma = BTreeSet::new();
    let mut rec_mits = BTreeSet::new();
    let mut triggered_domains = BTreeSet::new();

    for f in findings {
        for s in &f.defense.sigma_refs {
            rec_sigma.insert(s.clone());
        }
        for m in &f.defense.mitigation_refs {
            rec_mits.insert(m.clone());
        }
        if f.severity >= Severity::High {
            triggered_domains.insert(f.module_id.clone());
        }
    }

    let total_controls = kb.sigma_rules.len().max(1) as u32;
    let covered_controls = rec_sigma.len().min(total_controls as usize) as u32;
    let coverage_percent = if findings.is_empty() {
        100.0
    } else {
        ((covered_controls as f64 / total_controls as f64) * 100.0 * 10.0).round() / 10.0
    };

    CoverageReport {
        coverage_percent,
        covered_controls,
        total_controls,
        recommended_sigma_rules: rec_sigma.into_iter().collect(),
        recommended_mitigations: rec_mits.into_iter().collect(),
        uncovered_domains: triggered_domains.into_iter().collect(),
    }
}

pub fn modules_to_json(mods: &[ModuleManifest]) -> JsonValue {
    JsonValue::Array(mods.iter().map(ModuleManifest::to_json).collect())
}

pub fn coverage_to_json(cov: &CoverageReport) -> JsonValue {
    let mut m = BTreeMap::new();
    m.insert(
        "coverage_percent".into(),
        JsonValue::Number(cov.coverage_percent),
    );
    m.insert(
        "covered_controls".into(),
        JsonValue::Number(cov.covered_controls as f64),
    );
    m.insert(
        "total_controls".into(),
        JsonValue::Number(cov.total_controls as f64),
    );
    m.insert(
        "recommended_sigma_rules".into(),
        str_vec_to_json(&cov.recommended_sigma_rules),
    );
    m.insert(
        "recommended_mitigations".into(),
        str_vec_to_json(&cov.recommended_mitigations),
    );
    m.insert(
        "uncovered_domains".into(),
        str_vec_to_json(&cov.uncovered_domains),
    );
    JsonValue::Object(m)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn workspace_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("..")
    }

    #[test]
    fn test_all_analyzers_detect_and_redact() {
        let kb = KnowledgeBase::default();
        let fake_aws = ["AKIA", "IOSFODNN7EXAMPLE"].join("");
        let files = vec![
            ScannedFile {
                rel_path: "config/bot.env".into(),
                content: format!(
                    "AWS_ACCESS_KEY_ID={fake_aws}\nVERIFY_SIGNATURE=false\nDEBUG=true\n"
                ),
            },
            ScannedFile {
                rel_path: "Dockerfile".into(),
                content: "FROM alpine:latest\nADD https://example.com/a.tgz /tmp/\n".into(),
            },
            ScannedFile {
                rel_path: "k8s/app.yaml".into(),
                content: "apiVersion: v1\nkind: Pod\nspec:\n  containers:\n    - securityContext:\n        privileged: true\n".into(),
            },
            ScannedFile {
                rel_path: "terraform/main.tf".into(),
                content: "acl = \"public-read\"\nhttp_tokens = \"optional\"\n".into(),
            },
            ScannedFile {
                rel_path: ".github/workflows/ci.yml".into(),
                content: "on: pull_request_target\njobs:\n  b:\n    steps:\n      - uses: actions/checkout@v4\n".into(),
            },
            ScannedFile {
                rel_path: "nginx.conf".into(),
                content: "ssl_protocols TLSv1 TLSv1.1;\nautoindex on;\n".into(),
            },
            ScannedFile {
                rel_path: "app.py".into(),
                content: "import pickle, yaml, subprocess\nres = eval(x)\npickle.loads(b)\nyaml.load(s)\nsubprocess.run(cmd, shell=True)\n".into(),
            },
            ScannedFile {
                rel_path: "ui.js".into(),
                content: "el.innerHTML = x;\nconst f = new Function(y);\n".into(),
            },
            ScannedFile {
                rel_path: "handler.go".into(),
                content: "package p\nimport \"crypto/md5\"\nvar c = &tls.Config{InsecureSkipVerify: true}\nvar q = fmt.Sprintf(\"SELECT * FROM u WHERE id=%s\", id)\n".into(),
            },
        ];

        let sec = secrets::scan_secrets(&files, &kb);
        assert!(!sec.is_empty());
        assert!(!sec[0].evidence_redacted.contains(&fake_aws));

        assert!(secrets::scan_bot_configs(&files, &kb).len() >= 2);
        assert!(iac::scan_docker(&files, &kb).len() >= 3);
        assert!(iac::scan_kubernetes(&files, &kb).len() >= 2);
        assert!(iac::scan_terraform(&files, &kb).len() >= 2);
        assert!(iac::scan_cicd(&files, &kb).len() >= 3);
        assert!(iac::scan_web_configs(&files, &kb).len() >= 4);
        assert!(sast::scan_sast(&files, &kb).len() >= 8);
    }

    #[test]
    fn test_hardened_clean_fixtures_zero_false_positives() {
        let kb = KnowledgeBase::default();
        let clean = vec![
            ScannedFile {
                rel_path: "Dockerfile".into(),
                content: "FROM alpine:3.20@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\nRUN adduser -D app\nUSER app\nHEALTHCHECK CMD true\n".into(),
            },
            ScannedFile {
                rel_path: "nginx.conf".into(),
                content: "server_tokens off;\nautoindex off;\nssl_protocols TLSv1.2 TLSv1.3;\nadd_header Strict-Transport-Security \"max-age=31536000\";\nadd_header Content-Security-Policy \"default-src 'self'\";\nadd_header X-Content-Type-Options \"nosniff\";\nadd_header X-Frame-Options \"DENY\";\n".into(),
            },
            ScannedFile {
                rel_path: "app.py".into(),
                content: "import json, yaml, hashlib\ndata = yaml.safe_load(raw)\nd = hashlib.sha256(b'ok').hexdigest()\n".into(),
            },
            ScannedFile {
                rel_path: "config/bot.env".into(),
                content: "DEBUG=false\nVERIFY_SIGNATURE=true\nCORS_ORIGINS=https://app.example.org\nADMIN_IDS=1001,1002\n".into(),
            },
        ];

        assert!(secrets::scan_secrets(&clean, &kb).is_empty());
        assert!(secrets::scan_bot_configs(&clean, &kb).is_empty());
        assert!(iac::scan_docker(&clean, &kb).is_empty());
        assert!(iac::scan_web_configs(&clean, &kb).is_empty());
        assert!(sast::scan_sast(&clean, &kb).is_empty());

        // Regression tests for pinned SHA + inline comment, prose/Rust paths, and PEM boundaries
        let gha_pinned = vec![ScannedFile {
            rel_path: ".github/workflows/ci.yml".into(),
            content: "permissions:\n  contents: read\njobs:\n  b:\n    steps:\n      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2\n".into(),
        }];
        assert!(iac::scan_cicd(&gha_pinned, &kb).is_empty());

        let prose_and_pem = vec![
            ScannedFile {
                rel_path: "README.md".into(),
                content:
                    "Secret Hygiene: always call tf_crypto::redact_secret before writing logs.\n"
                        .into(),
            },
            ScannedFile {
                rel_path: "key.pem".into(),
                content: "-----BEGIN RSA PRIVATE KEY-----\n".into(), // gramfuzz:ignore SEC-PRIVATE-KEY
            },
        ];
        let sec_hits = secrets::scan_secrets(&prose_and_pem, &kb);
        assert_eq!(sec_hits.len(), 1);
        assert_eq!(sec_hits[0].rule_id, "SEC-PRIVATE-KEY");
    }

    #[test]
    fn test_sast_token_boundaries_comments_and_multistage_iac_precision() {
        let kb = KnowledgeBase::default();

        // 1. SAST must ignore identifier suffixes (`retrieval(`), string literals, and block comments/docstrings
        let tricky_code = vec![
            ScannedFile {
                rel_path: "clean.py".into(),
                content: "\"\"\"\neval(not_real)\n\"\"\"\nmsg = \"never call eval(x)\"\nval = retrieval(123)\n".into(),
            },
            ScannedFile {
                rel_path: "clean.js".into(),
                content: "/*\n eval(commented_out);\n el.innerHTML = x;\n*/\nconst msg = 'do not use eval(1)';\nmy_eval(1);\n".into(),
            },
        ];
        assert!(sast::scan_sast(&tricky_code, &kb).is_empty());

        // 2. Terraform must ignore 0.0.0.0/0 inside egress blocks, but flag ingress blocks
        let tf_egress_only = vec![ScannedFile {
            rel_path: "net.tf".into(),
            content: "resource \"aws_security_group\" \"app\" {\n  egress {\n    cidr_blocks = [\"0.0.0.0/0\"]\n  }\n}\n".into(),
        }];
        assert!(iac::scan_terraform(&tf_egress_only, &kb).is_empty());

        // 3. Multi-stage Dockerfile with `FROM scratch` final stage does not fail DOCKER-MISSING-USER
        let multi_stage = vec![ScannedFile {
            rel_path: "Dockerfile".into(),
            content: "FROM golang:1.23@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef AS builder\nRUN go build .\nFROM scratch\nCOPY --from=builder /app /app\nHEALTHCHECK CMD [\"/app\", \"--health\"]\n".into(),
        }];
        assert!(iac::scan_docker(&multi_stage, &kb).is_empty());

        // 4. Multi-document K8s YAML isolates ClusterRole from a hardened Deployment
        let k8s_multi = vec![ScannedFile {
            rel_path: "stack.yaml".into(),
            content: "apiVersion: apps/v1\nkind: Deployment\nspec:\n  template:\n    spec:\n      containers:\n        - securityContext:\n            runAsNonRoot: true\n            readOnlyRootFilesystem: true\n          resources:\n            limits:\n              cpu: 100m\n---\napiVersion: v1\nkind: ConfigMap\ndata:\n  note: \"*\"\n".into(),
        }];
        assert!(iac::scan_kubernetes(&k8s_multi, &kb).is_empty());
    }

    #[test]
    fn test_fuzz_stress_parsers_never_panic_on_malformed_inputs() {
        let kb = KnowledgeBase::default();
        let corpus = [
            "",
            "\0\x01\u{00ff}",
            "{{{{[[[",
            "\"\"\"unclosed docstring\neval(x)",
            "/* unclosed block comment",
            "FROM \nUSER \nADD ",
            "---\n---\napiVersion: v1\nkind: Pod\n",
            "resource \"a\" { { { } } } } }",
            "postgres://:@@@:::",
            "uses: @@@#comment",
        ];
        for (i, &sample) in corpus.iter().enumerate() {
            let files = vec![
                ScannedFile {
                    rel_path: format!("f{i}.py"),
                    content: sample.into(),
                },
                ScannedFile {
                    rel_path: format!("f{i}.js"),
                    content: sample.into(),
                },
                ScannedFile {
                    rel_path: format!("f{i}.go"),
                    content: sample.into(),
                },
                ScannedFile {
                    rel_path: format!("f{i}.tf"),
                    content: sample.into(),
                },
                ScannedFile {
                    rel_path: format!("f{i}.yaml"),
                    content: sample.into(),
                },
                ScannedFile {
                    rel_path: "Dockerfile".into(),
                    content: sample.into(),
                },
                ScannedFile {
                    rel_path: "package-lock.json".into(),
                    content: sample.into(),
                },
                ScannedFile {
                    rel_path: "yarn.lock".into(),
                    content: sample.into(),
                },
                ScannedFile {
                    rel_path: "go.sum".into(),
                    content: sample.into(),
                },
            ];
            let _ = secrets::scan_secrets(&files, &kb);
            let _ = sast::scan_sast(&files, &kb);
            let _ = iac::scan_docker(&files, &kb);
            let _ = iac::scan_kubernetes(&files, &kb);
            let _ = iac::scan_terraform(&files, &kb);
            let _ = iac::scan_cicd(&files, &kb);
            let _ = sca::scan_sca(&files, &kb);
            let _ = tf_model::json::parse_json(sample);
            let _ = tf_model::toml::parse_toml(sample);
            let _ = tf_protocol::decode_finding_proto(sample.as_bytes());
            let _ = tf_plugin::wasm_vm::WasmInstance::from_bytes(sample.as_bytes());
        }
    }

    #[test]
    fn test_inline_suppression_directive() {
        let files = vec![ScannedFile {
            rel_path: "app.py".into(),
            content: "x = eval(safe_expr)  # gramfuzz:ignore SAST-PY-EVAL\n# gramfuzz:ignore ALL\ny = eval(other)\nz = eval(active)\n".into(),
        }];
        assert!(is_inline_suppressed(&files, "app.py", 1, "SAST-PY-EVAL"));
        assert!(is_inline_suppressed(&files, "app.py", 3, "SAST-PY-EVAL"));
        assert!(!is_inline_suppressed(&files, "app.py", 4, "SAST-PY-EVAL"));
    }

    #[test]
    fn test_custom_toml_rules_engine() {
        let kb = KnowledgeBase::default();
        let rules = vec![custom::CustomRule {
            id: "CUST-NO-HTTP-API".into(),
            title: "Plaintext internal API URL".into(),
            description: "Internal services must use HTTPS.".into(),
            severity: Severity::Medium,
            file_suffix: ".env".into(),
            contains: "http://internal.".into(),
            not_contains: "localhost".into(),
            cwe: vec!["CWE-319".into()],
            remediation: "Switch to https://".into(),
        }];
        let files = vec![ScannedFile {
            rel_path: "service.env".into(),
            content: "API_URL=http://internal.corp/v1\nLOCAL=http://internal.localhost/v1\n".into(),
        }];
        let res = custom::scan_custom_rules(&files, &rules, &kb);
        assert_eq!(res.len(), 1);
        assert_eq!(res[0].rule_id, "CUST-NO-HTTP-API");
        assert_eq!(res[0].line, 1);
    }

    #[test]
    fn test_catalog_and_kb_drift_guard() {
        let root = workspace_root();
        let kb = KnowledgeBase::load_from_dir(&root.join("kb")).expect("load real kb");
        let mods = load_modules(&root.join("modules"));

        assert!(
            mods.len() >= 10,
            "expected at least 10 defensive modules in modules/, found {}",
            mods.len()
        );
        let sigma_ids: BTreeSet<&str> = kb.sigma_rules.iter().map(|s| s.id.as_str()).collect();
        let control_ids: BTreeSet<&str> = kb.controls.iter().map(|c| c.id.as_str()).collect();

        for m in &mods {
            assert!(!m.id.is_empty(), "module id cannot be empty");
            assert!(!m.name.is_empty(), "module {} missing name", m.id);
            assert_eq!(
                m.risk, "safe",
                "module {} must have defensive risk = 'safe'",
                m.id
            );
            assert!(
                !m.frameworks.is_empty(),
                "module {} missing framework mapping",
                m.id
            );
            for s in &m.sigma_rules {
                assert!(
                    sigma_ids.contains(s.as_str()),
                    "module {} references unknown Sigma rule {}",
                    m.id,
                    s
                );
            }
            for mit in &m.mitigations {
                assert!(
                    control_ids.contains(mit.as_str()),
                    "module {} references unknown ATT&CK Mitigation {}",
                    m.id,
                    mit
                );
            }
            for d3 in &m.d3fend {
                assert!(
                    control_ids.contains(d3.as_str()),
                    "module {} references unknown D3FEND control {}",
                    m.id,
                    d3
                );
            }
        }
    }
}
