//! `gramfuzz-core` — Offline defensive security analysis engine binary.
//! Speaks JSON-RPC 2.0 over stdio (`--serve-stdio`), emits Proto3 wire self-test
//! vectors (`--proto-self-test`), and offers direct standalone subcommands.

use std::collections::BTreeMap;
use std::env;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use tf_crypto::to_hex;
use tf_kb::KnowledgeBase;
use tf_model::json::{str_vec_to_json, JsonValue};
use tf_model::{Confidence, DefenseMapping, Finding, Remediation, Severity};
use tf_protocol::{
    encode_finding_proto, format_rpc_error, format_rpc_result, RpcRequest, PROTOCOL_VERSION,
};
use tf_rules::{
    load_modules, modules_to_json, run_scan, run_scan_with_options, sca::build_cyclonedx_json,
    ScanOptions,
};

const ENGINE_VERSION: &str = "2.0.0";

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        eprintln!("Usage: gramfuzz-core --serve-stdio | --proto-self-test | scan <path> | sbom <path> | verify-plugin <dir> | kb-info | modules");
        std::process::exit(2);
    }

    match args[1].as_str() {
        "--serve-stdio" => serve_stdio(),
        "--proto-self-test" => {
            let sample = sample_proto_finding();
            let wire = encode_finding_proto(&sample);
            println!("{}", to_hex(&wire));
        }
        "scan" => {
            let target = args.get(2).map(String::as_str).unwrap_or(".");
            let kb_dir = find_sibling_dir(&args, "--kb", "kb");
            let plugins_dir = flag_value(&args, "--plugins").map(PathBuf::from);
            let kb = KnowledgeBase::load_from_dir(&kb_dir).unwrap_or_default();
            let res = run_scan(Path::new(target), &kb, &[], plugins_dir.as_deref(), false);
            println!("{}", res.to_json(PROTOCOL_VERSION).to_json_string());
        }
        "sbom" => {
            let target = args.get(2).map(String::as_str).unwrap_or(".");
            let kb_dir = find_sibling_dir(&args, "--kb", "kb");
            let kb = KnowledgeBase::load_from_dir(&kb_dir).unwrap_or_default();
            let enabled = vec!["sca-sbom-osv".to_string()];
            let res = run_scan(Path::new(target), &kb, &enabled, None, false);
            println!(
                "{}",
                build_cyclonedx_json(&res.components, &res.findings).to_json_string()
            );
        }
        "verify-plugin" => {
            let Some(dir) = args.get(2) else {
                eprintln!("missing plugin directory");
                std::process::exit(2);
            };
            match tf_plugin::verify_plugin(Path::new(dir)) {
                Ok(ver) => {
                    println!("{}", ver.to_json().to_json_string());
                    if !ver.digest_valid || !ver.sandbox_valid {
                        std::process::exit(1);
                    }
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    std::process::exit(1);
                }
            }
        }
        "kb-info" => {
            let kb_dir = find_sibling_dir(&args, "--kb", "kb");
            let kb = KnowledgeBase::load_from_dir(&kb_dir).unwrap_or_default();
            println!("{}", kb.summary_json().to_json_string());
        }
        "modules" => {
            let mod_dir = find_sibling_dir(&args, "--modules", "modules");
            let mods = load_modules(&mod_dir);
            println!("{}", modules_to_json(&mods).to_json_string());
        }
        other => {
            eprintln!("unknown command: {other}");
            std::process::exit(2);
        }
    }
}

fn serve_stdio() {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = stdout.lock();

    for line in stdin.lock().lines() {
        let Ok(raw) = line else {
            break;
        };
        if raw.trim().is_empty() {
            continue;
        }
        let response = match RpcRequest::parse(&raw) {
            Ok(req) => handle_rpc(req),
            Err(e) => format_rpc_error(0, -32700, &e),
        };
        if writeln!(out, "{response}").is_err() || out.flush().is_err() {
            break;
        }
    }
}

fn handle_rpc(req: RpcRequest) -> String {
    match req.method.as_str() {
        "engine.handshake" => {
            let client_ver = req
                .params
                .get_str("protocol_version")
                .unwrap_or(PROTOCOL_VERSION);
            let compatible = client_ver == PROTOCOL_VERSION;
            let caps = vec![
                "secrets-scanner".into(),
                "iac-docker".into(),
                "iac-kubernetes".into(),
                "iac-terraform".into(),
                "cicd-hardening".into(),
                "bot-config-audit".into(),
                "web-config-audit".into(),
                "sast-code-patterns".into(),
                "sca-sbom-osv".into(),
                "blue-detection-matrix".into(),
                "custom-toml-rules".into(),
                "inline-suppressions".into(),
                "proto3-wire-v1".into(),
                "plugin-wasm-verify".into(),
                "plugin-rpc-sandbox".into(),
            ];
            let mut m = BTreeMap::new();
            m.insert(
                "server_name".into(),
                JsonValue::String("gramfuzz-core".into()),
            );
            m.insert(
                "engine_version".into(),
                JsonValue::String(ENGINE_VERSION.into()),
            );
            m.insert(
                "protocol_version".into(),
                JsonValue::String(PROTOCOL_VERSION.into()),
            );
            m.insert("compatible".into(), JsonValue::Bool(compatible));
            m.insert("capabilities".into(), str_vec_to_json(&caps));
            format_rpc_result(req.id, JsonValue::Object(m))
        }
        "engine.scan" => {
            let target = req.params.get_str("target_path").unwrap_or(".");
            let kb_path = req.params.get_str("kb_path").unwrap_or("kb");
            let plugins_path = req
                .params
                .get_str("plugins_path")
                .filter(|s| !s.is_empty())
                .map(Path::new);
            let rules_path = req
                .params
                .get_str("rules_path")
                .filter(|s| !s.is_empty())
                .map(Path::new);
            let enabled = req.params.get_string_array("enabled_modules");
            let exclude_paths = req.params.get_string_array("exclude_paths");
            let dry_run = req.params.get_bool("dry_run").unwrap_or(false);
            let kb = match KnowledgeBase::load_from_dir(Path::new(kb_path)) {
                Ok(k) => k,
                Err(e) => return format_rpc_error(req.id, -32001, &e),
            };
            let res = run_scan_with_options(
                Path::new(target),
                &kb,
                ScanOptions {
                    enabled_modules: &enabled,
                    plugins_dir: plugins_path,
                    rules_dir: rules_path,
                    exclude_paths: &exclude_paths,
                    dry_run,
                },
            );
            format_rpc_result(req.id, res.to_json(PROTOCOL_VERSION))
        }
        "engine.sbom" => {
            let target = req.params.get_str("target_path").unwrap_or(".");
            let kb_path = req.params.get_str("kb_path").unwrap_or("kb");
            let kb = KnowledgeBase::load_from_dir(Path::new(kb_path)).unwrap_or_default();
            let enabled = vec!["sca-sbom-osv".to_string()];
            let res = run_scan(Path::new(target), &kb, &enabled, None, false);
            format_rpc_result(req.id, build_cyclonedx_json(&res.components, &res.findings))
        }
        "engine.coverage" => {
            let target = req.params.get_str("target_path").unwrap_or(".");
            let kb_path = req.params.get_str("kb_path").unwrap_or("kb");
            let kb = KnowledgeBase::load_from_dir(Path::new(kb_path)).unwrap_or_default();
            let res = run_scan(Path::new(target), &kb, &[], None, false);
            format_rpc_result(req.id, res.coverage.to_json())
        }
        "engine.verify_plugin" => {
            let Some(dir) = req.params.get_str("plugin_dir") else {
                return format_rpc_error(req.id, -32602, "missing plugin_dir");
            };
            match tf_plugin::verify_plugin(Path::new(dir)) {
                Ok(ver) => format_rpc_result(req.id, ver.to_json()),
                Err(e) => format_rpc_error(req.id, -32002, &e),
            }
        }
        "engine.list_modules" => {
            let mod_path = req.params.get_str("modules_path").unwrap_or("modules");
            let mods = load_modules(Path::new(mod_path));
            format_rpc_result(req.id, modules_to_json(&mods))
        }
        "engine.kb_summary" => {
            let kb_path = req.params.get_str("kb_path").unwrap_or("kb");
            let kb = KnowledgeBase::load_from_dir(Path::new(kb_path)).unwrap_or_default();
            format_rpc_result(req.id, kb.summary_json())
        }
        "engine.kb_search" => {
            let kb_path = req.params.get_str("kb_path").unwrap_or("kb");
            let query = req.params.get_str("query").unwrap_or("");
            let kb = KnowledgeBase::load_from_dir(Path::new(kb_path)).unwrap_or_default();
            format_rpc_result(req.id, kb.search_advisories(query))
        }
        "engine.sigma_list" => {
            let kb_path = req.params.get_str("kb_path").unwrap_or("kb");
            let kb = KnowledgeBase::load_from_dir(Path::new(kb_path)).unwrap_or_default();
            format_rpc_result(req.id, kb.sigma_rules_json())
        }
        other => format_rpc_error(req.id, -32601, &format!("method not found: {other}")),
    }
}

fn flag_value(args: &[String], flag: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == flag).map(|w| w[1].clone())
}

fn find_sibling_dir(args: &[String], flag: &str, default_name: &str) -> PathBuf {
    if let Some(v) = flag_value(args, flag) {
        return PathBuf::from(v);
    }
    let cwd = PathBuf::from(default_name);
    if cwd.is_dir() {
        return cwd;
    }
    if let Ok(exe) = env::current_exe() {
        if let Some(parent) = exe.parent() {
            let cand = parent.join(default_name);
            if cand.is_dir() {
                return cand;
            }
            if let Some(grand) = parent.parent() {
                let cand2 = grand.join(default_name);
                if cand2.is_dir() {
                    return cand2;
                }
            }
        }
    }
    cwd
}

fn sample_proto_finding() -> Finding {
    Finding {
        id: "PROTO-001".into(),
        rule_id: "SEC-AWS-KEY".into(),
        module_id: "secrets-scanner".into(),
        title: "Cross-language Proto3 vector".into(),
        description: "Deterministic verification finding".into(),
        severity: Severity::High,
        confidence: Confidence::Confirmed,
        file_path: "samples/config/bot.env".into(),
        line: 4,
        evidence_redacted: "AKIA***REDACTED***MP".into(),
        fingerprint: "0123456789abcdef".into(),
        remediation: Remediation {
            summary: "Rotate synthetic test key".into(),
            fix_example: "Use secret manager".into(),
            references: vec!["https://cwe.mitre.org/data/definitions/798.html".into()],
        },
        defense: DefenseMapping {
            cwe: vec!["CWE-798".into()],
            cve_refs: vec![],
            framework_refs: vec!["OWASP-A07".into()],
            mitigation_refs: vec!["M1027".into()],
            d3fend_refs: vec!["D3-CH".into()],
            sigma_refs: vec!["tf-sigma-secrets-001".into()],
        },
    }
}
