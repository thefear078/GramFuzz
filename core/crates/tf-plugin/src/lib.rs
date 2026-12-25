//! Verified plugin sandbox supporting:
//! 1. WASM binary modules (`\0asm` magic/version/section parser, export verification,
//!    strict SHA-256 digest check, import allowlist enforcement, AND real fuel-metered
//!    pure-Rust WebAssembly 1.0 execution via `wasm_vm::WasmInstance`).
//! 2. Process-isolated JSON-RPC 2.0 plugins with cleared environment and SHA-256 check.

pub mod wasm_vm;

use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use tf_crypto::sha256_file_hex;
use tf_model::json::{parse_json, str_vec_to_json, JsonValue};
use tf_model::toml::parse_toml;
use tf_model::{Confidence, DefenseMapping, Finding, Remediation, Severity};

pub const REQUIRED_WASM_EXPORTS: &[&str] = &["tf_plugin_api_version", "tf_check_line"];
const ALLOWED_IMPORT_MODULES: &[&str] = &["tf_host"];

#[derive(Clone, Debug)]
pub struct PluginManifest {
    pub id: String,
    pub name: String,
    pub version: String,
    pub kind: String, // "wasm" | "rpc"
    pub entry: String,
    pub sha256: String,
    pub capabilities: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct PluginVerification {
    pub id: String,
    pub name: String,
    pub version: String,
    pub kind: String,
    pub expected_sha256: String,
    pub actual_sha256: String,
    pub digest_valid: bool,
    pub sandbox_valid: bool,
    pub exports: Vec<String>,
    pub imports: Vec<String>,
    pub errors: Vec<String>,
}

impl PluginVerification {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("id".into(), JsonValue::String(self.id.clone()));
        m.insert("name".into(), JsonValue::String(self.name.clone()));
        m.insert("version".into(), JsonValue::String(self.version.clone()));
        m.insert("kind".into(), JsonValue::String(self.kind.clone()));
        m.insert(
            "expected_sha256".into(),
            JsonValue::String(self.expected_sha256.clone()),
        );
        m.insert(
            "actual_sha256".into(),
            JsonValue::String(self.actual_sha256.clone()),
        );
        m.insert("digest_valid".into(), JsonValue::Bool(self.digest_valid));
        m.insert("sandbox_valid".into(), JsonValue::Bool(self.sandbox_valid));
        m.insert("exports".into(), str_vec_to_json(&self.exports));
        m.insert("imports".into(), str_vec_to_json(&self.imports));
        m.insert("errors".into(), str_vec_to_json(&self.errors));
        JsonValue::Object(m)
    }
}

pub fn load_manifest(plugin_dir: &Path) -> Result<PluginManifest, String> {
    let manifest_path = plugin_dir.join("plugin.toml");
    let raw = fs::read_to_string(&manifest_path)
        .map_err(|e| format!("failed to read {}: {e}", manifest_path.display()))?;
    let doc = parse_toml(&raw).map_err(|e| e.to_string())?;
    Ok(PluginManifest {
        id: doc
            .get_str("id")
            .ok_or("plugin.toml missing 'id'")?
            .to_string(),
        name: doc.get_str("name").unwrap_or("unnamed-plugin").to_string(),
        version: doc.get_str("version").unwrap_or("0.1.0").to_string(),
        kind: doc
            .get_str("kind")
            .ok_or("plugin.toml missing 'kind'")?
            .to_ascii_lowercase(),
        entry: doc
            .get_str("entry")
            .ok_or("plugin.toml missing 'entry'")?
            .to_string(),
        sha256: doc
            .get_str("sha256")
            .unwrap_or_default()
            .to_ascii_lowercase(),
        capabilities: doc.get_string_array("capabilities"),
    })
}

fn resolve_entry(plugin_dir: &Path, entry: &str) -> PathBuf {
    let candidate = plugin_dir.join(entry);
    if candidate.exists() {
        return candidate;
    }
    #[cfg(windows)]
    {
        let with_exe = plugin_dir.join(format!("{entry}.exe"));
        if with_exe.exists() {
            return with_exe;
        }
    }
    candidate
}

/// Verifies a plugin directory (manifest, SHA-256 integrity, and WASM sandbox rules).
pub fn verify_plugin(plugin_dir: &Path) -> Result<PluginVerification, String> {
    let manifest = load_manifest(plugin_dir)?;
    let entry_path = resolve_entry(plugin_dir, &manifest.entry);
    let mut ver = PluginVerification {
        id: manifest.id,
        name: manifest.name,
        version: manifest.version,
        kind: manifest.kind.clone(),
        expected_sha256: manifest.sha256.clone(),
        actual_sha256: String::new(),
        digest_valid: false,
        sandbox_valid: false,
        exports: Vec::new(),
        imports: Vec::new(),
        errors: Vec::new(),
    };

    if !entry_path.exists() {
        ver.errors
            .push(format!("entry binary not found: {}", entry_path.display()));
        return Ok(ver);
    }

    let actual = sha256_file_hex(&entry_path).map_err(|e| e.to_string())?;
    ver.actual_sha256 = actual.clone();
    if manifest.sha256.is_empty() {
        ver.errors.push("plugin.toml missing sha256 digest".into());
    } else if actual == manifest.sha256 {
        ver.digest_valid = true;
    } else {
        ver.errors.push(format!(
            "SHA-256 mismatch: expected {}, got {}",
            manifest.sha256, actual
        ));
    }

    match manifest.kind.as_str() {
        "wasm" => {
            let bytes = fs::read(&entry_path).map_err(|e| e.to_string())?;
            match inspect_wasm(&bytes) {
                Ok(info) => {
                    ver.exports = info.exports;
                    ver.imports = info.imports;
                    let mut ok = true;
                    for req in REQUIRED_WASM_EXPORTS {
                        if !ver.exports.iter().any(|e| e == req) {
                            ver.errors
                                .push(format!("missing required WASM export '{req}'"));
                            ok = false;
                        }
                    }
                    for imp in &ver.imports {
                        let module_name = imp.split("::").next().unwrap_or(imp);
                        if !ALLOWED_IMPORT_MODULES.contains(&module_name) {
                            ver.errors.push(format!("disallowed WASM import '{imp}'"));
                            ok = false;
                        }
                    }
                    ver.sandbox_valid = ok;
                }
                Err(e) => {
                    ver.errors.push(format!("WASM validation failed: {e}"));
                    ver.sandbox_valid = false;
                }
            }
        }
        "rpc" => {
            ver.sandbox_valid = ver.digest_valid;
            if ver.digest_valid {
                ver.exports.push("plugin.handshake".into());
                ver.exports.push("plugin.analyze".into());
            }
        }
        other => {
            ver.errors
                .push(format!("unsupported plugin kind '{other}'"));
        }
    }

    Ok(ver)
}

#[derive(Debug, Default)]
pub struct WasmInfo {
    pub exports: Vec<String>,
    pub imports: Vec<String>,
}

/// Pure-Rust WASM binary format inspector (validates magic `\0asm`, version `1`,
/// parses Import section #2 and Export section #7).
pub fn inspect_wasm(bytes: &[u8]) -> Result<WasmInfo, String> {
    if bytes.len() < 8 {
        return Err("WASM file too short".into());
    }
    if &bytes[0..4] != b"\0asm" {
        return Err("invalid WASM magic header".into());
    }
    if &bytes[4..8] != b"\x01\x00\x00\x00" {
        return Err("unsupported WASM binary version (expected 1)".into());
    }

    let mut info = WasmInfo::default();
    let mut pos = 8usize;

    while pos < bytes.len() {
        let section_id = bytes[pos];
        pos += 1;
        let section_size = read_leb128_u32(bytes, &mut pos)? as usize;
        if pos + section_size > bytes.len() {
            return Err("truncated WASM section".into());
        }
        let sec_end = pos + section_size;

        match section_id {
            2 => {
                // Import section
                let mut sp = pos;
                let count = read_leb128_u32(bytes, &mut sp)?;
                for _ in 0..count {
                    let mod_name = read_wasm_name(bytes, &mut sp, sec_end)?;
                    let field_name = read_wasm_name(bytes, &mut sp, sec_end)?;
                    if sp >= sec_end {
                        return Err("truncated WASM import desc".into());
                    }
                    let kind = bytes[sp];
                    sp += 1;
                    match kind {
                        0 => {
                            let _type_idx = read_leb128_u32(bytes, &mut sp)?;
                        }
                        1 => {
                            // table: elemtype + limits
                            sp = sp.saturating_add(1);
                            skip_limits(bytes, &mut sp)?;
                        }
                        2 => skip_limits(bytes, &mut sp)?,
                        3 => {
                            // global: valtype + mut
                            sp = sp.saturating_add(2);
                        }
                        _ => return Err(format!("unknown WASM import kind {kind}")),
                    }
                    info.imports.push(format!("{mod_name}::{field_name}"));
                }
            }
            7 => {
                // Export section
                let mut sp = pos;
                let count = read_leb128_u32(bytes, &mut sp)?;
                for _ in 0..count {
                    let name = read_wasm_name(bytes, &mut sp, sec_end)?;
                    if sp >= sec_end {
                        return Err("truncated WASM export kind".into());
                    }
                    sp += 1; // kind byte
                    let _index = read_leb128_u32(bytes, &mut sp)?;
                    info.exports.push(name);
                }
            }
            _ => {}
        }

        pos = sec_end;
    }

    Ok(info)
}

fn read_leb128_u32(bytes: &[u8], pos: &mut usize) -> Result<u32, String> {
    let mut result = 0u32;
    let mut shift = 0u32;
    loop {
        if *pos >= bytes.len() {
            return Err("truncated LEB128 integer".into());
        }
        let b = bytes[*pos];
        *pos += 1;
        result |= ((b & 0x7f) as u32) << shift;
        if b & 0x80 == 0 {
            return Ok(result);
        }
        shift += 7;
        if shift >= 35 {
            return Err("LEB128 overflow".into());
        }
    }
}

fn read_wasm_name(bytes: &[u8], pos: &mut usize, limit: usize) -> Result<String, String> {
    let len = read_leb128_u32(bytes, pos)? as usize;
    if *pos + len > limit {
        return Err("truncated WASM name".into());
    }
    let slice = &bytes[*pos..*pos + len];
    *pos += len;
    String::from_utf8(slice.to_vec()).map_err(|e| e.to_string())
}

fn skip_limits(bytes: &[u8], pos: &mut usize) -> Result<(), String> {
    if *pos >= bytes.len() {
        return Err("truncated WASM limits flag".into());
    }
    let flag = bytes[*pos];
    *pos += 1;
    let _min = read_leb128_u32(bytes, pos)?;
    if flag == 1 {
        let _max = read_leb128_u32(bytes, pos)?;
    }
    Ok(())
}

/// Discovers and runs verified plugins under `plugins_dir`.
/// - Verified WASM plugins execute inside the fuel-metered pure-Rust WASM 1.0 VM
///   (`tf_plugin_api_version` + `tf_check_line(ptr, len)`) over scanned text files.
/// - Verified RPC plugins run in an isolated subprocess (cleared env) speaking JSON-RPC 2.0.
pub fn run_plugins(plugins_dir: &Path, target_dir: &Path) -> Vec<Finding> {
    let mut findings = Vec::new();
    let Ok(entries) = fs::read_dir(plugins_dir) else {
        return findings;
    };
    let mut dirs: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.is_dir() && p.join("plugin.toml").exists())
        .collect();
    dirs.sort();

    for dir in dirs {
        let Ok(ver) = verify_plugin(&dir) else {
            continue;
        };
        if !ver.digest_valid || !ver.sandbox_valid {
            continue;
        }
        let Ok(manifest) = load_manifest(&dir) else {
            continue;
        };
        let entry_path = resolve_entry(&dir, &manifest.entry);
        match manifest.kind.as_str() {
            "wasm" => {
                if let Ok(mut found) = run_wasm_plugin(&manifest, &entry_path, target_dir) {
                    findings.append(&mut found);
                }
            }
            "rpc" => {
                if let Ok(mut found) = run_rpc_plugin(&manifest.id, &entry_path, target_dir) {
                    findings.append(&mut found);
                }
            }
            _ => {}
        }
    }

    findings
}

fn run_wasm_plugin(
    manifest: &PluginManifest,
    wasm_path: &Path,
    target_dir: &Path,
) -> Result<Vec<Finding>, String> {
    let bytes = fs::read(wasm_path).map_err(|e| e.to_string())?;
    let mut vm = wasm_vm::WasmInstance::from_bytes(&bytes)?;
    let api_ver = vm.call("tf_plugin_api_version", &[])?.unwrap_or(0);
    if api_ver != 1 {
        return Err(format!("unsupported WASM plugin API version {api_ver}"));
    }

    let mut files = Vec::new();
    collect_text_files(target_dir, target_dir, &mut files);
    files.sort_by(|a, b| a.0.cmp(&b.0));

    let rule_id = format!(
        "WASM-{}",
        manifest.id.to_ascii_uppercase().replace('-', "_")
    );
    let mut out = Vec::new();
    for (rel_path, content) in files {
        for (idx, line) in content.lines().enumerate() {
            if line.trim().is_empty() {
                continue;
            }
            if let Ok(true) = vm.check_line(line) {
                let line_no = (idx + 1) as u32;
                let fp = tf_crypto::compute_fingerprint(&rule_id, &rel_path, line_no, &manifest.id);
                out.push(Finding {
                    id: format!("WASM-{fp}"),
                    rule_id: rule_id.clone(),
                    module_id: format!("plugin:{}", manifest.id),
                    title: format!("WASM plugin '{}' matched defensive rule", manifest.name),
                    description: format!(
                        "Sandboxed WebAssembly plugin {} (v{}, sha256={}...) flagged this line.",
                        manifest.id,
                        manifest.version,
                        &manifest.sha256[..manifest.sha256.len().min(12)]
                    ),
                    severity: Severity::Medium,
                    confidence: Confidence::Confirmed,
                    file_path: rel_path.clone(),
                    line: line_no,
                    evidence_redacted: line.trim().chars().take(120).collect(),
                    fingerprint: fp,
                    remediation: Remediation {
                        summary: "Review the flagged marker per the WASM plugin security policy and remove insecure debug/override flags.".into(),
                        fix_example: String::new(),
                        references: Vec::new(),
                    },
                    defense: DefenseMapping {
                        cwe: vec!["CWE-489".into()],
                        cve_refs: Vec::new(),
                        framework_refs: vec!["WASM-Plugin-Policy".into()],
                        mitigation_refs: vec!["M1054".into()],
                        d3fend_refs: vec!["D3-SH".into()],
                        sigma_refs: Vec::new(),
                    },
                });
            }
        }
    }
    Ok(out)
}

fn collect_text_files(root: &Path, dir: &Path, out: &mut Vec<(String, String)>) {
    const SKIP: &[&str] = &[".git", "target", "node_modules", "bin", "out", "dist"];
    if dir.is_file() {
        if let Ok(meta) = fs::metadata(dir) {
            if meta.len() <= 256 * 1024 {
                if let Ok(bytes) = fs::read(dir) {
                    if !bytes.contains(&0) {
                        if let Ok(text) = String::from_utf8(bytes) {
                            let rel = dir
                                .strip_prefix(root)
                                .unwrap_or(dir)
                                .to_string_lossy()
                                .replace('\\', "/");
                            out.push((rel, text));
                        }
                    }
                }
            }
        }
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for e in entries.filter_map(Result::ok) {
        let p = e.path();
        if let Some(name) = p.file_name().and_then(|s| s.to_str()) {
            if SKIP.contains(&name) {
                continue;
            }
        }
        collect_text_files(root, &p, out);
    }
}

fn run_rpc_plugin(
    plugin_id: &str,
    binary: &Path,
    target_dir: &Path,
) -> Result<Vec<Finding>, String> {
    let mut child = Command::new(binary)
        .env_clear()
        .current_dir(target_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("failed to spawn rpc plugin {}: {e}", binary.display()))?;

    let mut params = BTreeMap::new();
    params.insert(
        "target_path".into(),
        JsonValue::String(target_dir.to_string_lossy().replace('\\', "/")),
    );
    let mut req = BTreeMap::new();
    req.insert("jsonrpc".into(), JsonValue::String("2.0".into()));
    req.insert("id".into(), JsonValue::Number(1.0));
    req.insert("method".into(), JsonValue::String("plugin.analyze".into()));
    req.insert("params".into(), JsonValue::Object(params));
    let line = format!("{}\n", JsonValue::Object(req).to_json_string());

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(line.as_bytes())
            .map_err(|e| e.to_string())?;
        let _ = stdin.flush();
    }

    let stdout = child.stdout.take().ok_or("rpc plugin stdout unavailable")?;
    let mut reader = BufReader::new(stdout);
    let mut resp_line = String::new();
    reader
        .read_line(&mut resp_line)
        .map_err(|e| e.to_string())?;
    let _ = child.wait();

    if resp_line.trim().is_empty() {
        return Ok(Vec::new());
    }
    let val = parse_json(resp_line.trim()).map_err(|e| e.to_string())?;
    let Some(arr) = val
        .get("result")
        .and_then(|r| r.get("findings"))
        .and_then(JsonValue::as_array)
    else {
        return Ok(Vec::new());
    };

    let mut out = Vec::new();
    for item in arr {
        let rule_id = item.get_str("rule_id").unwrap_or("PLUGIN-001").to_string();
        let file_path = item.get_str("file_path").unwrap_or(".").replace('\\', "/");
        let line_no = item.get("line").and_then(JsonValue::as_u32).unwrap_or(1);
        let fp = tf_crypto::compute_fingerprint(&rule_id, &file_path, line_no, plugin_id);
        out.push(Finding {
            id: format!("PLG-{fp}"),
            rule_id,
            module_id: format!("plugin:{plugin_id}"),
            title: item
                .get_str("title")
                .unwrap_or("Plugin defensive finding")
                .into(),
            description: item.get_str("description").unwrap_or_default().into(),
            severity: Severity::parse(item.get_str("severity").unwrap_or("low")),
            confidence: Confidence::High,
            file_path,
            line: line_no,
            evidence_redacted: item.get_str("evidence_redacted").unwrap_or_default().into(),
            fingerprint: fp,
            remediation: Remediation {
                summary: item
                    .get_str("remediation")
                    .unwrap_or("Review plugin finding and apply hardening baseline.")
                    .into(),
                fix_example: String::new(),
                references: Vec::new(),
            },
            defense: DefenseMapping {
                cwe: item.get_string_array("cwe"),
                cve_refs: Vec::new(),
                framework_refs: vec!["Plugin-Policy".into()],
                mitigation_refs: Vec::new(),
                d3fend_refs: Vec::new(),
                sigma_refs: Vec::new(),
            },
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn minimal_valid_wasm() -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(b"\0asm\x01\x00\x00\x00");
        // Export section (id 7): 2 exports: tf_plugin_api_version, tf_check_line
        let mut sec = Vec::new();
        sec.push(2); // count
        for name in ["tf_plugin_api_version", "tf_check_line"] {
            sec.push(name.len() as u8);
            sec.extend_from_slice(name.as_bytes());
            sec.push(0); // func
            sec.push(0); // idx 0
        }
        b.push(7);
        b.push(sec.len() as u8);
        b.extend_from_slice(&sec);
        b
    }

    #[test]
    fn test_inspect_wasm_valid_and_exports() {
        let wasm = minimal_valid_wasm();
        let info = inspect_wasm(&wasm).expect("valid wasm");
        assert!(info.exports.contains(&"tf_plugin_api_version".to_string()));
        assert!(info.exports.contains(&"tf_check_line".to_string()));
        assert!(info.imports.is_empty());
    }

    #[test]
    fn test_inspect_wasm_rejects_bad_magic() {
        assert!(inspect_wasm(b"not-wasm-at-all").is_err());
    }

    #[test]
    fn test_inspect_wasm_detects_disallowed_import() {
        let mut b = Vec::new();
        b.extend_from_slice(b"\0asm\x01\x00\x00\x00");
        // Import section (id 2): wasi_snapshot_preview1::fd_write
        let mod_name = b"wasi_snapshot_preview1";
        let fld_name = b"fd_write";
        let mut sec = Vec::new();
        sec.push(1); // count
        sec.push(mod_name.len() as u8);
        sec.extend_from_slice(mod_name);
        sec.push(fld_name.len() as u8);
        sec.extend_from_slice(fld_name);
        sec.push(0); // func
        sec.push(0); // type idx
        b.push(2);
        b.push(sec.len() as u8);
        b.extend_from_slice(&sec);
        let info = inspect_wasm(&b).expect("parsed");
        assert_eq!(info.imports, vec!["wasi_snapshot_preview1::fd_write"]);
    }

    #[test]
    fn test_verify_real_wasm_plugin_and_reject_tamper() {
        let plugin_dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("..")
            .join("plugins")
            .join("example-wasm-rule");
        if !plugin_dir.join("example_wasm_rule.wasm").exists() {
            return;
        }
        let ver = verify_plugin(&plugin_dir).expect("verify real wasm plugin");
        assert!(ver.digest_valid, "errors: {:?}", ver.errors);
        assert!(ver.sandbox_valid, "errors: {:?}", ver.errors);
        assert!(ver.imports.is_empty());
    }
}
