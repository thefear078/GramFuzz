//! Multi-language static source code security analyzer (`sast-code-patterns`).
//! Uses token-boundary call matching, string-literal stripping, and multi-line comment
//! tracking across Python, JavaScript/TypeScript, Go, and Rust to minimize false positives.

use crate::{make_finding, FindingSpec, ScannedFile};
use tf_kb::KnowledgeBase;
use tf_model::{Confidence, Finding, Severity};

pub fn scan_sast(files: &[ScannedFile], kb: &KnowledgeBase) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut seq = 1u32;

    for file in files {
        let low_path = file.rel_path.to_ascii_lowercase();
        let ext = low_path.rsplit('.').next().unwrap_or("");
        match ext {
            "py" => scan_python(file, kb, &mut findings, &mut seq),
            "js" | "ts" | "jsx" | "tsx" | "mjs" | "cjs" => {
                scan_js_ts(file, kb, &mut findings, &mut seq)
            }
            "go" => scan_go(file, kb, &mut findings, &mut seq),
            "rs" => scan_rust(file, kb, &mut findings, &mut seq),
            _ => {}
        }
    }

    findings
}

/// Checks whether `code` invokes `fn_name(` at a genuine identifier boundary
/// (so `eval(` does NOT match `retrieval(` or `my_eval(`).
fn has_call_boundary(code: &str, fn_name: &str) -> bool {
    let needle = format!("{fn_name}(");
    let bytes = code.as_bytes();
    let mut start = 0;
    while let Some(pos) = code[start..].find(&needle) {
        let abs = start + pos;
        let boundary_ok = abs == 0
            || !matches!(
                bytes[abs - 1],
                b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'_' | b'.' | b'$'
            );
        if boundary_ok {
            return true;
        }
        start = abs + 1;
    }
    false
}

/// Strips quoted string literals (`"..."`, `'...'`) and trailing `//` comments so prose
/// inside strings doesn't cause false-positive call detections.
fn strip_strings_and_line_comment(line: &str, hash_comment: bool) -> String {
    let mut out = String::with_capacity(line.len());
    let chars: Vec<char> = line.chars().collect();
    let mut i = 0;
    let mut in_quote: Option<char> = None;

    while i < chars.len() {
        let c = chars[i];
        if let Some(q) = in_quote {
            if c == '\\' && i + 1 < chars.len() {
                i += 2;
                continue;
            }
            if c == q {
                in_quote = None;
            }
            i += 1;
            continue;
        }
        if hash_comment && c == '#' {
            break;
        }
        if !hash_comment && c == '/' && i + 1 < chars.len() && chars[i + 1] == '/' {
            break;
        }
        if c == '"' || c == '\'' {
            in_quote = Some(c);
            out.push(' ');
            i += 1;
            continue;
        }
        out.push(c);
        i += 1;
    }
    out
}

/// Strips C-style block comments (`/* ... */`) across lines while preserving code outside them.
fn strip_c_block_comment(line: &str, in_block: &mut bool) -> String {
    let mut out = String::with_capacity(line.len());
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if *in_block {
            if i + 1 < bytes.len() && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                *in_block = false;
                i += 2;
            } else {
                i += 1;
            }
        } else if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            *in_block = true;
            i += 2;
        } else {
            let ch = line[i..].chars().next().unwrap_or(' ');
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn scan_python(file: &ScannedFile, kb: &KnowledgeBase, out: &mut Vec<Finding>, seq: &mut u32) {
    let mut in_docstring: Option<&str> = None;

    for (idx, line) in file.content.lines().enumerate() {
        let line_no = (idx + 1) as u32;
        let t = line.trim();
        if let Some(delim) = in_docstring {
            if t.contains(delim) {
                in_docstring = None;
            }
            continue;
        }
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        for delim in ["\"\"\"", "'''"] {
            if let Some(first) = t.find(delim) {
                if !t[first + 3..].contains(delim) {
                    in_docstring = Some(delim);
                }
            }
        }
        if in_docstring.is_some() {
            continue;
        }

        let code = strip_strings_and_line_comment(t, true);

        if has_call_boundary(&code, "eval") || has_call_boundary(&code, "exec") {
            out.push(make_finding(
                kb,
                FindingSpec {
                    id: format!("SAST-{seq:04}"),
                    rule_id: "SAST-PY-EVAL",
                    module_id: "sast-code-patterns",
                    title: "Dynamic code execution via eval()/exec() in Python",
                    description: "Evaluating dynamic strings introduces arbitrary code execution risk if untrusted input reaches it.",
                    severity: Severity::High,
                    confidence: Confidence::High,
                    file_path: &file.rel_path,
                    line: line_no,
                    evidence: t.into(),
                    cwe: &["CWE-94"],
                    cve_refs: &[],
                    frameworks: &["OWASP-A03"],
                    sigma_refs: &["tf-sigma-sast-007"],
                    remediation: "Replace eval/exec with ast.literal_eval() for data literals or explicit dispatch tables.",
                    fix_example: "data = ast.literal_eval(raw_expr)",
                    references: &["https://cwe.mitre.org/data/definitions/94.html"],
                },
            ));
            *seq += 1;
        }

        if code.contains("pickle.loads(") || code.contains("pickle.load(") {
            out.push(make_finding(
                kb,
                FindingSpec {
                    id: format!("SAST-{seq:04}"),
                    rule_id: "SAST-PY-PICKLE",
                    module_id: "sast-code-patterns",
                    title: "Unsafe deserialization using Python pickle",
                    description: "The pickle module is not secure against untrusted data and can execute arbitrary callables on load.",
                    severity: Severity::High,
                    confidence: Confidence::Confirmed,
                    file_path: &file.rel_path,
                    line: line_no,
                    evidence: t.into(),
                    cwe: &["CWE-502"],
                    cve_refs: &[],
                    frameworks: &["OWASP-A08"],
                    sigma_refs: &["tf-sigma-sast-007"],
                    remediation: "Use JSON, MessagePack, or Protocol Buffers with schema validation instead of pickle.",
                    fix_example: "obj = json.loads(payload)",
                    references: &["https://docs.python.org/3/library/pickle.html"],
                },
            ));
            *seq += 1;
        }

        if code.contains("yaml.load(")
            && !code.contains("SafeLoader")
            && !code.contains("CSafeLoader")
        {
            out.push(make_finding(
                kb,
                FindingSpec {
                    id: format!("SAST-{seq:04}"),
                    rule_id: "SAST-PY-YAML-LOAD",
                    module_id: "sast-code-patterns",
                    title: "Unsafe yaml.load() without SafeLoader",
                    description: "PyYAML yaml.load() with FullLoader/UnsafeLoader can construct arbitrary Python objects.",
                    severity: Severity::High,
                    confidence: Confidence::Confirmed,
                    file_path: &file.rel_path,
                    line: line_no,
                    evidence: t.into(),
                    cwe: &["CWE-502"],
                    cve_refs: &[],
                    frameworks: &["OWASP-A08"],
                    sigma_refs: &["tf-sigma-sast-007"],
                    remediation: "Use yaml.safe_load() or pass Loader=yaml.SafeLoader explicitly.",
                    fix_example: "cfg = yaml.safe_load(stream)",
                    references: &["https://cwe.mitre.org/data/definitions/502.html"],
                },
            ));
            *seq += 1;
        }

        if code.contains("shell=True")
            && (code.contains("subprocess.") || has_call_boundary(&code, "Popen"))
        {
            out.push(make_finding(
                kb,
                FindingSpec {
                    id: format!("SAST-{seq:04}"),
                    rule_id: "SAST-PY-SUBPROCESS-SHELL",
                    module_id: "sast-code-patterns",
                    title: "Subprocess invocation with shell=True",
                    description: "Invoking subprocess with shell=True passes arguments through a shell interpreter, risking command injection.",
                    severity: Severity::High,
                    confidence: Confidence::Confirmed,
                    file_path: &file.rel_path,
                    line: line_no,
                    evidence: t.into(),
                    cwe: &["CWE-78"],
                    cve_refs: &[],
                    frameworks: &["OWASP-A03"],
                    sigma_refs: &["tf-sigma-sast-007"],
                    remediation: "Pass an argument list with shell=False (the default).",
                    fix_example: "subprocess.run([\"git\", \"status\"], shell=False, check=True)",
                    references: &["https://cwe.mitre.org/data/definitions/78.html"],
                },
            ));
            *seq += 1;
        }

        if code.contains("verify=False")
            && (code.contains("requests.") || code.contains("session."))
        {
            out.push(make_finding(
                kb,
                FindingSpec {
                    id: format!("SAST-{seq:04}"),
                    rule_id: "SAST-PY-TLS-NOVERIFY",
                    module_id: "sast-code-patterns",
                    title: "TLS certificate verification disabled (verify=False)",
                    description: "Disabling certificate verification exposes HTTPS clients to interception.",
                    severity: Severity::High,
                    confidence: Confidence::Confirmed,
                    file_path: &file.rel_path,
                    line: line_no,
                    evidence: t.into(),
                    cwe: &["CWE-295"],
                    cve_refs: &[],
                    frameworks: &["OWASP-A02"],
                    sigma_refs: &["tf-sigma-sast-007"],
                    remediation: "Remove verify=False and supply a trusted CA bundle via verify='/path/to/ca.pem'.",
                    fix_example: "requests.get(url, verify=True, timeout=10)",
                    references: &["https://cwe.mitre.org/data/definitions/295.html"],
                },
            ));
            *seq += 1;
        }

        if code.contains("hashlib.md5(") || code.contains("hashlib.sha1(") {
            out.push(make_finding(
                kb,
                FindingSpec {
                    id: format!("SAST-{seq:04}"),
                    rule_id: "SAST-PY-WEAK-HASH",
                    module_id: "sast-code-patterns",
                    title: "Weak cryptographic hash (MD5/SHA-1) usage in Python",
                    description: "MD5 and SHA-1 are collision-vulnerable and unsuitable for security digests or passwords.",
                    severity: Severity::Medium,
                    confidence: Confidence::Medium,
                    file_path: &file.rel_path,
                    line: line_no,
                    evidence: t.into(),
                    cwe: &["CWE-327"],
                    cve_refs: &[],
                    frameworks: &["OWASP-A02"],
                    sigma_refs: &[],
                    remediation: "Use hashlib.sha256() for integrity checks or Argon2/scrypt/PBKDF2 for passwords.",
                    fix_example: "digest = hashlib.sha256(data).hexdigest()",
                    references: &["https://cwe.mitre.org/data/definitions/327.html"],
                },
            ));
            *seq += 1;
        }

        let upper = t.to_ascii_uppercase();
        if code.contains(".execute(")
            && (upper.contains("SELECT ") || upper.contains("DELETE ") || upper.contains("UPDATE "))
            && (t.contains("f\"") || t.contains("f'") || t.contains(".format("))
        {
            out.push(make_finding(
                kb,
                FindingSpec {
                    id: format!("SAST-{seq:04}"),
                    rule_id: "SAST-PY-SQL-FORMAT",
                    module_id: "sast-code-patterns",
                    title: "SQL query built via Python f-string or .format()",
                    description:
                        "Interpolating variables directly into SQL strings risks SQL injection.",
                    severity: Severity::High,
                    confidence: Confidence::High,
                    file_path: &file.rel_path,
                    line: line_no,
                    evidence: t.into(),
                    cwe: &["CWE-89"],
                    cve_refs: &[],
                    frameworks: &["OWASP-A03"],
                    sigma_refs: &["tf-sigma-sast-007"],
                    remediation:
                        "Pass query parameters as the second tuple argument to cursor.execute().",
                    fix_example:
                        "cursor.execute(\"SELECT id FROM users WHERE email = %s\", (email,))",
                    references: &["https://cwe.mitre.org/data/definitions/89.html"],
                },
            ));
            *seq += 1;
        }

        if code.contains("tempfile.mktemp(") {
            out.push(make_finding(
                kb,
                FindingSpec {
                    id: format!("SAST-{seq:04}"),
                    rule_id: "SAST-PY-MKTEMP",
                    module_id: "sast-code-patterns",
                    title: "Insecure temporary file creation via tempfile.mktemp()",
                    description: "mktemp() is vulnerable to TOCTOU symlink race conditions.",
                    severity: Severity::Medium,
                    confidence: Confidence::Confirmed,
                    file_path: &file.rel_path,
                    line: line_no,
                    evidence: t.into(),
                    cwe: &["CWE-377"],
                    cve_refs: &[],
                    frameworks: &["OWASP-A04"],
                    sigma_refs: &[],
                    remediation: "Use tempfile.NamedTemporaryFile() or tempfile.mkstemp() instead.",
                    fix_example: "with tempfile.NamedTemporaryFile(delete=True) as fh:",
                    references: &["https://cwe.mitre.org/data/definitions/377.html"],
                },
            ));
            *seq += 1;
        }
    }
}

fn scan_js_ts(file: &ScannedFile, kb: &KnowledgeBase, out: &mut Vec<Finding>, seq: &mut u32) {
    let mut in_block = false;
    for (idx, line) in file.content.lines().enumerate() {
        let line_no = (idx + 1) as u32;
        let uncommented = strip_c_block_comment(line, &mut in_block);
        let t = uncommented.trim();
        if t.is_empty() || t.starts_with("//") {
            continue;
        }
        let code = strip_strings_and_line_comment(t, false);

        if has_call_boundary(&code, "eval") || code.contains("new Function(") {
            out.push(make_finding(
                kb,
                FindingSpec {
                    id: format!("SAST-{seq:04}"),
                    rule_id: "SAST-JS-EVAL",
                    module_id: "sast-code-patterns",
                    title: "Dynamic JS evaluation via eval() or new Function()",
                    description: "Dynamic code execution breaks CSP strict policies and risks code injection.",
                    severity: Severity::High,
                    confidence: Confidence::High,
                    file_path: &file.rel_path,
                    line: line_no,
                    evidence: t.into(),
                    cwe: &["CWE-94"],
                    cve_refs: &[],
                    frameworks: &["OWASP-A03"],
                    sigma_refs: &["tf-sigma-sast-007"],
                    remediation: "Use JSON.parse() for structured data or explicit function maps.",
                    fix_example: "const data = JSON.parse(rawJson);",
                    references: &["https://cwe.mitre.org/data/definitions/94.html"],
                },
            ));
            *seq += 1;
        }

        if code.contains(".innerHTML") || code.contains("dangerouslySetInnerHTML") {
            out.push(make_finding(
                kb,
                FindingSpec {
                    id: format!("SAST-{seq:04}"),
                    rule_id: "SAST-JS-DOM-HTML",
                    module_id: "sast-code-patterns",
                    title: "Direct HTML sink assignment (innerHTML / dangerouslySetInnerHTML)",
                    description: "Writing unescaped strings into HTML sinks introduces DOM-based XSS risk.",
                    severity: Severity::Medium,
                    confidence: Confidence::Medium,
                    file_path: &file.rel_path,
                    line: line_no,
                    evidence: t.into(),
                    cwe: &["CWE-79"],
                    cve_refs: &[],
                    frameworks: &["OWASP-A03"],
                    sigma_refs: &["tf-sigma-sast-007"],
                    remediation: "Use textContent or sanitize HTML strictly with DOMPurify before rendering.",
                    fix_example: "element.textContent = untrustedText;",
                    references: &["https://cwe.mitre.org/data/definitions/79.html"],
                },
            ));
            *seq += 1;
        }

        if code.contains("rejectUnauthorized:") && code.contains("false") {
            out.push(make_finding(
                kb,
                FindingSpec {
                    id: format!("SAST-{seq:04}"),
                    rule_id: "SAST-JS-TLS-NOVERIFY",
                    module_id: "sast-code-patterns",
                    title: "Node.js TLS verification disabled (rejectUnauthorized: false)",
                    description: "Accepting unverified TLS certificates enables silent traffic interception.",
                    severity: Severity::High,
                    confidence: Confidence::Confirmed,
                    file_path: &file.rel_path,
                    line: line_no,
                    evidence: t.into(),
                    cwe: &["CWE-295"],
                    cve_refs: &[],
                    frameworks: &["OWASP-A02"],
                    sigma_refs: &["tf-sigma-sast-007"],
                    remediation: "Set rejectUnauthorized: true and configure NODE_EXTRA_CA_CERTS for internal CAs.",
                    fix_example: "new https.Agent({ rejectUnauthorized: true })",
                    references: &["https://cwe.mitre.org/data/definitions/295.html"],
                },
            ));
            *seq += 1;
        }

        if code.contains("child_process") && (code.contains(".exec(") || code.contains("execSync("))
        {
            out.push(make_finding(
                kb,
                FindingSpec {
                    id: format!("SAST-{seq:04}"),
                    rule_id: "SAST-JS-CHILD-EXEC",
                    module_id: "sast-code-patterns",
                    title: "Shell command execution via child_process.exec/execSync",
                    description: "exec/execSync invokes a system shell; prefer execFile/spawn with an argument array.",
                    severity: Severity::High,
                    confidence: Confidence::High,
                    file_path: &file.rel_path,
                    line: line_no,
                    evidence: t.into(),
                    cwe: &["CWE-78"],
                    cve_refs: &[],
                    frameworks: &["OWASP-A03"],
                    sigma_refs: &["tf-sigma-sast-007"],
                    remediation: "Use child_process.execFile(binary, [arg1, arg2], { shell: false }).",
                    fix_example: "execFileSync('git', ['rev-parse', 'HEAD'], { shell: false });",
                    references: &["https://cwe.mitre.org/data/definitions/78.html"],
                },
            ));
            *seq += 1;
        }
    }
}

fn scan_go(file: &ScannedFile, kb: &KnowledgeBase, out: &mut Vec<Finding>, seq: &mut u32) {
    let is_test = file.rel_path.ends_with("_test.go");
    let mut in_block = false;
    for (idx, line) in file.content.lines().enumerate() {
        let line_no = (idx + 1) as u32;
        let uncommented = strip_c_block_comment(line, &mut in_block);
        let t = uncommented.trim();
        if t.is_empty() || t.starts_with("//") {
            continue;
        }
        let code = strip_strings_and_line_comment(t, false);

        if !is_test && code.contains("InsecureSkipVerify:") && code.contains("true") {
            out.push(make_finding(
                kb,
                FindingSpec {
                    id: format!("SAST-{seq:04}"),
                    rule_id: "SAST-GO-TLS-SKIPVERIFY",
                    module_id: "sast-code-patterns",
                    title: "Go TLS certificate verification disabled (InsecureSkipVerify: true)",
                    description: "Disabling certificate verification in crypto/tls bypasses server identity checks.",
                    severity: Severity::High,
                    confidence: Confidence::Confirmed,
                    file_path: &file.rel_path,
                    line: line_no,
                    evidence: t.into(),
                    cwe: &["CWE-295"],
                    cve_refs: &[],
                    frameworks: &["OWASP-A02"],
                    sigma_refs: &["tf-sigma-sast-007"],
                    remediation: "Remove InsecureSkipVerify: true and supply RootCAs via x509.CertPool.",
                    fix_example: "&tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool}",
                    references: &["https://cwe.mitre.org/data/definitions/295.html"],
                },
            ));
            *seq += 1;
        }

        if !is_test && (t.contains("\"crypto/md5\"") || t.contains("\"crypto/sha1\"")) {
            out.push(make_finding(
                kb,
                FindingSpec {
                    id: format!("SAST-{seq:04}"),
                    rule_id: "SAST-GO-WEAK-HASH",
                    module_id: "sast-code-patterns",
                    title: "Deprecated crypto/md5 or crypto/sha1 import in Go",
                    description:
                        "MD5 and SHA-1 are cryptographically broken for collision resistance.",
                    severity: Severity::Medium,
                    confidence: Confidence::High,
                    file_path: &file.rel_path,
                    line: line_no,
                    evidence: t.into(),
                    cwe: &["CWE-327"],
                    cve_refs: &[],
                    frameworks: &["OWASP-A02"],
                    sigma_refs: &[],
                    remediation: "Use crypto/sha256 or crypto/sha512.",
                    fix_example: "import \"crypto/sha256\"",
                    references: &["https://cwe.mitre.org/data/definitions/327.html"],
                },
            ));
            *seq += 1;
        }

        let upper = t.to_ascii_uppercase();
        if !is_test
            && code.contains("fmt.Sprintf(")
            && (upper.contains("SELECT ") || upper.contains("DELETE ") || upper.contains("UPDATE "))
            && (t.contains("%s") || t.contains("%v"))
        {
            out.push(make_finding(
                kb,
                FindingSpec {
                    id: format!("SAST-{seq:04}"),
                    rule_id: "SAST-GO-SQL-SPRINTF",
                    module_id: "sast-code-patterns",
                    title: "SQL query constructed via fmt.Sprintf interpolation",
                    description:
                        "Formatting variables directly into SQL statements risks SQL injection.",
                    severity: Severity::High,
                    confidence: Confidence::High,
                    file_path: &file.rel_path,
                    line: line_no,
                    evidence: t.into(),
                    cwe: &["CWE-89"],
                    cve_refs: &[],
                    frameworks: &["OWASP-A03"],
                    sigma_refs: &["tf-sigma-sast-007"],
                    remediation: "Use parameterized database/sql placeholders ($1 or ?).",
                    fix_example:
                        "db.QueryContext(ctx, \"SELECT id FROM users WHERE email = $1\", email)",
                    references: &["https://cwe.mitre.org/data/definitions/89.html"],
                },
            ));
            *seq += 1;
        }
    }
}

fn scan_rust(file: &ScannedFile, kb: &KnowledgeBase, out: &mut Vec<Finding>, seq: &mut u32) {
    let is_test = file.rel_path.contains("test");
    let mut in_block = false;
    for (idx, line) in file.content.lines().enumerate() {
        let line_no = (idx + 1) as u32;
        let uncommented = strip_c_block_comment(line, &mut in_block);
        let t = uncommented.trim();
        if t.is_empty() || t.starts_with("//") {
            continue;
        }
        if !is_test
            && (t.starts_with("unsafe {")
                || t.starts_with("pub unsafe fn ")
                || t.starts_with("unsafe fn "))
        {
            out.push(make_finding(
                kb,
                FindingSpec {
                    id: format!("SAST-{seq:04}"),
                    rule_id: "SAST-RS-UNSAFE-AUDIT",
                    module_id: "sast-code-patterns",
                    title: "Rust unsafe block/function requires safety invariant review",
                    description: "Unsafe blocks bypass Rust's borrow checker and require documented SAFETY comments.",
                    severity: Severity::Info,
                    confidence: Confidence::Confirmed,
                    file_path: &file.rel_path,
                    line: line_no,
                    evidence: t.into(),
                    cwe: &["CWE-119"],
                    cve_refs: &[],
                    frameworks: &["Rust-Safety-Guidelines"],
                    sigma_refs: &[],
                    remediation: "Prefer safe Rust abstractions or document invariants in a `// SAFETY:` comment and bound pointer lengths.",
                    fix_example: "// SAFETY: ptr is non-null and valid for `len` bytes.",
                    references: &["https://doc.rust-lang.org/nomicon/"],
                },
            ));
            *seq += 1;
        }
    }
}
