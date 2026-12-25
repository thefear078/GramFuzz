//! Secret hygiene scanner and bot configuration security auditor.

use crate::{make_finding, FindingSpec, ScannedFile};
use tf_crypto::{redact_secret, shannon_entropy};
use tf_kb::KnowledgeBase;
use tf_model::{Confidence, Finding, Severity};

/// Scans text files for accidentally committed secrets with mandatory redaction.
pub fn scan_secrets(files: &[ScannedFile], kb: &KnowledgeBase) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut seq = 1u32;

    for file in files {
        for (idx, line) in file.content.lines().enumerate() {
            let line_no = (idx + 1) as u32;
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with("//") || trimmed.starts_with('#') {
                continue;
            }

            if let Some(tok) = find_aws_access_key(line) {
                findings.push(make_finding(
                    kb,
                    FindingSpec {
                        id: format!("SEC-{seq:04}"),
                        rule_id: "SEC-AWS-KEY",
                        module_id: "secrets-scanner",
                        title: "Hardcoded AWS Access Key ID detected",
                        description: "An AWS Access Key ID pattern (AKIA...) was found in source/config files.",
                        severity: Severity::Critical,
                        confidence: Confidence::Confirmed,
                        file_path: &file.rel_path,
                        line: line_no,
                        evidence: redact_secret(&tok),
                        cwe: &["CWE-798", "CWE-312"],
                        cve_refs: &[],
                        frameworks: &["OWASP-A07", "CIS-AWS-1.16"],
                        sigma_refs: &["tf-sigma-secrets-001"],
                        remediation: "Revoke the key immediately in IAM, rotate credentials, and use IAM roles or AWS Secrets Manager.",
                        fix_example: "Use environment injection via secret manager or instance role (no static keys in files).",
                        references: &["https://cwe.mitre.org/data/definitions/798.html"],
                    },
                ));
                seq += 1;
            }

            if let Some(tok) = find_prefixed_token(line, "ghp_", 20)
                .or_else(|| find_prefixed_token(line, "github_pat_", 20))
            {
                findings.push(make_finding(
                    kb,
                    FindingSpec {
                        id: format!("SEC-{seq:04}"),
                        rule_id: "SEC-GITHUB-PAT",
                        module_id: "secrets-scanner",
                        title: "Hardcoded GitHub Personal Access Token detected",
                        description: "A GitHub token pattern was committed to a repository file.",
                        severity: Severity::Critical,
                        confidence: Confidence::Confirmed,
                        file_path: &file.rel_path,
                        line: line_no,
                        evidence: redact_secret(&tok),
                        cwe: &["CWE-798"],
                        cve_refs: &[],
                        frameworks: &["OWASP-A07", "SLSA-L2"],
                        sigma_refs: &["tf-sigma-secrets-001"],
                        remediation: "Revoke the token in GitHub Settings and replace with short-lived GitHub Actions OIDC tokens.",
                        fix_example: "permissions:\n  contents: read\n  id-token: write",
                        references: &["https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens"],
                    },
                ));
                seq += 1;
            }

            if let Some(tok) = find_prefixed_token(line, "xoxb-", 16)
                .or_else(|| find_prefixed_token(line, "xoxp-", 16))
                .or_else(|| find_prefixed_token(line, "xoxa-", 16))
            {
                findings.push(make_finding(
                    kb,
                    FindingSpec {
                        id: format!("SEC-{seq:04}"),
                        rule_id: "SEC-SLACK-TOKEN",
                        module_id: "secrets-scanner",
                        title: "Hardcoded Slack Bot/API token detected",
                        description: "A Slack API token pattern (xox*-...) was detected in plaintext.",
                        severity: Severity::High,
                        confidence: Confidence::Confirmed,
                        file_path: &file.rel_path,
                        line: line_no,
                        evidence: redact_secret(&tok),
                        cwe: &["CWE-798"],
                        cve_refs: &[],
                        frameworks: &["OWASP-A07"],
                        sigma_refs: &["tf-sigma-bot-token-006"],
                        remediation: "Rotate the Slack token in the Slack App dashboard and inject it from a secret store.",
                        fix_example: "SLACK_BOT_TOKEN=<injected-from-vault>",
                        references: &["https://api.slack.com/authentication/token-types"],
                    },
                ));
                seq += 1;
            }

            if let Some(tok) = find_telegram_bot_token(line) {
                findings.push(make_finding(
                    kb,
                    FindingSpec {
                        id: format!("SEC-{seq:04}"),
                        rule_id: "SEC-TELEGRAM-TOKEN",
                        module_id: "secrets-scanner",
                        title: "Hardcoded Telegram Bot token detected",
                        description: "A Telegram Bot API token pattern was detected in plaintext configuration.",
                        severity: Severity::Critical,
                        confidence: Confidence::Confirmed,
                        file_path: &file.rel_path,
                        line: line_no,
                        evidence: redact_secret(&tok),
                        cwe: &["CWE-798"],
                        cve_refs: &[],
                        frameworks: &["OWASP-A07"],
                        sigma_refs: &["tf-sigma-bot-token-006"],
                        remediation: "Revoke the token via @BotFather (/revoke) and store the new token in a secrets manager.",
                        fix_example: "TELEGRAM_BOT_TOKEN=<injected-at-runtime>",
                        references: &["https://core.telegram.org/bots/api"],
                    },
                ));
                seq += 1;
            }

            if is_pem_private_key_header(line) {
                findings.push(make_finding(
                    kb,
                    FindingSpec {
                        id: format!("SEC-{seq:04}"),
                        rule_id: "SEC-PRIVATE-KEY",
                        module_id: "secrets-scanner",
                        title: "Embedded PEM private key detected",
                        description: "A private cryptographic key block appears directly inside repository files.",
                        severity: Severity::Critical,
                        confidence: Confidence::Confirmed,
                        file_path: &file.rel_path,
                        line: line_no,
                        evidence: "-----BEGIN ***REDACTED*** PRIVATE KEY-----".into(),
                        cwe: &["CWE-321", "CWE-798"],
                        cve_refs: &[],
                        frameworks: &["OWASP-A02", "CIS-Docker-4.10"],
                        sigma_refs: &["tf-sigma-secrets-001"],
                        remediation: "Remove the private key from source control, rotate the certificate/key pair, and use KMS/Vault.",
                        fix_example: "Mount keys read-only at runtime via Kubernetes Secret or KMS envelope encryption.",
                        references: &["https://cwe.mitre.org/data/definitions/321.html"],
                    },
                ));
                seq += 1;
            }

            if let Some(jwt) = find_jwt_like(line) {
                findings.push(make_finding(
                    kb,
                    FindingSpec {
                        id: format!("SEC-{seq:04}"),
                        rule_id: "SEC-HARDCODED-JWT",
                        module_id: "secrets-scanner",
                        title: "Hardcoded JWT-like bearer token detected",
                        description: "A three-segment Base64URL token starting with eyJ was found in plaintext.",
                        severity: Severity::Medium,
                        confidence: Confidence::High,
                        file_path: &file.rel_path,
                        line: line_no,
                        evidence: redact_secret(&jwt),
                        cwe: &["CWE-798", "CWE-312"],
                        cve_refs: &[],
                        frameworks: &["OWASP-API2"],
                        sigma_refs: &["tf-sigma-secrets-001"],
                        remediation: "Avoid committing static JWTs. Issue short-lived tokens dynamically at runtime.",
                        fix_example: "Obtain tokens through OAuth2/OIDC client credentials at startup.",
                        references: &["https://owasp.org/API-Security/"],
                    },
                ));
                seq += 1;
            }

            if let Some(uri) = find_db_uri_with_creds(line) {
                findings.push(make_finding(
                    kb,
                    FindingSpec {
                        id: format!("SEC-{seq:04}"),
                        rule_id: "SEC-DB-URI-CREDS",
                        module_id: "secrets-scanner",
                        title: "Database connection URI contains embedded credentials",
                        description: "A database connection string embeds a plaintext password before '@'.",
                        severity: Severity::Critical,
                        confidence: Confidence::Confirmed,
                        file_path: &file.rel_path,
                        line: line_no,
                        evidence: redact_db_uri(&uri),
                        cwe: &["CWE-798", "CWE-312"],
                        cve_refs: &[],
                        frameworks: &["OWASP-A07"],
                        sigma_refs: &["tf-sigma-secrets-001"],
                        remediation: "Remove embedded passwords from connection URIs and inject credentials via secret manager or IAM DB authentication.",
                        fix_example: "DATABASE_URL=postgres://appuser@db.internal:5432/app?sslmode=require",
                        references: &["https://cwe.mitre.org/data/definitions/798.html"],
                    },
                ));
                seq += 1;
            }

            if let Some(tok) = find_prefixed_token(line, "sk_live_", 16)
                .or_else(|| find_prefixed_token(line, "rk_live_", 16))
            {
                findings.push(make_finding(
                    kb,
                    FindingSpec {
                        id: format!("SEC-{seq:04}"),
                        rule_id: "SEC-STRIPE-KEY",
                        module_id: "secrets-scanner",
                        title: "Hardcoded Stripe live API key detected",
                        description: "A Stripe live secret/restricted key (sk_live_/rk_live_) was found in plaintext.",
                        severity: Severity::Critical,
                        confidence: Confidence::Confirmed,
                        file_path: &file.rel_path,
                        line: line_no,
                        evidence: redact_secret(&tok),
                        cwe: &["CWE-798"],
                        cve_refs: &[],
                        frameworks: &["OWASP-A07", "PCI-DSS"],
                        sigma_refs: &["tf-sigma-secrets-001"],
                        remediation: "Roll the Stripe API key immediately in the Stripe Dashboard and store it in a KMS-backed secret store.",
                        fix_example: "STRIPE_API_KEY=<injected-at-runtime>",
                        references: &["https://stripe.com/docs/keys"],
                    },
                ));
                seq += 1;
            }

            if let Some((key, val)) = parse_sensitive_assignment(line) {
                if shannon_entropy(&val) >= 3.8 && val.len() >= 18 && !is_placeholder(&val) {
                    findings.push(make_finding(
                        kb,
                        FindingSpec {
                            id: format!("SEC-{seq:04}"),
                            rule_id: "SEC-HIGH-ENTROPY",
                            module_id: "secrets-scanner",
                            title: "High-entropy secret assignment detected",
                            description: "A credential-named variable is assigned a high-entropy literal value.",
                            severity: Severity::High,
                            confidence: Confidence::Medium,
                            file_path: &file.rel_path,
                            line: line_no,
                            evidence: format!("{key}={}", redact_secret(&val)),
                            cwe: &["CWE-798"],
                            cve_refs: &[],
                            frameworks: &["OWASP-A07"],
                            sigma_refs: &["tf-sigma-secrets-001"],
                            remediation: "Rotate the credential and load it from an encrypted secrets manager rather than committing it.",
                            fix_example: &format!("{key}=<managed-secret-ref>"),
                            references: &["https://cwe.mitre.org/data/definitions/798.html"],
                        },
                    ));
                    seq += 1;
                }
            }
        }
    }

    findings
}

/// Audits Telegram, Discord, Slack, and LLM bot configuration files for defensive hygiene.
pub fn scan_bot_configs(files: &[ScannedFile], kb: &KnowledgeBase) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut seq = 1u32;

    for file in files {
        let lower_path = file.rel_path.to_ascii_lowercase();
        let is_bot_cfg = lower_path.ends_with(".env")
            || lower_path.contains("bot")
            || lower_path.contains("webhook")
            || lower_path.contains("telegram")
            || lower_path.contains("discord")
            || lower_path.contains("slack");
        if !is_bot_cfg {
            continue;
        }
        let ext_ok = lower_path.ends_with(".env")
            || lower_path.ends_with(".json")
            || lower_path.ends_with(".yml")
            || lower_path.ends_with(".yaml")
            || lower_path.ends_with(".toml")
            || lower_path.ends_with(".cfg")
            || lower_path.ends_with(".ini");
        if !ext_ok {
            continue;
        }

        for (idx, line) in file.content.lines().enumerate() {
            let line_no = (idx + 1) as u32;
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let low = trimmed.to_ascii_lowercase();

            if low.contains("verify_signature") && (low.contains("false") || low.contains("=0")) {
                findings.push(make_finding(
                    kb,
                    FindingSpec {
                        id: format!("BOT-{seq:04}"),
                        rule_id: "BOT-WEBHOOK-NOSIG",
                        module_id: "bot-config-audit",
                        title: "Webhook signature verification disabled",
                        description: "Disabling webhook signature verification prevents validating that incoming requests originate from the bot platform.",
                        severity: Severity::High,
                        confidence: Confidence::Confirmed,
                        file_path: &file.rel_path,
                        line: line_no,
                        evidence: trimmed.to_string(),
                        cwe: &["CWE-345"],
                        cve_refs: &[],
                        frameworks: &["OWASP-A08", "OWASP-API2"],
                        sigma_refs: &["tf-sigma-webhook-005"],
                        remediation: "Enable cryptographic HMAC/Ed25519 signature verification (e.g., X-Telegram-Bot-Api-Secret-Token, X-Slack-Signature).",
                        fix_example: "VERIFY_SIGNATURE=true",
                        references: &["https://cwe.mitre.org/data/definitions/345.html"],
                    },
                ));
                seq += 1;
            }

            if (low.starts_with("debug=") || low.starts_with("\"debug\":")) && low.contains("true")
            {
                findings.push(make_finding(
                    kb,
                    FindingSpec {
                        id: format!("BOT-{seq:04}"),
                        rule_id: "BOT-DEBUG-ENABLED",
                        module_id: "bot-config-audit",
                        title: "Debug mode enabled in bot configuration",
                        description: "Running bots with DEBUG=true may leak stack traces, internal payloads, or tokens into logs.",
                        severity: Severity::Medium,
                        confidence: Confidence::High,
                        file_path: &file.rel_path,
                        line: line_no,
                        evidence: trimmed.to_string(),
                        cwe: &["CWE-489", "CWE-532"],
                        cve_refs: &[],
                        frameworks: &["OWASP-A05"],
                        sigma_refs: &["tf-sigma-bot-token-006"],
                        remediation: "Disable debug mode in production environments and scrub sensitive fields from structured logs.",
                        fix_example: "DEBUG=false",
                        references: &["https://cwe.mitre.org/data/definitions/489.html"],
                    },
                ));
                seq += 1;
            }

            if low.contains("cors_origins") && low.contains('*') {
                findings.push(make_finding(
                    kb,
                    FindingSpec {
                        id: format!("BOT-{seq:04}"),
                        rule_id: "BOT-CORS-WILDCARD",
                        module_id: "bot-config-audit",
                        title: "Wildcard CORS origin configured for bot web/mini-app",
                        description: "Allowing '*' origins exposes API endpoints to cross-origin requests from untrusted sites.",
                        severity: Severity::Medium,
                        confidence: Confidence::Confirmed,
                        file_path: &file.rel_path,
                        line: line_no,
                        evidence: trimmed.to_string(),
                        cwe: &["CWE-942"],
                        cve_refs: &[],
                        frameworks: &["OWASP-A05", "OWASP-API8"],
                        sigma_refs: &["tf-sigma-webhook-005"],
                        remediation: "Restrict CORS_ORIGINS to an explicit allowlist of trusted HTTPS origins.",
                        fix_example: "CORS_ORIGINS=https://app.example.org",
                        references: &["https://cwe.mitre.org/data/definitions/942.html"],
                    },
                ));
                seq += 1;
            }

            if (low.contains("admin_ids") || low.contains("allowed_admins"))
                && (low.contains("=*") || low.contains("=\"*\"") || low.contains(": \"*\""))
            {
                findings.push(make_finding(
                    kb,
                    FindingSpec {
                        id: format!("BOT-{seq:04}"),
                        rule_id: "BOT-ADMIN-WILDCARD",
                        module_id: "bot-config-audit",
                        title: "Unrestricted admin allowlist ('*') in bot configuration",
                        description: "Wildcard administrator IDs grant privileged bot commands to any user.",
                        severity: Severity::Critical,
                        confidence: Confidence::Confirmed,
                        file_path: &file.rel_path,
                        line: line_no,
                        evidence: trimmed.to_string(),
                        cwe: &["CWE-284", "CWE-863"],
                        cve_refs: &[],
                        frameworks: &["OWASP-A01", "OWASP-API5"],
                        sigma_refs: &["tf-sigma-bot-token-006"],
                        remediation: "List explicit numeric administrator IDs and enforce role-based authorization on every admin handler.",
                        fix_example: "ADMIN_IDS=123456789,987654321",
                        references: &["https://cwe.mitre.org/data/definitions/863.html"],
                    },
                ));
                seq += 1;
            }

            if low.contains("llm_allow_all_tools") && low.contains("true") {
                findings.push(make_finding(
                    kb,
                    FindingSpec {
                        id: format!("BOT-{seq:04}"),
                        rule_id: "BOT-LLM-UNRESTRICTED-TOOLS",
                        module_id: "bot-config-audit",
                        title: "LLM bot permits unrestricted tool execution",
                        description: "Allowing an LLM agent to invoke all registered tools violates least privilege.",
                        severity: Severity::High,
                        confidence: Confidence::Confirmed,
                        file_path: &file.rel_path,
                        line: line_no,
                        evidence: trimmed.to_string(),
                        cwe: &["CWE-269"],
                        cve_refs: &[],
                        frameworks: &["OWASP-LLM08"],
                        sigma_refs: &["tf-sigma-bot-token-006"],
                        remediation: "Enforce an explicit read-only tool allowlist and require human approval for state-changing actions.",
                        fix_example: "LLM_ALLOW_ALL_TOOLS=false\nLLM_TOOL_ALLOWLIST=search_docs,get_status",
                        references: &["https://owasp.org/www-project-top-10-for-large-language-model-applications/"],
                    },
                ));
                seq += 1;
            }

            if low.contains("webhook_secret")
                && (low.ends_with('=') || low.contains("=\"\"") || low.contains(": \"\""))
            {
                findings.push(make_finding(
                    kb,
                    FindingSpec {
                        id: format!("BOT-{seq:04}"),
                        rule_id: "BOT-EMPTY-WEBHOOK-SECRET",
                        module_id: "bot-config-audit",
                        title: "Empty webhook secret configured",
                        description: "An empty webhook secret disables authentic origin validation for webhook callbacks.",
                        severity: Severity::High,
                        confidence: Confidence::Confirmed,
                        file_path: &file.rel_path,
                        line: line_no,
                        evidence: trimmed.to_string(),
                        cwe: &["CWE-345"],
                        cve_refs: &[],
                        frameworks: &["OWASP-A08"],
                        sigma_refs: &["tf-sigma-webhook-005"],
                        remediation: "Generate a cryptographically random 32+ byte secret and inject it via environment/secret manager.",
                        fix_example: "WEBHOOK_SECRET=<32-byte-random-secret>",
                        references: &["https://cwe.mitre.org/data/definitions/345.html"],
                    },
                ));
                seq += 1;
            }
        }
    }

    findings
}

fn find_aws_access_key(line: &str) -> Option<String> {
    let bytes = line.as_bytes();
    let mut i = 0;
    while i + 20 <= bytes.len() {
        if &bytes[i..i + 4] == b"AKIA" {
            let candidate = &bytes[i..i + 20];
            if candidate
                .iter()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
            {
                return Some(String::from_utf8_lossy(candidate).into_owned());
            }
        }
        i += 1;
    }
    None
}

fn find_prefixed_token(line: &str, prefix: &str, min_tail: usize) -> Option<String> {
    let idx = line.find(prefix)?;
    let rest = &line[idx..];
    let tok: String = rest
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
        .collect();
    if tok.len() >= prefix.len() + min_tail {
        Some(tok)
    } else {
        None
    }
}

fn find_telegram_bot_token(line: &str) -> Option<String> {
    let bytes = line.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if b == b':' && i >= 8 {
            let mut start = i;
            while start > 0 && bytes[start - 1].is_ascii_digit() {
                start -= 1;
            }
            let digits = i - start;
            if !(8..=12).contains(&digits) {
                continue;
            }
            let mut end = i + 1;
            while end < bytes.len()
                && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_' || bytes[end] == b'-')
            {
                end += 1;
            }
            let tail = end - (i + 1);
            if tail >= 30 {
                return Some(line[start..end].to_string());
            }
        }
    }
    None
}

fn find_jwt_like(line: &str) -> Option<String> {
    let idx = line.find("eyJ")?;
    let tok: String = line[idx..]
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-' || *c == '.')
        .collect();
    let dots = tok.chars().filter(|&c| c == '.').count();
    if dots == 2 && tok.len() >= 40 {
        Some(tok)
    } else {
        None
    }
}

fn find_db_uri_with_creds(line: &str) -> Option<String> {
    for scheme in [
        "postgres://",
        "postgresql://",
        "mysql://",
        "mongodb://",
        "mongodb+srv://",
        "redis://",
        "rediss://",
    ] {
        if let Some(idx) = line.find(scheme) {
            let rest = &line[idx..];
            let uri: String = rest
                .chars()
                .take_while(|c| {
                    !c.is_whitespace() && *c != '"' && *c != '\'' && *c != ')' && *c != '`'
                })
                .collect();
            let after_scheme = &uri[scheme.len()..];
            if let Some((creds, host)) = after_scheme.split_once('@') {
                if let Some((_user, pass)) = creds.split_once(':') {
                    if !pass.is_empty()
                        && !host.is_empty()
                        && !pass.starts_with("${")
                        && !pass.starts_with('<')
                        && !is_placeholder(pass)
                        && !host.starts_with("localhost")
                    {
                        return Some(uri);
                    }
                }
            }
        }
    }
    None
}

fn redact_db_uri(uri: &str) -> String {
    if let Some(scheme_end) = uri.find("://") {
        let scheme = &uri[..scheme_end + 3];
        let after = &uri[scheme_end + 3..];
        if let Some((creds, host)) = after.split_once('@') {
            if let Some((user, _pass)) = creds.split_once(':') {
                return format!("{scheme}{user}:***REDACTED***@{host}");
            }
        }
    }
    "***REDACTED_URI***".into()
}

fn is_pem_private_key_header(line: &str) -> bool {
    let Some(start) = line.find("-----BEGIN ") else {
        return false;
    };
    let rest = &line[start..];
    let Some(end) = rest.find("PRIVATE KEY-----") else {
        return false;
    };
    let middle = &rest["-----BEGIN ".len()..end];
    // Real PEM headers only contain uppercase letters, spaces, or digits (e.g. "RSA ", "EC ", "OPENSSH ")
    !middle.contains('"')
        && !middle.contains('(')
        && middle.len() <= 24
        && middle
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == ' ')
}

fn parse_sensitive_assignment(line: &str) -> Option<(String, String)> {
    // Prefer '='; only fall back to ':' when not a Rust '::' path or URL '://'
    let (lhs, rhs) = if let Some(pair) = line.split_once('=') {
        pair
    } else if let Some(idx) = line.find(':') {
        let rest = &line[idx + 1..];
        if rest.starts_with(':') || rest.starts_with("//") {
            return None;
        }
        (&line[..idx], rest)
    } else {
        return None;
    };

    let key = lhs.trim().trim_matches('"').trim_matches('\'');
    // Key must be a single identifier token (no prose spaces/punctuation)
    if key.is_empty()
        || !key
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.')
    {
        return None;
    }
    let klow = key.to_ascii_lowercase();
    let is_sensitive = klow.contains("secret")
        || klow.contains("password")
        || klow.contains("api_key")
        || klow.contains("apikey")
        || klow.contains("access_token")
        || klow.contains("private_token");
    if !is_sensitive {
        return None;
    }
    let val = rhs
        .trim()
        .trim_end_matches(',')
        .trim_end_matches(';')
        .trim_matches('"')
        .trim_matches('\'')
        .to_string();
    // Secret literals are single tokens without whitespace or template markers
    if val.is_empty()
        || val.chars().any(char::is_whitespace)
        || val.starts_with("${")
        || val.starts_with('$')
        || val.starts_with('<')
        || val.contains("::")
    {
        return None;
    }
    Some((key.to_string(), val))
}

fn is_placeholder(val: &str) -> bool {
    let low = val.to_ascii_lowercase();
    low.contains("example")
        || low.contains("placeholder")
        || low.contains("changeme")
        || low.contains("replace_me")
        || low.contains("redacted")
        || low.contains("your_token")
}
