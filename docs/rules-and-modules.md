# Rules & Modules Reference — `GramFuzz` v2.0.0

All 11 built-in defensive modules are declared authoritatively under `modules/<id>/manifest.toml` and cross-checked against `kb/` by `test_catalog_and_kb_drift_guard`.

---

## 1. Secret Hygiene (`secrets-scanner`)

All matched credential strings pass through `tf_crypto::redact_secret` or `redact_db_uri` so raw secrets are never written to reports or logs.

| Rule ID | Severity | CWE | Description |
|---|---|---|---|
| `SEC-AWS-KEY` | Critical | CWE-798, CWE-312 | AWS Access Key ID (`AKIA...`) committed in plaintext |
| `SEC-GITHUB-PAT` | Critical | CWE-798 | GitHub Personal Access Token (`ghp_...`, `github_pat_...`) |
| `SEC-SLACK-TOKEN` | High | CWE-798 | Slack Bot/User API token (`xoxb-`, `xoxp-`, `xoxa-`) |
| `SEC-TELEGRAM-TOKEN` | Critical | CWE-798 | Telegram Bot API token pattern (`<digits>:<token>`) |
| `SEC-PRIVATE-KEY` | Critical | CWE-321, CWE-798 | Embedded PEM private key header |
| `SEC-HARDCODED-JWT` | Medium | CWE-798, CWE-312 | Static 3-part Base64URL JWT (`eyJ...`) |
| `SEC-DB-URI-CREDS` | Critical | CWE-798, CWE-312 | Database URI (`postgres://`, `mysql://`, `mongodb://`, `redis://`) containing embedded plaintext password |
| `SEC-STRIPE-KEY` | Critical | CWE-798 | Hardcoded Stripe live API key (`sk_live_...`, `rk_live_...`) |
| `SEC-HIGH-ENTROPY` | High | CWE-798 | Credential-named variable assigned a literal with Shannon entropy ≥ 3.8 |

---

## 2. Multi-Language SAST (`sast-code-patterns`)

Uses identifier call boundaries, string-literal stripping, C-style block comment tracking, and Python docstring skipping.

| Rule ID | Language | Severity | CWE | Description |
|---|---|---|---|---|
| `SAST-PY-EVAL` | Python | High | CWE-94 | Dynamic `eval()` or `exec()` invocation |
| `SAST-PY-PICKLE` | Python | High | CWE-502 | Unsafe deserialization via `pickle.load`/`pickle.loads` |
| `SAST-PY-YAML-LOAD` | Python | High | CWE-502 | `yaml.load()` called without `SafeLoader`/`CSafeLoader` |
| `SAST-PY-SUBPROCESS-SHELL` | Python | High | CWE-78 | `subprocess.*(..., shell=True)` |
| `SAST-PY-TLS-NOVERIFY` | Python | High | CWE-295 | `requests`/`session` called with `verify=False` |
| `SAST-PY-WEAK-HASH` | Python | Medium | CWE-327 | `hashlib.md5()` or `hashlib.sha1()` usage |
| `SAST-PY-SQL-FORMAT` | Python | High | CWE-89 | SQL statement built with Python f-string or `.format()` |
| `SAST-PY-MKTEMP` | Python | Medium | CWE-377 | Insecure temporary file creation via `tempfile.mktemp()` |
| `SAST-JS-EVAL` | JS / TS | High | CWE-94 | Dynamic `eval()` or `new Function()` |
| `SAST-JS-DOM-HTML` | JS / TS | Medium | CWE-79 | Unescaped `.innerHTML` or `dangerouslySetInnerHTML` |
| `SAST-JS-TLS-NOVERIFY` | JS / TS | High | CWE-295 | `rejectUnauthorized: false` in Node TLS config |
| `SAST-JS-CHILD-EXEC` | JS / TS | High | CWE-78 | Shell execution via `child_process.exec`/`execSync` |
| `SAST-GO-TLS-SKIPVERIFY` | Go | High | CWE-295 | `tls.Config{InsecureSkipVerify: true}` |
| `SAST-GO-WEAK-HASH` | Go | Medium | CWE-327 | `crypto/md5` or `crypto/sha1` import |
| `SAST-GO-SQL-SPRINTF` | Go | High | CWE-89 | SQL statement built with `fmt.Sprintf` |
| `SAST-RS-UNSAFE-AUDIT` | Rust | Info | CWE-119 | `unsafe` block/function flagged for safety invariant review |

---

## 3. Containers & IaC (`iac-docker`, `iac-kubernetes`, `iac-terraform`)

| Module | Rule IDs |
|---|---|
| `iac-docker` | `DOCKER-ROOT-USER`, `DOCKER-MISSING-USER`, `DOCKER-UNPINNED-IMAGE`, `DOCKER-ADD-URL`, `DOCKER-PIPE-TO-SHELL`, `DOCKER-SECRET-ENV-ARG`, `DOCKER-MISSING-HEALTHCHECK`, `COMPOSE-PRIVILEGED`, `COMPOSE-DOCKER-SOCK`, `COMPOSE-HOST-NET`, `COMPOSE-DB-EXPOSED` |
| `iac-kubernetes` | `K8S-PRIVILEGED`, `K8S-HOST-NAMESPACE`, `K8S-HOSTPATH-VOLUME`, `K8S-DANGEROUS-CAP`, `K8S-SA-TOKEN-AUTOMOUNT`, `K8S-PRIV-ESCALATION`, `K8S-RBAC-WILDCARD`, `K8S-MISSING-NONROOT`, `K8S-MISSING-READONLY-FS`, `K8S-MISSING-LIMITS` |
| `iac-terraform` | `TF-S3-PUBLIC-ACL`, `TF-SG-OPEN-WORLD`, `TF-EC2-IMDSV1`, `TF-UNENCRYPTED-STORAGE`, `TF-RDS-PUBLIC`, `TF-IAM-WILDCARD` |

---

## 4. CI/CD, Bots, Web, SCA & Passive Compliance

| Module | Rule IDs |
|---|---|
| `cicd-hardening` | `CICD-MISSING-PERMISSIONS`, `CICD-UNPINNED-ACTION`, `CICD-WRITE-ALL`, `CICD-PR-TARGET`, `CICD-EXPR-INJECTION`, `CICD-TLS-DISABLED` |
| `bot-config-audit` | `BOT-WEBHOOK-NOSIG`, `BOT-DEBUG-ENABLED`, `BOT-CORS-WILDCARD`, `BOT-ADMIN-WILDCARD`, `BOT-LLM-UNRESTRICTED-TOOLS`, `BOT-EMPTY-WEBHOOK-SECRET` |
| `web-config-audit` | `WEB-MISSING-HSTS`, `WEB-MISSING-CSP`, `WEB-MISSING-NOSNIFF`, `WEB-MISSING-XFO`, `WEB-WEAK-TLS`, `WEB-SERVER-TOKENS`, `WEB-AUTOINDEX` |
| `sca-sbom-osv` | `SCA-VULN-DEP` (SemVer range matches against 50 curated OSV/GHSA/RUSTSEC advisories across `Cargo.lock`, `go.mod`, `go.sum`, `package-lock.json`, `yarn.lock`, `requirements.txt`, `pyproject.toml`, `*.cdx.json`) |
| `passive-compliance` | `COMP-PLAINTEXT-HTTP`, `COMP-TLS-WEAK-VERSION`, `COMP-TLS-EXPIRED`, `COMP-TLS-EXPIRING-SOON`, `COMP-TLS-WEAK-RSA`, `COMP-HDR-MISSING-HSTS`, `COMP-HDR-WEAK-HSTS`, `COMP-HDR-MISSING-CSP`, `COMP-HDR-WEAK-CSP`, `COMP-HDR-MISSING-NOSNIFF`, `COMP-HDR-MISSING-CLICKJACK`, `COMP-HDR-MISSING-REFERRER`, `COMP-HDR-MISSING-PERMS-POLICY`, `COMP-HDR-SERVER-VERSION`, `COMP-HDR-XPOWEREDBY`, `COMP-COOKIE-NO-SECURE`, `COMP-COOKIE-NO-HTTPONLY`, `COMP-COOKIE-NO-SAMESITE`, `COMP-DNS-SPF-PERMISSIVE`, `COMP-DNS-MISSING-SPF`, `COMP-DNS-DMARC-NONE`, `COMP-DNS-MISSING-DMARC` |

---

## 5. Authoring Custom Declarative Rules (`--rules <dir>`)

Create any `.toml` file inside a rules directory to add organization-specific defensive checks without recompiling:

```toml
id = "CUST-NO-UNENCRYPTED-ENDPOINT"
title = "Plaintext internal HTTP endpoint detected"
description = "Internal services must communicate over HTTPS."
severity = "medium"
file_suffix = ".env"
contains = "http://"
not_contains = "localhost"
cwe = ["CWE-319"]
remediation = "Switch endpoint URL from http:// to https://."
```

Run with:
```bash
./bin/gramfuzz scan . --rules path/to/custom-rules
```
