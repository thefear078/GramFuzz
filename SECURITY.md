# Security Policy

## Scope

**GramFuzz** (maintained by [**thefear078**](https://github.com/thefear078)) is a **strictly defensive** Blue Team, AppSec, and DevSecOps security posture, multi-language SAST, SBOM/SCA, passive compliance, and detection engineering platform.

It performs:
- Offline static analysis of source code (Python, JS/TS, Go, Rust), IaC (Docker, Compose, Kubernetes, Terraform), CI/CD pipelines, bot configs, and web server configs.
- Local secret detection with mandatory redaction (`tf_crypto::redact_secret`).
- Local SBOM generation (CycloneDX 1.5) and vulnerability matching against curated offline OSV/GHSA/RUSTSEC advisories.
- Opt-in, read-only passive compliance checks (TLS certificate hygiene, HTTP security headers & cookie flags, DNS SPF/DMARC).
- Defensive mapping to MITRE ATT&CK Mitigations (`M1xxx`), MITRE D3FEND, and Sigma detection rules.

It explicitly **does not** contain offensive exploit code, payload generators, credential brute-forcing/scraping, privilege escalation tools, or detection-evasion techniques.

## Reporting a Vulnerability

Please report security issues privately to [**thefear078**](https://github.com/thefear078) via [GitHub Security Advisories](https://github.com/thefear078/GramFuzz/security/advisories) or Telegram (`@thefear007`) rather than opening a public issue. Include:
- Affected component (`core/`, `orchestrator/`, `plugins/`, or `kb/`).
- Minimal reproduction steps using synthetic fixtures.
- Potential impact and suggested remediation.

## Handling Secrets

Never commit real tokens, API keys, private keys, or credentials to this repository. Synthetic test fixtures under `samples/` use clearly non-functional dummy patterns specifically designed to verify redaction and detection logic.
