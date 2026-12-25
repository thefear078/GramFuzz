# Defensive Methodology Coverage Matrix — `GramFuzz` v2.0.0

Every built-in module under `modules/*/manifest.toml` declares its defensive standard mappings, CWE identifiers, MITRE ATT&CK Mitigations (`M1xxx`), MITRE D3FEND techniques (`D3-*`), and Sigma detection rules. Alignment between `modules/` and `kb/` is continuously enforced by `test_catalog_and_kb_drift_guard`.

| Module | Frameworks / Standards | CWEs | MITRE ATT&CK Mitigations | MITRE D3FEND | Sigma Detection Rules |
|---|---|---|---|---|---|
| `secrets-scanner` | OWASP A07, CIS AWS 1.16, SLSA L2 | CWE-798, CWE-312, CWE-321 | M1027 | D3-CH | `tf-sigma-secrets-001`, `tf-sigma-bot-token-006` |
| `sast-code-patterns` | OWASP A02/A03/A08, Rust Safety Guidelines | CWE-78, CWE-79, CWE-89, CWE-94, CWE-119, CWE-295, CWE-327, CWE-377, CWE-502 | M1013, M1041 | D3-ET, D3-SH | `tf-sigma-sast-007` |
| `bot-config-audit` | OWASP A05/A08, OWASP API2/API5/API8, OWASP LLM08 | CWE-269, CWE-284, CWE-345, CWE-489, CWE-863, CWE-942 | M1026, M1027, M1030, M1041, M1054 | D3-CH, D3-ET, D3-NI | `tf-sigma-webhook-005`, `tf-sigma-bot-token-006` |
| `iac-docker` | CIS Docker 4.1 / 4.2 / 4.6 / 4.9 / 4.10 / 5.4 / 5.9 / 5.13 / 5.31 | CWE-250, CWE-494, CWE-524, CWE-1104 | M1026, M1027, M1030, M1051 | D3-SH, D3-NI | `tf-sigma-k8s-002`, `tf-sigma-secrets-001` |
| `iac-kubernetes` | CIS K8s 5.1 / 5.2 / 5.4, PSS Baseline & Restricted | CWE-250, CWE-269, CWE-284, CWE-732, CWE-770 | M1026, M1035 | D3-SH, D3-LAM | `tf-sigma-k8s-002` |
| `iac-terraform` | CIS AWS 1.16 / 2.1.5 / 2.3.1 / 2.3.2 / 5.2 / 5.6 | CWE-269, CWE-284, CWE-311, CWE-732, CWE-918 | M1022, M1026, M1030, M1035, M1041 | D3-NI, D3-ET, D3-LAM | `tf-sigma-cloud-004` |
| `cicd-hardening` | SLSA L2/L3, CIS Supply Chain | CWE-78, CWE-94, CWE-269, CWE-295, CWE-494 | M1013, M1026, M1041, M1051 | D3-SCA, D3-ET | `tf-sigma-cicd-003` |
| `web-config-audit` | OWASP A02/A05, OWASP ASVS 14.4, RFC 8996 | CWE-200, CWE-327, CWE-548, CWE-693 | M1022, M1041, M1054 | D3-SH, D3-ET | `tf-sigma-webhook-005` |
| `sca-sbom-osv` | CycloneDX 1.5, OWASP A06, SLSA L2 | CWE-400, CWE-502, CWE-1104, CWE-1321, CWE-1333 | M1013, M1051 | D3-SCA | — |
| `blue-detection-matrix` | MITRE ATT&CK Mitigations, D3FEND, Sigma | CWE-250, CWE-269, CWE-345, CWE-798 | M1013, M1026, M1027, M1041, M1051 | D3-LAM, D3-CH, D3-SH, D3-SCA, D3-ET, D3-NI | All 7 Sigma rules |
| `passive-compliance` | OWASP ASVS 14.4, RFC 8996, RFC 7208, RFC 7489 | CWE-295, CWE-327, CWE-614, CWE-693, CWE-1004 | M1041, M1054 | D3-ET | — |

## Offline Knowledge Base Inventory (`kb/`)
- **Advisories (`kb/advisories/osv_curated.json`)**: 50 curated historical OSV/GHSA/RUSTSEC advisories across `cargo`, `golang`, `npm`, and `pypi`.
- **Mitigations & D3FEND (`kb/mitigations/d3fend_attack.json`)**: 9 MITRE ATT&CK Mitigations (`M1013`–`M1054`) and 6 MITRE D3FEND techniques (`D3-CH`, `D3-SH`, `D3-SCA`, `D3-NI`, `D3-ET`, `D3-LAM`).
- **Sigma Detection Rules (`kb/sigma/*.yml`)**: 7 detection rules (`tf-sigma-secrets-001` through `tf-sigma-sast-007`), inspectable via `gramfuzz sigma list`, `gramfuzz sigma export`, and `GET /api/v1/sigma`.
