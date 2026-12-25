//! Static defensive analyzers for Docker, Kubernetes, Terraform, CI/CD, and Web Server configs.

use crate::{make_finding, FindingSpec, ScannedFile};
use tf_kb::KnowledgeBase;
use tf_model::{Confidence, Finding, Severity};

/// Audits `Dockerfile*` and `docker-compose*.yml` files.
pub fn scan_docker(files: &[ScannedFile], kb: &KnowledgeBase) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut seq = 1u32;

    for file in files {
        let low_path = file.rel_path.to_ascii_lowercase();
        let file_name = low_path.rsplit('/').next().unwrap_or(&low_path);

        if file_name.starts_with("dockerfile") || file_name.ends_with(".dockerfile") {
            let mut has_user = false;
            let mut has_healthcheck = false;
            let mut final_stage_is_scratch = false;

            for (idx, line) in file.content.lines().enumerate() {
                let line_no = (idx + 1) as u32;
                let t = line.trim();
                if t.is_empty() || t.starts_with('#') {
                    continue;
                }
                let upper = t.to_ascii_uppercase();

                if upper.starts_with("FROM ") {
                    // Reset stage-local runtime checks on every new FROM stage
                    has_user = false;
                    has_healthcheck = false;
                    let img = t[5..].split_whitespace().next().unwrap_or("");
                    final_stage_is_scratch = img.eq_ignore_ascii_case("scratch");
                }

                if upper.starts_with("USER ") {
                    let user = t[5..].trim().to_ascii_lowercase();
                    if user != "root" && user != "0" {
                        has_user = true;
                    } else {
                        findings.push(make_finding(
                            kb,
                            FindingSpec {
                                id: format!("DOC-{seq:04}"),
                                rule_id: "DOCKER-ROOT-USER",
                                module_id: "iac-docker",
                                title: "Container explicitly runs as root user",
                                description: "Running containers as UID 0 increases blast radius if an application flaw occurs.",
                                severity: Severity::High,
                                confidence: Confidence::Confirmed,
                                file_path: &file.rel_path,
                                line: line_no,
                                evidence: t.into(),
                                cwe: &["CWE-250"],
                                cve_refs: &[],
                                frameworks: &["CIS-Docker-4.1"],
                                sigma_refs: &["tf-sigma-k8s-002"],
                                remediation: "Create and switch to a dedicated non-root user.",
                                fix_example: "USER 10001:10001",
                                references: &["https://docs.docker.com/develop/develop-images/dockerfile_best-practices/"],
                            },
                        ));
                        seq += 1;
                    }
                }
                if upper.starts_with("HEALTHCHECK ") {
                    has_healthcheck = true;
                }
                if upper.starts_with("FROM ")
                    && (t.contains(":latest")
                        || (!t.contains(':')
                            && !t.contains("@sha256:")
                            && !t.eq_ignore_ascii_case("FROM scratch")))
                {
                    findings.push(make_finding(
                        kb,
                        FindingSpec {
                            id: format!("DOC-{seq:04}"),
                            rule_id: "DOCKER-UNPINNED-IMAGE",
                            module_id: "iac-docker",
                            title: "Base image uses mutable ':latest' or unpinned tag",
                            description: "Unpinned base images break reproducible builds and increase supply-chain drift.",
                            severity: Severity::Medium,
                            confidence: Confidence::Confirmed,
                            file_path: &file.rel_path,
                            line: line_no,
                            evidence: t.into(),
                            cwe: &["CWE-1104"],
                            cve_refs: &[],
                            frameworks: &["CIS-Docker-4.2", "SLSA-L2"],
                            sigma_refs: &[],
                            remediation: "Pin base images to an explicit version tag and SHA-256 digest.",
                            fix_example: "FROM alpine:3.20@sha256:<verified-digest>",
                            references: &["https://cwe.mitre.org/data/definitions/1104.html"],
                        },
                    ));
                    seq += 1;
                }
                if upper.starts_with("ADD ") && (t.contains("http://") || t.contains("https://")) {
                    findings.push(make_finding(
                        kb,
                        FindingSpec {
                            id: format!("DOC-{seq:04}"),
                            rule_id: "DOCKER-ADD-URL",
                            module_id: "iac-docker",
                            title: "Dockerfile uses ADD with remote URL",
                            description: "ADD fetches remote files without checksum verification.",
                            severity: Severity::Medium,
                            confidence: Confidence::Confirmed,
                            file_path: &file.rel_path,
                            line: line_no,
                            evidence: t.into(),
                            cwe: &["CWE-494"],
                            cve_refs: &[],
                            frameworks: &["CIS-Docker-4.9"],
                            sigma_refs: &[],
                            remediation: "Use curl/wget over HTTPS with explicit SHA-256 checksum verification.",
                            fix_example: "RUN curl -fsSL https://example/pkg.tgz -o pkg.tgz && sha256sum -c pkg.sha256",
                            references: &["https://cwe.mitre.org/data/definitions/494.html"],
                        },
                    ));
                    seq += 1;
                }
                if (t.contains("curl ") || t.contains("wget "))
                    && (t.contains("| sh") || t.contains("| bash"))
                {
                    findings.push(make_finding(
                        kb,
                        FindingSpec {
                            id: format!("DOC-{seq:04}"),
                            rule_id: "DOCKER-PIPE-TO-SHELL",
                            module_id: "iac-docker",
                            title: "Remote script piped directly to shell in Dockerfile",
                            description: "Piping downloaded scripts directly to sh/bash bypasses integrity verification.",
                            severity: Severity::High,
                            confidence: Confidence::Confirmed,
                            file_path: &file.rel_path,
                            line: line_no,
                            evidence: t.into(),
                            cwe: &["CWE-494"],
                            cve_refs: &[],
                            frameworks: &["SLSA-L2"],
                            sigma_refs: &[],
                            remediation: "Download the installer, verify its cryptographic signature/checksum, then execute it.",
                            fix_example: "Download, verify SHA-256, and run locally.",
                            references: &["https://cwe.mitre.org/data/definitions/494.html"],
                        },
                    ));
                    seq += 1;
                }
                if (upper.starts_with("ENV ") || upper.starts_with("ARG "))
                    && (upper.contains("SECRET")
                        || upper.contains("PASSWORD")
                        || upper.contains("TOKEN")
                        || upper.contains("API_KEY"))
                {
                    findings.push(make_finding(
                        kb,
                        FindingSpec {
                            id: format!("DOC-{seq:04}"),
                            rule_id: "DOCKER-SECRET-ENV-ARG",
                            module_id: "iac-docker",
                            title: "Sensitive value declared in Dockerfile ENV/ARG",
                            description: "ENV and ARG values persist in image layers and image history metadata.",
                            severity: Severity::High,
                            confidence: Confidence::High,
                            file_path: &file.rel_path,
                            line: line_no,
                            evidence: format!("{} <redacted>", t.split_whitespace().next().unwrap_or("ENV")),
                            cwe: &["CWE-798", "CWE-524"],
                            cve_refs: &[],
                            frameworks: &["CIS-Docker-4.10"],
                            sigma_refs: &["tf-sigma-secrets-001"],
                            remediation: "Use BuildKit secret mounts (--mount=type=secret) or runtime secret injection.",
                            fix_example: "RUN --mount=type=secret,id=token ...",
                            references: &["https://docs.docker.com/build/building/secrets/"],
                        },
                    ));
                    seq += 1;
                }
            }

            if !has_user && !final_stage_is_scratch {
                findings.push(make_finding(
                    kb,
                    FindingSpec {
                        id: format!("DOC-{seq:04}"),
                        rule_id: "DOCKER-MISSING-USER",
                        module_id: "iac-docker",
                        title: "Dockerfile missing non-root USER instruction",
                        description: "No non-root USER instruction was found, so the container runs as root by default.",
                        severity: Severity::High,
                        confidence: Confidence::Confirmed,
                        file_path: &file.rel_path,
                        line: 1,
                        evidence: "missing non-root USER".into(),
                        cwe: &["CWE-250"],
                        cve_refs: &[],
                        frameworks: &["CIS-Docker-4.1"],
                        sigma_refs: &["tf-sigma-k8s-002"],
                        remediation: "Add a non-root user and switch to it before CMD/ENTRYPOINT.",
                        fix_example: "RUN adduser -D appuser && USER appuser",
                        references: &["https://cwe.mitre.org/data/definitions/250.html"],
                    },
                ));
                seq += 1;
            }
            if !has_healthcheck {
                findings.push(make_finding(
                    kb,
                    FindingSpec {
                        id: format!("DOC-{seq:04}"),
                        rule_id: "DOCKER-MISSING-HEALTHCHECK",
                        module_id: "iac-docker",
                        title: "Dockerfile missing HEALTHCHECK instruction",
                        description: "Missing HEALTHCHECK reduces operational observability for hung or degraded containers.",
                        severity: Severity::Low,
                        confidence: Confidence::Confirmed,
                        file_path: &file.rel_path,
                        line: 1,
                        evidence: "missing HEALTHCHECK".into(),
                        cwe: &["CWE-693"],
                        cve_refs: &[],
                        frameworks: &["CIS-Docker-4.6"],
                        sigma_refs: &[],
                        remediation: "Define a lightweight HEALTHCHECK command.",
                        fix_example: "HEALTHCHECK --interval=30s --timeout=3s CMD /app/health",
                        references: &["https://docs.docker.com/engine/reference/builder/#healthcheck"],
                    },
                ));
                seq += 1;
            }
        } else if file_name.contains("docker-compose")
            && (file_name.ends_with(".yml") || file_name.ends_with(".yaml"))
        {
            for (idx, line) in file.content.lines().enumerate() {
                let line_no = (idx + 1) as u32;
                let low = line.trim().to_ascii_lowercase();
                if low.starts_with("privileged:") && low.contains("true") {
                    findings.push(make_finding(
                        kb,
                        FindingSpec {
                            id: format!("DOC-{seq:04}"),
                            rule_id: "COMPOSE-PRIVILEGED",
                            module_id: "iac-docker",
                            title: "Docker Compose service runs in privileged mode",
                            description: "Privileged containers disable Linux namespace/capability isolation.",
                            severity: Severity::Critical,
                            confidence: Confidence::Confirmed,
                            file_path: &file.rel_path,
                            line: line_no,
                            evidence: line.trim().into(),
                            cwe: &["CWE-250"],
                            cve_refs: &[],
                            frameworks: &["CIS-Docker-5.4"],
                            sigma_refs: &["tf-sigma-k8s-002"],
                            remediation: "Remove privileged: true and grant only minimal Linux capabilities.",
                            fix_example: "privileged: false\ncap_drop: [ALL]",
                            references: &["https://cwe.mitre.org/data/definitions/250.html"],
                        },
                    ));
                    seq += 1;
                }
                if low.contains("docker.sock") {
                    findings.push(make_finding(
                        kb,
                        FindingSpec {
                            id: format!("DOC-{seq:04}"),
                            rule_id: "COMPOSE-DOCKER-SOCK",
                            module_id: "iac-docker",
                            title: "Docker daemon socket mounted into container",
                            description: "Mounting /var/run/docker.sock grants full container runtime control equivalent to host root.",
                            severity: Severity::Critical,
                            confidence: Confidence::Confirmed,
                            file_path: &file.rel_path,
                            line: line_no,
                            evidence: line.trim().into(),
                            cwe: &["CWE-250", "CWE-269"],
                            cve_refs: &[],
                            frameworks: &["CIS-Docker-5.31"],
                            sigma_refs: &["tf-sigma-k8s-002"],
                            remediation: "Remove the docker.sock mount or isolate access behind a strict read-only socket proxy.",
                            fix_example: "Do not bind-mount /var/run/docker.sock into application containers.",
                            references: &["https://docs.docker.com/engine/security/"],
                        },
                    ));
                    seq += 1;
                }
                if low.contains("network_mode:") && low.contains("host") {
                    findings.push(make_finding(
                        kb,
                        FindingSpec {
                            id: format!("DOC-{seq:04}"),
                            rule_id: "COMPOSE-HOST-NET",
                            module_id: "iac-docker",
                            title: "Docker Compose service uses host network namespace",
                            description: "Host networking removes container network isolation.",
                            severity: Severity::High,
                            confidence: Confidence::Confirmed,
                            file_path: &file.rel_path,
                            line: line_no,
                            evidence: line.trim().into(),
                            cwe: &["CWE-284"],
                            cve_refs: &[],
                            frameworks: &["CIS-Docker-5.9"],
                            sigma_refs: &[],
                            remediation:
                                "Use an isolated bridge network with explicitly mapped ports.",
                            fix_example: "networks:\n  - internal",
                            references: &["https://cwe.mitre.org/data/definitions/284.html"],
                        },
                    ));
                    seq += 1;
                }
                if low.contains("0.0.0.0:")
                    && (low.contains(":6379")
                        || low.contains(":5432")
                        || low.contains(":3306")
                        || low.contains(":27017"))
                {
                    findings.push(make_finding(
                        kb,
                        FindingSpec {
                            id: format!("DOC-{seq:04}"),
                            rule_id: "COMPOSE-DB-EXPOSED",
                            module_id: "iac-docker",
                            title: "Database port bound to all interfaces (0.0.0.0)",
                            description: "Exposing internal database ports on 0.0.0.0 increases unintended network reachability.",
                            severity: Severity::High,
                            confidence: Confidence::Confirmed,
                            file_path: &file.rel_path,
                            line: line_no,
                            evidence: line.trim().into(),
                            cwe: &["CWE-284"],
                            cve_refs: &[],
                            frameworks: &["CIS-Docker-5.13"],
                            sigma_refs: &[],
                            remediation: "Bind database ports to 127.0.0.1 or remove host publishing and use internal Docker networks.",
                            fix_example: "- \"127.0.0.1:5432:5432\"",
                            references: &["https://cwe.mitre.org/data/definitions/284.html"],
                        },
                    ));
                    seq += 1;
                }
            }
        }
    }

    findings
}

fn split_yaml_docs(content: &str) -> Vec<Vec<(u32, &str)>> {
    let mut docs = Vec::new();
    let mut cur = Vec::new();
    for (idx, line) in content.lines().enumerate() {
        if line.trim() == "---" {
            if !cur.is_empty() {
                docs.push(std::mem::take(&mut cur));
            }
            continue;
        }
        cur.push(((idx + 1) as u32, line));
    }
    if !cur.is_empty() {
        docs.push(cur);
    }
    docs
}

/// Audits Kubernetes YAML manifests per-document for CIS Benchmark and Pod Security Standards.
pub fn scan_kubernetes(files: &[ScannedFile], kb: &KnowledgeBase) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut seq = 1u32;

    for file in files {
        let low_path = file.rel_path.to_ascii_lowercase();
        if !(low_path.ends_with(".yml") || low_path.ends_with(".yaml")) {
            continue;
        }
        let is_k8s = file.content.contains("apiVersion:") && file.content.contains("kind:");
        if !is_k8s {
            continue;
        }

        for doc in split_yaml_docs(&file.content) {
            let doc_start_line = doc.first().map(|(l, _)| *l).unwrap_or(1);
            let doc_low = doc
                .iter()
                .map(|(_, l)| l.to_ascii_lowercase())
                .collect::<Vec<_>>()
                .join("\n");
            let is_cluster_role = doc_low.contains("kind: clusterrole");
            let is_workload = doc_low.contains("kind: deployment")
                || doc_low.contains("kind: pod")
                || doc_low.contains("kind: statefulset")
                || doc_low.contains("kind: daemonset");

            for &(line_no, line) in &doc {
                let low = line.trim().to_ascii_lowercase();

                if low == "privileged: true" {
                    findings.push(make_finding(
                        kb,
                        FindingSpec {
                            id: format!("K8S-{seq:04}"),
                            rule_id: "K8S-PRIVILEGED",
                            module_id: "iac-kubernetes",
                            title: "Kubernetes container runs privileged",
                            description: "Privileged pods bypass Pod Security Standards (Baseline/Restricted).",
                            severity: Severity::Critical,
                            confidence: Confidence::Confirmed,
                            file_path: &file.rel_path,
                            line: line_no,
                            evidence: line.trim().into(),
                            cwe: &["CWE-250"],
                            cve_refs: &[],
                            frameworks: &["CIS-K8s-5.2.1", "PSS-Baseline"],
                            sigma_refs: &["tf-sigma-k8s-002"],
                            remediation: "Set securityContext.privileged: false and drop ALL capabilities.",
                            fix_example: "securityContext:\n  privileged: false\n  allowPrivilegeEscalation: false",
                            references: &["https://kubernetes.io/docs/concepts/security/pod-security-standards/"],
                        },
                    ));
                    seq += 1;
                }
                if low == "hostnetwork: true" || low == "hostpid: true" || low == "hostipc: true" {
                    findings.push(make_finding(
                        kb,
                        FindingSpec {
                            id: format!("K8S-{seq:04}"),
                            rule_id: "K8S-HOST-NAMESPACE",
                            module_id: "iac-kubernetes",
                            title: "Kubernetes pod shares host namespace",
                            description: "Enabling hostNetwork, hostPID, or hostIPC breaks pod-to-node isolation.",
                            severity: Severity::High,
                            confidence: Confidence::Confirmed,
                            file_path: &file.rel_path,
                            line: line_no,
                            evidence: line.trim().into(),
                            cwe: &["CWE-250"],
                            cve_refs: &[],
                            frameworks: &["CIS-K8s-5.2.2", "PSS-Baseline"],
                            sigma_refs: &["tf-sigma-k8s-002"],
                            remediation: "Disable hostNetwork, hostPID, and hostIPC unless strictly required by system DaemonSets.",
                            fix_example: "hostNetwork: false\nhostPID: false",
                            references: &["https://kubernetes.io/docs/concepts/security/pod-security-standards/"],
                        },
                    ));
                    seq += 1;
                }
                if low.starts_with("hostpath:") {
                    findings.push(make_finding(
                        kb,
                        FindingSpec {
                            id: format!("K8S-{seq:04}"),
                            rule_id: "K8S-HOSTPATH-VOLUME",
                            module_id: "iac-kubernetes",
                            title: "Kubernetes manifest mounts hostPath volume",
                            description: "hostPath volumes expose sensitive host filesystem directories to containers.",
                            severity: Severity::High,
                            confidence: Confidence::Confirmed,
                            file_path: &file.rel_path,
                            line: line_no,
                            evidence: line.trim().into(),
                            cwe: &["CWE-284"],
                            cve_refs: &[],
                            frameworks: &["PSS-Baseline"],
                            sigma_refs: &["tf-sigma-k8s-002"],
                            remediation: "Replace hostPath with ephemeral emptyDir or managed PersistentVolumeClaims.",
                            fix_example: "volumes:\n  - name: tmp\n    emptyDir: {}",
                            references: &["https://kubernetes.io/docs/concepts/storage/volumes/"],
                        },
                    ));
                    seq += 1;
                }
                if low.contains("sys_admin") || low.contains("net_admin") || low == "- all" {
                    findings.push(make_finding(
                        kb,
                        FindingSpec {
                            id: format!("K8S-{seq:04}"),
                            rule_id: "K8S-DANGEROUS-CAP",
                            module_id: "iac-kubernetes",
                            title: "Overly broad Linux capability added to container",
                            description: "Adding SYS_ADMIN, NET_ADMIN, or ALL capabilities severely weakens container isolation.",
                            severity: Severity::High,
                            confidence: Confidence::Confirmed,
                            file_path: &file.rel_path,
                            line: line_no,
                            evidence: line.trim().into(),
                            cwe: &["CWE-250"],
                            cve_refs: &[],
                            frameworks: &["CIS-K8s-5.2.8", "PSS-Restricted"],
                            sigma_refs: &["tf-sigma-k8s-002"],
                            remediation: "Drop ALL capabilities and add only minimal required capabilities.",
                            fix_example: "capabilities:\n  drop: [\"ALL\"]",
                            references: &["https://kubernetes.io/docs/concepts/security/pod-security-standards/"],
                        },
                    ));
                    seq += 1;
                }
                if low == "automountserviceaccounttoken: true" {
                    findings.push(make_finding(
                        kb,
                        FindingSpec {
                            id: format!("K8S-{seq:04}"),
                            rule_id: "K8S-SA-TOKEN-AUTOMOUNT",
                            module_id: "iac-kubernetes",
                            title: "ServiceAccount token automatically mounted",
                            description: "Pods that do not call the Kubernetes API should disable automatic token mounting.",
                            severity: Severity::Medium,
                            confidence: Confidence::Confirmed,
                            file_path: &file.rel_path,
                            line: line_no,
                            evidence: line.trim().into(),
                            cwe: &["CWE-269"],
                            cve_refs: &[],
                            frameworks: &["CIS-K8s-5.1.6"],
                            sigma_refs: &["tf-sigma-k8s-002"],
                            remediation: "Set automountServiceAccountToken: false at Pod or ServiceAccount level.",
                            fix_example: "automountServiceAccountToken: false",
                            references: &["https://kubernetes.io/docs/tasks/configure-pod-container/configure-service-account/"],
                        },
                    ));
                    seq += 1;
                }
                if low == "allowprivilegeescalation: true" {
                    findings.push(make_finding(
                        kb,
                        FindingSpec {
                            id: format!("K8S-{seq:04}"),
                            rule_id: "K8S-PRIV-ESCALATION",
                            module_id: "iac-kubernetes",
                            title: "allowPrivilegeEscalation is explicitly enabled",
                            description: "Containers should set allowPrivilegeEscalation: false per Pod Security Standards.",
                            severity: Severity::High,
                            confidence: Confidence::Confirmed,
                            file_path: &file.rel_path,
                            line: line_no,
                            evidence: line.trim().into(),
                            cwe: &["CWE-250"],
                            cve_refs: &[],
                            frameworks: &["CIS-K8s-5.2.5", "PSS-Restricted"],
                            sigma_refs: &["tf-sigma-k8s-002"],
                            remediation: "Set allowPrivilegeEscalation: false.",
                            fix_example: "allowPrivilegeEscalation: false",
                            references: &["https://kubernetes.io/docs/concepts/security/pod-security-standards/"],
                        },
                    ));
                    seq += 1;
                }
                if is_cluster_role
                    && low.contains("\"*\"")
                    && (low.contains("verbs:")
                        || low.contains("resources:")
                        || low.starts_with("- "))
                {
                    findings.push(make_finding(
                        kb,
                        FindingSpec {
                            id: format!("K8S-{seq:04}"),
                            rule_id: "K8S-RBAC-WILDCARD",
                            module_id: "iac-kubernetes",
                            title: "Wildcard ('*') permission in Kubernetes ClusterRole",
                            description: "Wildcard RBAC verbs or resources violate least privilege across the cluster.",
                            severity: Severity::High,
                            confidence: Confidence::High,
                            file_path: &file.rel_path,
                            line: line_no,
                            evidence: line.trim().into(),
                            cwe: &["CWE-269"],
                            cve_refs: &[],
                            frameworks: &["CIS-K8s-5.1.3"],
                            sigma_refs: &["tf-sigma-k8s-002"],
                            remediation: "Enumerate exact API groups, resources, and verbs needed by the workload.",
                            fix_example: "resources: [\"configmaps\"]\nverbs: [\"get\", \"list\"]",
                            references: &["https://kubernetes.io/docs/reference/access-authn-authz/rbac/"],
                        },
                    ));
                    seq += 1;
                }
            }

            if is_workload && !doc_low.contains("runasnonroot: true") {
                findings.push(make_finding(
                    kb,
                    FindingSpec {
                        id: format!("K8S-{seq:04}"),
                        rule_id: "K8S-MISSING-NONROOT",
                        module_id: "iac-kubernetes",
                        title: "Workload missing runAsNonRoot: true",
                        description: "Container securityContext does not enforce non-root execution.",
                        severity: Severity::Medium,
                        confidence: Confidence::Confirmed,
                        file_path: &file.rel_path,
                        line: doc_start_line,
                        evidence: "missing runAsNonRoot: true".into(),
                        cwe: &["CWE-250"],
                        cve_refs: &[],
                        frameworks: &["PSS-Restricted"],
                        sigma_refs: &["tf-sigma-k8s-002"],
                        remediation: "Set runAsNonRoot: true and readOnlyRootFilesystem: true.",
                        fix_example:
                            "securityContext:\n  runAsNonRoot: true\n  readOnlyRootFilesystem: true",
                        references: &[
                            "https://kubernetes.io/docs/concepts/security/pod-security-standards/",
                        ],
                    },
                ));
                seq += 1;
            }
            if is_workload && !doc_low.contains("readonlyrootfilesystem: true") {
                findings.push(make_finding(
                    kb,
                    FindingSpec {
                        id: format!("K8S-{seq:04}"),
                        rule_id: "K8S-MISSING-READONLY-FS",
                        module_id: "iac-kubernetes",
                        title: "Workload missing readOnlyRootFilesystem: true",
                        description: "Writable root filesystems simplify runtime tampering inside containers.",
                        severity: Severity::Low,
                        confidence: Confidence::Confirmed,
                        file_path: &file.rel_path,
                        line: doc_start_line,
                        evidence: "missing readOnlyRootFilesystem: true".into(),
                        cwe: &["CWE-732"],
                        cve_refs: &[],
                        frameworks: &["CIS-K8s-5.2.4"],
                        sigma_refs: &["tf-sigma-k8s-002"],
                        remediation: "Enable readOnlyRootFilesystem: true and mount emptyDir for /tmp.",
                        fix_example: "securityContext:\n  readOnlyRootFilesystem: true",
                        references: &["https://kubernetes.io/docs/concepts/security/pod-security-standards/"],
                    },
                ));
                seq += 1;
            }
            if is_workload && !doc_low.contains("limits:") {
                findings.push(make_finding(
                    kb,
                    FindingSpec {
                        id: format!("K8S-{seq:04}"),
                        rule_id: "K8S-MISSING-LIMITS",
                        module_id: "iac-kubernetes",
                        title: "Workload missing CPU/memory resource limits",
                        description: "Without resource limits, a noisy workload can exhaust node memory or CPU.",
                        severity: Severity::Low,
                        confidence: Confidence::Confirmed,
                        file_path: &file.rel_path,
                        line: doc_start_line,
                        evidence: "missing resources.limits".into(),
                        cwe: &["CWE-770"],
                        cve_refs: &[],
                        frameworks: &["CIS-K8s-5.4"],
                        sigma_refs: &[],
                        remediation: "Specify explicit CPU and memory requests and limits.",
                        fix_example: "resources:\n  limits:\n    cpu: \"500m\"\n    memory: \"256Mi\"",
                        references: &["https://kubernetes.io/docs/concepts/configuration/manage-resources-containers/"],
                    },
                ));
                seq += 1;
            }
        }
    }

    findings
}

/// Audits Terraform (`.tf`) infrastructure-as-code files with block-scoped egress/ingress awareness.
pub fn scan_terraform(files: &[ScannedFile], kb: &KnowledgeBase) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut seq = 1u32;

    for file in files {
        if !file.rel_path.to_ascii_lowercase().ends_with(".tf") {
            continue;
        }
        let mut brace_depth = 0i32;
        let mut egress_depth: Option<i32> = None;
        let mut rule_is_egress = false;

        for (idx, line) in file.content.lines().enumerate() {
            let line_no = (idx + 1) as u32;
            let low = line.trim().to_ascii_lowercase();
            if low.starts_with('#') || low.starts_with("//") {
                continue;
            }
            if low.starts_with("resource ") {
                rule_is_egress = false;
            }
            if low.starts_with("egress") && low.contains('{') {
                egress_depth = Some(brace_depth);
            }
            if low.contains("type") && low.contains("\"egress\"") {
                rule_is_egress = true;
            }
            let in_egress = egress_depth.is_some() || rule_is_egress;

            if low.contains("acl")
                && (low.contains("public-read") || low.contains("public-read-write"))
            {
                findings.push(make_finding(
                    kb,
                    FindingSpec {
                        id: format!("TF-{seq:04}"),
                        rule_id: "TF-S3-PUBLIC-ACL",
                        module_id: "iac-terraform",
                        title: "Public S3 bucket ACL configured",
                        description: "S3 bucket grants public read/write ACL access.",
                        severity: Severity::Critical,
                        confidence: Confidence::Confirmed,
                        file_path: &file.rel_path,
                        line: line_no,
                        evidence: line.trim().into(),
                        cwe: &["CWE-284", "CWE-732"],
                        cve_refs: &[],
                        frameworks: &["CIS-AWS-2.1.5"],
                        sigma_refs: &["tf-sigma-cloud-004"],
                        remediation: "Use acl = \"private\" and attach aws_s3_bucket_public_access_block.",
                        fix_example: "acl = \"private\"",
                        references: &["https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html"],
                    },
                ));
                seq += 1;
            }
            if !in_egress && (low.contains("0.0.0.0/0") || low.contains("::/0")) {
                findings.push(make_finding(
                    kb,
                    FindingSpec {
                        id: format!("TF-{seq:04}"),
                        rule_id: "TF-SG-OPEN-WORLD",
                        module_id: "iac-terraform",
                        title: "Security group ingress allows unrestricted CIDR (0.0.0.0/0)",
                        description: "Wide-open ingress CIDRs expose administrative or internal ports to the public internet.",
                        severity: Severity::High,
                        confidence: Confidence::High,
                        file_path: &file.rel_path,
                        line: line_no,
                        evidence: line.trim().into(),
                        cwe: &["CWE-284"],
                        cve_refs: &[],
                        frameworks: &["CIS-AWS-5.2"],
                        sigma_refs: &["tf-sigma-cloud-004"],
                        remediation: "Restrict ingress cidr_blocks to corporate VPN/bastion subnets.",
                        fix_example: "cidr_blocks = [\"10.0.0.0/16\"]",
                        references: &["https://cwe.mitre.org/data/definitions/284.html"],
                    },
                ));
                seq += 1;
            }
            if low.contains("http_tokens") && low.contains("optional") {
                findings.push(make_finding(
                    kb,
                    FindingSpec {
                        id: format!("TF-{seq:04}"),
                        rule_id: "TF-EC2-IMDSV1",
                        module_id: "iac-terraform",
                        title: "EC2 metadata service allows IMDSv1 (http_tokens = optional)",
                        description: "IMDSv1 does not require session tokens; enforcing IMDSv2 hardens cloud metadata access.",
                        severity: Severity::High,
                        confidence: Confidence::Confirmed,
                        file_path: &file.rel_path,
                        line: line_no,
                        evidence: line.trim().into(),
                        cwe: &["CWE-918", "CWE-287"],
                        cve_refs: &[],
                        frameworks: &["CIS-AWS-5.6"],
                        sigma_refs: &["tf-sigma-cloud-004"],
                        remediation: "Set metadata_options.http_tokens = \"required\" to enforce IMDSv2.",
                        fix_example: "metadata_options {\n  http_tokens = \"required\"\n}",
                        references: &["https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-instance-metadata-service.html"],
                    },
                ));
                seq += 1;
            }
            if (low.contains("storage_encrypted") || low.contains("encrypted"))
                && low.contains("false")
            {
                findings.push(make_finding(
                    kb,
                    FindingSpec {
                        id: format!("TF-{seq:04}"),
                        rule_id: "TF-UNENCRYPTED-STORAGE",
                        module_id: "iac-terraform",
                        title: "Cloud storage encryption explicitly disabled",
                        description: "EBS/RDS resources should enable encryption at rest with KMS.",
                        severity: Severity::High,
                        confidence: Confidence::Confirmed,
                        file_path: &file.rel_path,
                        line: line_no,
                        evidence: line.trim().into(),
                        cwe: &["CWE-311"],
                        cve_refs: &[],
                        frameworks: &["CIS-AWS-2.3.1"],
                        sigma_refs: &["tf-sigma-cloud-004"],
                        remediation:
                            "Set storage_encrypted = true / encrypted = true with a KMS CMK.",
                        fix_example: "storage_encrypted = true",
                        references: &["https://cwe.mitre.org/data/definitions/311.html"],
                    },
                ));
                seq += 1;
            }
            if low.contains("publicly_accessible") && low.contains("true") {
                findings.push(make_finding(
                    kb,
                    FindingSpec {
                        id: format!("TF-{seq:04}"),
                        rule_id: "TF-RDS-PUBLIC",
                        module_id: "iac-terraform",
                        title: "RDS database configured as publicly_accessible = true",
                        description:
                            "Databases should reside in private subnets with no public IP.",
                        severity: Severity::Critical,
                        confidence: Confidence::Confirmed,
                        file_path: &file.rel_path,
                        line: line_no,
                        evidence: line.trim().into(),
                        cwe: &["CWE-284"],
                        cve_refs: &[],
                        frameworks: &["CIS-AWS-2.3.2"],
                        sigma_refs: &["tf-sigma-cloud-004"],
                        remediation:
                            "Set publicly_accessible = false and connect via private VPC subnets.",
                        fix_example: "publicly_accessible = false",
                        references: &[
                            "https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_VPC.html",
                        ],
                    },
                ));
                seq += 1;
            }
            if (low.contains("\"action\"") || low.contains("actions")) && low.contains("\"*\"") {
                findings.push(make_finding(
                    kb,
                    FindingSpec {
                        id: format!("TF-{seq:04}"),
                        rule_id: "TF-IAM-WILDCARD",
                        module_id: "iac-terraform",
                        title: "IAM policy grants wildcard Action ('*')",
                        description:
                            "Over-permissive IAM wildcard actions violate least privilege.",
                        severity: Severity::High,
                        confidence: Confidence::High,
                        file_path: &file.rel_path,
                        line: line_no,
                        evidence: line.trim().into(),
                        cwe: &["CWE-269"],
                        cve_refs: &[],
                        frameworks: &["CIS-AWS-1.16"],
                        sigma_refs: &["tf-sigma-cloud-004"],
                        remediation:
                            "Scope IAM actions and resources strictly to required operations.",
                        fix_example: "\"Action\": [\"s3:GetObject\"]",
                        references: &[
                            "https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html",
                        ],
                    },
                ));
                seq += 1;
            }

            for ch in line.chars() {
                if ch == '{' {
                    brace_depth += 1;
                } else if ch == '}' {
                    brace_depth -= 1;
                    if let Some(d) = egress_depth {
                        if brace_depth <= d {
                            egress_depth = None;
                        }
                    }
                    if brace_depth <= 0 {
                        brace_depth = 0;
                        rule_is_egress = false;
                    }
                }
            }
        }
    }

    findings
}

/// Audits GitHub Actions and GitLab CI pipeline definitions.
pub fn scan_cicd(files: &[ScannedFile], kb: &KnowledgeBase) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut seq = 1u32;

    for file in files {
        let low_path = file.rel_path.to_ascii_lowercase();
        let is_gha = low_path.contains(".github/workflows/")
            && (low_path.ends_with(".yml") || low_path.ends_with(".yaml"));
        let is_gitlab = low_path.ends_with(".gitlab-ci.yml");
        if !is_gha && !is_gitlab {
            continue;
        }

        if is_gha && !file.content.contains("permissions:") {
            findings.push(make_finding(
                kb,
                FindingSpec {
                    id: format!("CI-{seq:04}"),
                    rule_id: "CICD-MISSING-PERMISSIONS",
                    module_id: "cicd-hardening",
                    title: "GitHub Actions workflow lacks explicit top-level permissions",
                    description: "Without explicit permissions, GITHUB_TOKEN inherits repository default scopes.",
                    severity: Severity::Medium,
                    confidence: Confidence::Confirmed,
                    file_path: &file.rel_path,
                    line: 1,
                    evidence: "missing top-level permissions:".into(),
                    cwe: &["CWE-269"],
                    cve_refs: &[],
                    frameworks: &["SLSA-L2", "CIS-SupplyChain"],
                    sigma_refs: &["tf-sigma-cicd-003"],
                    remediation: "Declare minimal top-level permissions (e.g., contents: read).",
                    fix_example: "permissions:\n  contents: read",
                    references: &["https://docs.github.com/en/actions/security-guides/automatic-token-authentication"],
                },
            ));
            seq += 1;
        }

        for (idx, line) in file.content.lines().enumerate() {
            let line_no = (idx + 1) as u32;
            let trimmed = line.trim();
            let low = trimmed.to_ascii_lowercase();

            if is_gha && low.contains("uses:") && !low.starts_with('#') {
                if let Some((_, rhs)) = trimmed.split_once("uses:") {
                    let no_comment = rhs.split('#').next().unwrap_or(rhs);
                    let target = no_comment.trim().trim_matches('"').trim_matches('\'');
                    if !target.starts_with("./") && !target.starts_with("docker://") {
                        let ref_part = target.split_once('@').map(|(_, r)| r).unwrap_or("");
                        let is_sha40 =
                            ref_part.len() == 40 && ref_part.chars().all(|c| c.is_ascii_hexdigit());
                        if !is_sha40 {
                            findings.push(make_finding(
                                kb,
                                FindingSpec {
                                    id: format!("CI-{seq:04}"),
                                    rule_id: "CICD-UNPINNED-ACTION",
                                    module_id: "cicd-hardening",
                                    title: "Third-party GitHub Action not pinned to full commit SHA",
                                    description: "Mutable tags (e.g., @v3, @main) can be retargeted upstream.",
                                    severity: Severity::Medium,
                                    confidence: Confidence::Confirmed,
                                    file_path: &file.rel_path,
                                    line: line_no,
                                    evidence: trimmed.into(),
                                    cwe: &["CWE-494"],
                                    cve_refs: &[],
                                    frameworks: &["SLSA-L3", "CIS-SupplyChain"],
                                    sigma_refs: &["tf-sigma-cicd-003"],
                                    remediation: "Pin third-party actions to a verified 40-character commit SHA.",
                                    fix_example: "uses: actions/checkout@<40-char-commit-sha> # v4",
                                    references: &["https://docs.github.com/en/actions/security-guides/security-hardening-for-github-actions"],
                                },
                            ));
                            seq += 1;
                        }
                    }
                }
            }

            if low.contains("write-all") {
                findings.push(make_finding(
                    kb,
                    FindingSpec {
                        id: format!("CI-{seq:04}"),
                        rule_id: "CICD-WRITE-ALL",
                        module_id: "cicd-hardening",
                        title: "Workflow grants overly broad 'write-all' token permissions",
                        description: "write-all gives jobs unnecessary write access across repository scopes.",
                        severity: Severity::High,
                        confidence: Confidence::Confirmed,
                        file_path: &file.rel_path,
                        line: line_no,
                        evidence: trimmed.into(),
                        cwe: &["CWE-269"],
                        cve_refs: &[],
                        frameworks: &["CIS-SupplyChain"],
                        sigma_refs: &["tf-sigma-cicd-003"],
                        remediation: "Replace write-all with explicit minimal per-job permissions.",
                        fix_example: "permissions:\n  contents: read",
                        references: &["https://docs.github.com/en/actions/security-guides/security-hardening-for-github-actions"],
                    },
                ));
                seq += 1;
            }

            if low.contains("pull_request_target") {
                findings.push(make_finding(
                    kb,
                    FindingSpec {
                        id: format!("CI-{seq:04}"),
                        rule_id: "CICD-PR-TARGET",
                        module_id: "cicd-hardening",
                        title: "Workflow triggers on pull_request_target",
                        description: "pull_request_target runs with write privileges and secrets; checking out untrusted fork code creates script-injection risk.",
                        severity: Severity::High,
                        confidence: Confidence::High,
                        file_path: &file.rel_path,
                        line: line_no,
                        evidence: trimmed.into(),
                        cwe: &["CWE-269", "CWE-94"],
                        cve_refs: &[],
                        frameworks: &["SLSA-L2"],
                        sigma_refs: &["tf-sigma-cicd-003"],
                        remediation: "Prefer pull_request for untrusted PR builds, and never execute forked code with write tokens.",
                        fix_example: "on:\n  pull_request:",
                        references: &["https://securitylab.github.com/research/github-actions-preventing-pwn-requests/"],
                    },
                ));
                seq += 1;
            }

            if trimmed.contains("${{")
                && (low.contains("github.event.issue.title")
                    || low.contains("github.event.pull_request.title")
                    || low.contains("github.event.comment.body")
                    || low.contains("github.head_ref"))
            {
                findings.push(make_finding(
                    kb,
                    FindingSpec {
                        id: format!("CI-{seq:04}"),
                        rule_id: "CICD-EXPR-INJECTION",
                        module_id: "cicd-hardening",
                        title: "Untrusted GitHub event expression interpolated in workflow",
                        description: "Interpolating untrusted PR/issue fields directly inside shell commands risks command injection.",
                        severity: Severity::High,
                        confidence: Confidence::Confirmed,
                        file_path: &file.rel_path,
                        line: line_no,
                        evidence: trimmed.into(),
                        cwe: &["CWE-78"],
                        cve_refs: &[],
                        frameworks: &["OWASP-A03", "CIS-SupplyChain"],
                        sigma_refs: &["tf-sigma-cicd-003"],
                        remediation: "Pass event values through environment variables and quote them safely in shell scripts.",
                        fix_example: "env:\n  ISSUE_TITLE: ${{ github.event.issue.title }}\nrun: printf '%s\\n' \"$ISSUE_TITLE\"",
                        references: &["https://docs.github.com/en/actions/security-guides/security-hardening-for-github-actions"],
                    },
                ));
                seq += 1;
            }

            if low.contains("node_tls_reject_unauthorized=0") || low.contains("curl -k ") {
                findings.push(make_finding(
                    kb,
                    FindingSpec {
                        id: format!("CI-{seq:04}"),
                        rule_id: "CICD-TLS-DISABLED",
                        module_id: "cicd-hardening",
                        title: "TLS certificate verification disabled in CI job",
                        description: "Skipping TLS verification exposes CI artifact downloads to interception.",
                        severity: Severity::High,
                        confidence: Confidence::Confirmed,
                        file_path: &file.rel_path,
                        line: line_no,
                        evidence: trimmed.into(),
                        cwe: &["CWE-295"],
                        cve_refs: &[],
                        frameworks: &["OWASP-A02"],
                        sigma_refs: &["tf-sigma-cicd-003"],
                        remediation: "Remove -k / NODE_TLS_REJECT_UNAUTHORIZED=0 and trust internal CA bundles properly.",
                        fix_example: "Use NODE_EXTRA_CA_CERTS or curl --cacert instead.",
                        references: &["https://cwe.mitre.org/data/definitions/295.html"],
                    },
                ));
                seq += 1;
            }
        }
    }

    findings
}

/// Audits web server configs (`nginx*.conf`, `httpd.conf`, `.htaccess`) for security hardening.
pub fn scan_web_configs(files: &[ScannedFile], kb: &KnowledgeBase) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut seq = 1u32;

    for file in files {
        let low_path = file.rel_path.to_ascii_lowercase();
        let file_name = low_path.rsplit('/').next().unwrap_or(&low_path);
        let is_web = (file_name.contains("nginx") && file_name.ends_with(".conf"))
            || file_name == "httpd.conf"
            || file_name == ".htaccess";
        if !is_web {
            continue;
        }
        let content_low = file.content.to_ascii_lowercase();

        for (header, rule_id, title, sev, fix) in [
            (
                "strict-transport-security",
                "WEB-MISSING-HSTS",
                "Missing Strict-Transport-Security (HSTS) header",
                Severity::Medium,
                "add_header Strict-Transport-Security \"max-age=31536000; includeSubDomains\" always;",
            ),
            (
                "content-security-policy",
                "WEB-MISSING-CSP",
                "Missing Content-Security-Policy (CSP) header",
                Severity::Medium,
                "add_header Content-Security-Policy \"default-src 'self';\" always;",
            ),
            (
                "x-content-type-options",
                "WEB-MISSING-NOSNIFF",
                "Missing X-Content-Type-Options: nosniff header",
                Severity::Low,
                "add_header X-Content-Type-Options \"nosniff\" always;",
            ),
            (
                "x-frame-options",
                "WEB-MISSING-XFO",
                "Missing X-Frame-Options clickjacking protection",
                Severity::Low,
                "add_header X-Frame-Options \"DENY\" always;",
            ),
        ] {
            if !content_low.contains(header) {
                findings.push(make_finding(
                    kb,
                    FindingSpec {
                        id: format!("WEB-{seq:04}"),
                        rule_id,
                        module_id: "web-config-audit",
                        title,
                        description: "Recommended defensive HTTP security response header is not configured.",
                        severity: sev,
                        confidence: Confidence::Confirmed,
                        file_path: &file.rel_path,
                        line: 1,
                        evidence: format!("missing header: {header}"),
                        cwe: &["CWE-693"],
                        cve_refs: &[],
                        frameworks: &["OWASP-A05", "OWASP-ASVS-14.4"],
                        sigma_refs: &[],
                        remediation: "Configure the security header at the reverse proxy or edge gateway.",
                        fix_example: fix,
                        references: &["https://owasp.org/www-project-secure-headers/"],
                    },
                ));
                seq += 1;
            }
        }

        for (idx, line) in file.content.lines().enumerate() {
            let line_no = (idx + 1) as u32;
            let low = line.trim().to_ascii_lowercase();
            if low.starts_with('#') {
                continue;
            }
            if low.contains("tlsv1 ") || low.contains("tlsv1.1") || low.ends_with("tlsv1;") {
                findings.push(make_finding(
                    kb,
                    FindingSpec {
                        id: format!("WEB-{seq:04}"),
                        rule_id: "WEB-WEAK-TLS",
                        module_id: "web-config-audit",
                        title: "Deprecated TLS protocol (1.0/1.1) enabled",
                        description: "TLSv1.0 and TLSv1.1 are deprecated by RFC 8996.",
                        severity: Severity::High,
                        confidence: Confidence::Confirmed,
                        file_path: &file.rel_path,
                        line: line_no,
                        evidence: line.trim().into(),
                        cwe: &["CWE-327"],
                        cve_refs: &[],
                        frameworks: &["OWASP-A02", "RFC-8996"],
                        sigma_refs: &[],
                        remediation: "Allow only TLSv1.2 and TLSv1.3.",
                        fix_example: "ssl_protocols TLSv1.2 TLSv1.3;",
                        references: &["https://datatracker.ietf.org/doc/html/rfc8996"],
                    },
                ));
                seq += 1;
            }
            if low.contains("server_tokens on") {
                findings.push(make_finding(
                    kb,
                    FindingSpec {
                        id: format!("WEB-{seq:04}"),
                        rule_id: "WEB-SERVER-TOKENS",
                        module_id: "web-config-audit",
                        title: "Nginx server_tokens enabled",
                        description: "Exposing server version headers aids unnecessary fingerprinting.",
                        severity: Severity::Low,
                        confidence: Confidence::Confirmed,
                        file_path: &file.rel_path,
                        line: line_no,
                        evidence: line.trim().into(),
                        cwe: &["CWE-200"],
                        cve_refs: &[],
                        frameworks: &["OWASP-A05"],
                        sigma_refs: &[],
                        remediation: "Set server_tokens off; in the http block.",
                        fix_example: "server_tokens off;",
                        references: &["https://nginx.org/en/docs/http/ngx_http_core_module.html#server_tokens"],
                    },
                ));
                seq += 1;
            }
            if low.contains("autoindex on") {
                findings.push(make_finding(
                    kb,
                    FindingSpec {
                        id: format!("WEB-{seq:04}"),
                        rule_id: "WEB-AUTOINDEX",
                        module_id: "web-config-audit",
                        title: "Directory listing (autoindex) enabled",
                        description:
                            "Directory listings can accidentally expose internal or backup files.",
                        severity: Severity::Medium,
                        confidence: Confidence::Confirmed,
                        file_path: &file.rel_path,
                        line: line_no,
                        evidence: line.trim().into(),
                        cwe: &["CWE-548"],
                        cve_refs: &[],
                        frameworks: &["OWASP-A05"],
                        sigma_refs: &[],
                        remediation: "Disable directory listing with autoindex off;.",
                        fix_example: "autoindex off;",
                        references: &["https://cwe.mitre.org/data/definitions/548.html"],
                    },
                ));
                seq += 1;
            }
        }
    }

    findings
}
