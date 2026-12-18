# Security Reports & Evidence Index (`reports/`)

Central index of all Sprint 1 and Sprint 2 security assessment outputs for **LoanTracker-SecurityAudit** (`Initial-app/` intentionally vulnerable baseline preserved separately from `Final-app/` remediated stack).

---

## Dedicated Assessment Reports (Markdown)

| Deliverable / Artefact | Tool / Scope | Report File |
|---|---|---|
| **Consolidated Executive Report (Sprint 1 + A1–A8 Final)** | End-to-End Architecture, A1–A7 Results, Workflow Audit, Kubernetes Hardening, Viva Demo Guide & Checklist | [final/FINAL_SPRINT2_SECURITY_REPORT.md](./final/FINAL_SPRINT2_SECURITY_REPORT.md), [final/FINAL_COMPLETION_CHECKLIST.md](./final/FINAL_COMPLETION_CHECKLIST.md), [final/SPRINT2_DEMO_GUIDE.md](./final/SPRINT2_DEMO_GUIDE.md), [final/SPRINT2_WORKFLOW_AUDIT.md](./final/SPRINT2_WORKFLOW_AUDIT.md) |
| **Prior Summary Report (Sprint 1 + A1–A7)** | Earlier Docker/Terraform Snapshot (`A1`–`A7` labels) | [Assessment_Report.md](./Assessment_Report.md) |
| **A2 – Container Vulnerability Assessment** | Trivy `0.77.0` (Images, FS dependencies, Secrets, Dockerfiles) | [trivy/vulnerability-assessment.md](./trivy/vulnerability-assessment.md) |
| **A3 – Terraform Validation Metadata** | Terraform `v1.17.3` (`hashicorp/aws v6.75.0`) offline validation | [terraform/validation.json](./terraform/validation.json), [terraform/version.txt](./terraform/version.txt) |
| **A4 – Infrastructure Security Assessment** | Checkov `3.4.15` against `terraform/` (Before & After) | [checkov/infrastructure-security-report.md](./checkov/infrastructure-security-report.md) |
| **A5 – AWS Cloud Security Posture Assessment** | Prowler `5.56.0` via IAM Identity Center `ProwlerAudit` (`ap-south-1`, `680` checks / `109` classified findings) + GitHub OIDC guide | [prowler/A5/remediation-plan.md](./prowler/A5/remediation-plan.md), [prowler/A5/prowler-findings-classification.md](./prowler/A5/prowler-findings-classification.md), [prowler/A5/github-oidc-setup.md](./prowler/A5/github-oidc-setup.md), [prowler/prowler-baseline-assessment.md](./prowler/prowler-baseline-assessment.md) |
| **A6 – Docker & Kubernetes Runtime Hardening** | Docker Compose runtime controls, secrets, network segmentation + local `docker-desktop` Kubernetes deployment & scans | [hardening/docker-hardening-assessment.md](./hardening/docker-hardening-assessment.md), [kubernetes/kubernetes-assessment.md](./kubernetes/kubernetes-assessment.md), [k8s/README.md](../k8s/README.md) |

---

## Raw Evidence Directory Layout (`before/` vs. `after/`)

| Subdirectory | Before Evidence (`reports/before/...`) | After Evidence (`reports/after/...`) |
|---|---|---|
| **SAST (`semgrep-*`)** | `reports/before/semgrep-builtin/`, `reports/before/semgrep-custom/` | `reports/after/semgrep-builtin/`, `reports/after/semgrep-custom/` |
| **Secrets (`trufflehog-*`)** | `reports/before/trufflehog-builtin/`, `reports/before/trufflehog-custom/` | `reports/after/trufflehog-builtin/`, `reports/after/trufflehog-custom/` |
| **DAST (`zap/`)** | `reports/before/zap/` | `reports/after/zap/` |
| **Containers (`trivy/`)** | `reports/before/trivy/` (also summarized under `reports/trivy/`) | `reports/after/trivy/` (also summarized under `reports/trivy/`) |
| **IaC (`checkov/`)** | `reports/before/checkov/` | `reports/after/checkov/` |
| **Cloud CSPM (`prowler/`)** | `reports/before/prowler/` | `reports/after/prowler/` |
| **Runtime Hardening (`hardening/`)** | `reports/before/hardening/` | `reports/after/hardening/` |
