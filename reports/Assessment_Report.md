# LoanTracker Security Audit – Consolidated Assessment Report (Sprint 1 & Sprint 2: A1–A6)

*Cybersecurity Sprint 1 & Sprint 2 – Cloud-Native Security & Container Hardening | Atria University*

---

## 1. Student and Project Details

| Field | Details |
|---|---|
| **Student Name** | Ibrahim Arshath |
| **Student ID** | AU24UG-016 |
| **Project Name** | LoanTracker – Security Audit (`Initial-app/` vs. `Final-app/`) |
| **GitHub Repository URL** | https://github.com/ibrahimarshath/LoanTracker-SecurityAudit.git |
| **Target Stack** | MERN (React + Vite frontend, Node.js + Express backend, MongoDB Atlas, Nginx Reverse Proxy, Docker Compose) |
| **Last Updated** | `2026-12-17` |

---

## 2. Executive Summary Across All Security Stages

| Stage / Artefact | Tool & Version | Baseline (`Before`) | Verification (`After`) | Status & Primary Report |
|---|---|---|---|---|
| **Sprint 1 – SAST** | Semgrep (Registry + Custom + Optional IDOR) | `2` registry + `2` custom + `3` IDOR findings in `Initial-app/` | `0` findings across `Final-app/` | **PASS** ([README.md](../README.md)) |
| **Sprint 1 – Secrets** | TruffleHog `3.100.1` (Built-in + Custom regex) | `2` built-in + `2` custom synthetic findings in `Initial-app/` | `0` verified/unverified findings in `Final-app/` | **PASS** ([README.md](../README.md)) |
| **Sprint 1 – DAST** | OWASP ZAP `2.17.0` | Missing CSP, HSTS, anti-clickjacking, cookie flags & API headers | Remediated via `helmet`, `nginx.conf` CSP & `HttpOnly; Secure; SameSite=Strict` cookies | **PASS** ([after/zap/](./after/zap/)) |
| **A1 – CI/CD Security Pipeline** | GitHub Actions (`security.yml`) + `scripts/check_results.py` | Manual local scans only | Parallel `Final-app/` Semgrep, TruffleHog, ZAP & Trivy gated by `ci/expected.json` | **PASS** ([.github/workflows/security.yml](../.github/workflows/security.yml)) |
| **A2 – Container & Dependency Security** | Trivy `0.77.0` | Backend: `79` CVEs; Frontend: `104` CVEs; FS: `43` CVEs; Config: `3 FAIL` | Backend image: `0` CVEs; Frontend image: `0` CVEs; FS: `2 Medium` (devDeps); Config: `0 FAIL`; Secrets: `0` | **PASS (Images & Config)** ([trivy/vulnerability-assessment.md](./trivy/vulnerability-assessment.md)) |
| **A3 – Infrastructure as Code** | Terraform `v1.17.3` (`hashicorp/aws v6.75.0`) | No IaC baseline | Modular `ap-south-1` VPC, fail-closed SG/NACL, dynamic AL2023 EC2 + IMDSv2 + SSM + termination protection, scoped IAM, `$0` lifecycle S3 (`Plan: 33 to add`; zero live AWS provisioning) | **VALIDATED OFFLINE & PLANNED** ([terraform/validation.json](./terraform/validation.json)) |
| **A4 – IaC Policy Assessment** | Checkov `3.4.15` | `74` passed, `15` failed (`83.15%` pass rate across `28` resources) | `106` passed, `5` failed (`95.50%` pass rate across `37` resources; all `9` baseline + `CKV2_AWS_6`/`61` resolved) | **IMPROVED** ([checkov/infrastructure-security-report.md](./checkov/infrastructure-security-report.md)) |
| **A5 – Cloud Posture Assessment** | Prowler `5.56.0` (IAM Identity Center SSO `ProwlerAudit`, `ap-south-1`) | `201` checks (`34 PASS`, `38 FAIL`: `3C`, `6H`, `26M`, `3L`) | `201` checks (`34 PASS`, `38 FAIL`: `3C`, `6H`, `26M`, `3L`); read-only scope preserved without unapproved AWS mutations/charges | **VERIFIED (Read-Only Scope)** ([prowler/prowler-assessment.md](./prowler/prowler-assessment.md)) |
| **A6 – Docker Runtime Hardening** | Docker Engine `29.10.1` + Compose `secrets` | Writable rootfs, `CapBnd=00000000a80425fb`, `NoNewPrivs=0`, unbounded RAM/CPU/PIDs, env secrets, single bridge net | `read_only: true`, `cap_drop: ALL` (`CapBnd=0`), `no-new-privileges:true` (`NoNewPrivs=1`), bounded `tmpfs`/CPU/RAM/PIDs, `frontend-net`/`backend-net`, `/run/secrets/*` + live Atlas E2E CRUD passing | **PASS** ([hardening/docker-hardening-assessment.md](./hardening/docker-hardening-assessment.md)) |

---

## 3. Key Remaining Constraints & Transparent Limitations

1. **A2 DevDependency Findings (`2 Medium`):** `Final-app/backend/package-lock.json` retains `2` Medium findings in `minimatch` `10.2.6` pulled by `nodemon` (`devDependencies` only); `npm ci --omit=dev` prevents them from entering the production backend container.
2. **A3/A4 Live AWS Non-Deployment & Cost-Conscious Checkov Policies:** `terraform apply` was intentionally never executed. Five cost-bearing Checkov policies remain unsuppressed in `reports/after/checkov/` (`CKV_AWS_158`, `CKV_AWS_145`, `CKV_AWS_144`, `CKV_AWS_18`, `CKV2_AWS_62`).
3. **A5 Read-Only Identity & Cost Boundaries:** `ProwlerAudit` carries `ViewOnlyAccess` + `SecurityAudit` only; Console/Admin fixes (Root MFA, IAM Password Policy, CloudTrail + CloudWatch metric alarms) are documented cleanly for governed account-owner action.
4. **Live MongoDB Atlas Verification:** Hardened Docker containers connected live to MongoDB Atlas via `/run/secrets/mongo_uri` and passed all end-to-end registration, `HttpOnly` cookie login, Loan CRUD, and logout checks.
