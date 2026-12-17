# LoanTracker Security Audit – Consolidated Assessment Report (Sprint 1 & Sprint 2)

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

## 2. Executive Summary Across Security Stages

### Sprint 1 – Application SAST, DAST & Secret Assessment

| Stage | Tool & Version | Baseline (`Initial-app/`) | Verification (`Final-app/`) | Status & Evidence |
|---|---|---|---|---|
| **SAST** | Semgrep (Registry + Custom + Optional IDOR) | `2` registry + `2` custom + `3` IDOR findings | `0` findings across backend & frontend | **PASS** ([README.md](../README.md)) |
| **Secret Detection** | TruffleHog `3.100.1` (Built-in + Custom regex) | `2` built-in + `2` custom synthetic findings | `0` verified/unverified findings | **PASS** ([README.md](../README.md)) |
| **DAST** | OWASP ZAP `2.17.0` | Missing CSP, HSTS, anti-clickjacking, cookie flags & API headers | Remediated via `helmet`, `nginx.conf` CSP & `HttpOnly; Secure; SameSite=Strict` cookies | **PASS** ([after/zap/](./after/zap/)) |

### Sprint 2 – Cloud-Native Security & Container Hardening (`A1`–`A7`)

| Artefact | Scope / Tool | Baseline (`Before`) | Verification (`After`) | Status & Primary Report |
|---|---|---|---|---|
| **A1 – MERN Application Dockerization** | Docker Compose (`compose.yaml`, `Dockerfiles`, `nginx.conf`) | Uncontainerized host Node/Vite processes | `loan-tracker-backend:v1` (`288MB`) + `loan-tracker-frontend:v1` (`113MB`) built cleanly, healthy on `127.0.0.1:5174->8080` & internal `5001` | **COMPLETED** ([DOCKER_SETUP.md](../DOCKER_SETUP.md)) |
| **A2 – Trivy Vulnerability Assessment** | Trivy `0.77.0` (Images, FS dependencies, Secrets, Dockerfiles) | Backend: `79` CVEs; Frontend: `104` CVEs; FS: `43` CVEs; Config: `3 FAIL` | Backend image: `0` CVEs; Frontend image: `0` CVEs; FS: `2 Medium` (devDeps only); Config: `0 FAIL`; Secrets: `0` | **COMPLETED** ([trivy/vulnerability-assessment.md](./trivy/vulnerability-assessment.md)) |
| **A3 – Terraform Infrastructure as Code** | Terraform `v1.17.3` (`hashicorp/aws v6.75.0`) | No IaC baseline (`us-east-1` draft fixed to `ap-south-1`) | Private EC2 in `aws_subnet.private` (`associate_public_ip_address = false`, zero SSH ingress), SSM Interface Endpoints (`ssm`, `ssmmessages`, `ec2messages`), `$0` S3 Gateway Endpoint, optional NAT (`false` default), fail-closed HTTPS CIDR, `$0` S3 lifecycle (`Plan: 39 to add`; zero live deploy) | **COMPLETED (Validated & Planned; Apply Pending Approval)** ([terraform/README.md](../terraform/README.md)) |
| **A4 – Checkov Infrastructure Security Assessment** | Checkov `3.4.15` (`terraform/`) | `74` passed, `15` failed (`83.15%` pass rate across `28` resources) | `111` passed, `5` failed (`95.69%` pass rate across `42` resources; all `9` baseline lab findings + `CKV2_AWS_6`/`61` resolved) | **COMPLETED** ([checkov/infrastructure-security-report.md](./checkov/infrastructure-security-report.md)) |
| **A5 – Prowler Security Assessment** | Prowler `5.56.0` (IAM Identity Center SSO `ProwlerAudit`, `ap-south-1`) | `201` checks (`34 PASS`, `38 FAIL`: `3C`, `6H`, `26M`, `3L`) | Preserved from prior verification run (`34 PASS`, `38 FAIL`; read-only `ViewOnlyAccess` + `SecurityAudit` scope; excluded from current Sprint 2 A1–A4/A6 edit pass) | **EXISTING EVIDENCE PRESERVED (Excluded from Current Pass)** ([prowler/prowler-assessment.md](./prowler/prowler-assessment.md)) |
| **A6 – Docker and Container Hardening** | Docker Engine `29.10.1` + Compose `secrets` | Writable rootfs, `CapBnd=00000000a80425fb`, `NoNewPrivs=0`, unbounded RAM/CPU/PIDs, env secrets, single bridge net | `read_only: true`, `cap_drop: ALL` (`CapBnd=0`), `no-new-privileges:true` (`NoNewPrivs=1`), bounded `tmpfs`/CPU/RAM/PIDs, `frontend-net`/`backend-net`, `/run/secrets/*` + live Atlas E2E CRUD passing *(Kubernetes excluded)* | **COMPLETED (Docker Scope)** ([hardening/docker-hardening-assessment.md](./hardening/docker-hardening-assessment.md)) |
| **A7 – Automated Security Pipeline** | GitHub Actions ([security.yml](../.github/workflows/security.yml)), [check_results.py](../scripts/check_results.py), [expected.json](../ci/expected.json) | Manual local scans | Automated `Final-app/` Semgrep, TruffleHog, ZAP & Trivy workflow retained *(excluded from current Sprint 2 A1–A4/A6 verification pass)* | **EXISTING PIPELINE PRESERVED (Excluded from Current Pass)** |

---

## 3. Key Remaining Constraints & Prerequisites

1. **A2 DevDependency Findings (`2 Medium`):** `Final-app/backend/package-lock.json` retains `2` Medium findings in `minimatch` `10.2.6` (`CVE-2026-118764`, `CVE-2026-140006`) pulled by `nodemon` (`devDependencies` only); `npm ci --omit=dev` prevents them from entering the production backend container.
2. **A3/A4 Non-Deployment & Cost-Conscious Checkov Checks:** `terraform apply` was intentionally never executed. Five cost-bearing Checkov checks remain unsuppressed (`CKV_AWS_158`, `CKV_AWS_145`, `CKV_AWS_144`, `CKV_AWS_18`, `CKV2_AWS_62`), and live outbound MongoDB Atlas connectivity from private EC2 requires enabling `enable_nat_gateway = true` (and whitelisting the static NAT EIP in Atlas) or configuring an Atlas M10+ AWS PrivateLink endpoint.
3. **A6 Live MongoDB Atlas Verification:** Hardened Docker containers connected live to MongoDB Atlas via `/run/secrets/mongo_uri` and passed all end-to-end registration, `HttpOnly` cookie login, Loan CRUD, and logout checks.
