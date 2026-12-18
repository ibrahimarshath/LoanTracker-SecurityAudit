# LoanTracker Security Audit – Final Sprint 2 Consolidated Security Report (A1–A8)

*Cybersecurity Sprint 2 – Cloud-Native Security, IaC, Posture Assessment, Container & Kubernetes Hardening | Atria University*

> **Project Safety & Compliance Notice:** All infrastructure validation (`terraform fmt`, `validate`, `plan`) and AWS security posture scanning (`Prowler 5.56.0` via read-only IAM Identity Center `prowler-audit` SSO profile) maintained a strict **`₹0 / $0` additional AWS spending policy**. Neither `terraform apply` nor `terraform destroy` was executed, zero live AWS resources were modified, and `Initial-app/` baseline vulnerabilities and all historical `before/` evidence remain intact.

---

## 1. Project Overview

**LoanTracker-SecurityAudit** is a full-stack MERN (MongoDB Atlas, Express.js, React + Vite, Node.js) web application maintained in two parallel stages:
- `Initial-app/`: Intentionally vulnerable baseline application preserved unmodified for Sprint 1/2 baseline comparison.
- `Final-app/`: Security-remediated production application hardened across code, container build, container runtime, Kubernetes manifests, CI/CD security gates, AWS Infrastructure as Code, and cloud posture evaluation.

### Student & Metadata

| Field | Details |
|---|---|
| **Student Name** | Ibrahim Arshath |
| **Student ID** | AU24UG-016 |
| **Repository** | https://github.com/ibrahimarshath/LoanTracker-SecurityAudit.git (`main`) |
| **Backend Runtime** | Node.js + Express (`Final-app/backend`, internal TCP `5001`, health endpoint `/api/health`) |
| **Frontend Runtime** | React + Vite served by unprivileged Nginx (`Final-app/frontend`, container TCP `8080`, host `127.0.0.1:5174`) |
| **Database** | External MongoDB Atlas cluster (`mongoose` `^9.13.3` / `mongodb` driver `7.9.1`, TLS SRV lookup) |
| **Kubernetes Scope** | Local Docker Desktop Kubernetes / Minikube hardened manifests under `k8s/` (no AWS EKS) |
| **AWS Target Region** | `ap-south-1` (Mumbai), AZ `ap-south-1a`, AWS Account `966765••••03` (Org `o-x••••f9l6`) |

---

## 2. Sprint 1 to Sprint 2 Architecture Evolution

```mermaid
flowchart LR
    U["User Browser (127.0.0.1:5174)"] -->|HTTP| FE["Frontend Pod/Container\nloan-tracker-frontend:v1\nNginx Unprivileged :8080\nread_only + cap_drop ALL"]
    FE -->|"/api proxy over frontend-net / backend:5001"| BE["Backend Pod/Container\nloan-tracker-backend:v1\nExpress API :5001\nread_only + cap_drop ALL"]
    FE -.->|tmpfs / memory emptyDir| FT["/tmp, /var/cache/nginx, /var/run"]
    BE -.->|read-only /run/secrets| SEC["Docker / K8s Secrets\njwt_secret + mongo_uri"]
    BE -->|TLS 443 / 27017 over backend-net / Egress NetPol| ATLAS[("External MongoDB Atlas\n(DNS SRV + bcrypt + HttpOnly JWT)")]
```

1. **Sprint 1 (Application Hardening):** Eliminated SAST, secret, and DAST issues across `Final-app/` (`helmet`, strict CORS, input validation, `bcrypt` hashing, `HttpOnly; Secure; SameSite=Strict` cookies, Nginx security headers & CSP, and unit-tested `scripts/check_results.py` security gate).
2. **Sprint 2 (`A1`–`A8` Cloud-Native Security):**
   - `A1` & `A2`: Multi-stage Dockerization (`loan-tracker-backend:v1`, `loan-tracker-frontend:v1`) with `aquasec/trivy:0.77.0` remediation reducing container image CVEs to **0**.
   - `A3` & `A4`: Private-subnet AWS Terraform IaC (`ap-south-1`) with Systems Manager Session Manager, VPC Flow Logs, scoped S3 Gateway Endpoint, public/private NACLs, and `bridgecrew/checkov:3.4.15` hardening.
   - `A5`: Read-only Prowler `5.56.0` AWS cloud posture assessment (`680` checks executed, `109` evaluated findings classified transparently with `$0` AWS mutations).
   - `A6`: Docker Compose runtime hardening (`read_only`, `cap_drop: ALL`, `no-new-privileges`, `tmpfs`, segmented networks, `/run/secrets`) **plus** full Kubernetes hardening manifests (`k8s/`, restricted Pod Security Standard, UID `>10000`, `NetworkPolicy`, `ResourceQuota`/`LimitRange`).
   - `A7` & `A8`: Automated DevSecOps CI pipeline (`.github/workflows/security.yml`), gate enforcement tests (`tests/test_check_results.py`), executive documentation, and viva demonstration guide.

---

## 3. Application Security Baseline & Hardening (`Final-app`)

- **Authentication & Sessions:** Password hashing with `bcrypt` (`^6.0.0`), signed JWT delivered in `HttpOnly; Secure; SameSite=Strict` cookies (`Final-app/backend/middleware/auth.js`), avoiding client `localStorage` exposure.
- **Secret Loading (`Final-app/backend/config/secrets.js`):** `readSecret(secretName, envVarName)` reads `/run/secrets/jwt_secret` and `/run/secrets/mongo_uri` first (used by both Docker Compose `secrets:` and Kubernetes Secret mounts), falling back cleanly to environment variables for CI (`final-zap`) and local unit testing.
- **Database & DNS Resilience (`Final-app/backend/server.js`):** Defaults to host/VPC DNS (Route 53 Resolver `.2` inside AWS VPCs), applying `DNS_SERVERS` only when explicitly provided locally. Verified connected cleanly to MongoDB Atlas (`200 {"status":"ok"}` on `/api/health`).
- **Frontend Reverse Proxy (`Final-app/frontend/nginx.conf`):** Serves React SPA on unprivileged port `8080`, strips server header leakage (`server_tokens off`), enforces CSP/`X-Frame-Options`/`X-Content-Type-Options`, and proxies `/api` cleanly to `http://backend:5001` (matching both Docker Compose and Kubernetes ClusterIP service names).

---

## 4. A1 – Dockerization Architecture

- **Files:** Root `compose.yaml`, `Final-app/backend/Dockerfile`, `Final-app/backend/.dockerignore`, `Final-app/frontend/Dockerfile`, `Final-app/frontend/.dockerignore`, `Final-app/frontend/nginx.conf`, `DOCKER_SETUP.md`, `.env.example`, `secrets/README.md`.
- **Services & Ports:**
  - `backend` (`loan-tracker-backend:v1`): exposes internal port `5001` only (`expose: ["5001"]`, no host port binding), built via multi-stage Node `22-alpine` with `npm ci --omit=dev` and `npm`/`yarn` binaries stripped from runtime stage.
  - `frontend` (`loan-tracker-frontend:v1`): binds strictly to loopback `127.0.0.1:5174:8080`, waits for `backend` `service_healthy`, built via Vite build stage + `nginxinc/nginx-unprivileged:alpine` runtime stage (`USER 101`).
- **Network Topology:** Dual Compose networks (`frontend-net` connecting frontend ↔ backend; `backend-net` allowing backend TLS/SRV egress to MongoDB Atlas while isolating frontend from outbound internet/DB access).

---

## 5. A2 – Trivy Vulnerability Assessment

Verified with `aquasec/trivy:0.77.0` using persistent DB cache volume `trivy-cache` (`reports/trivy/vulnerability-assessment.md` and `reports/{before,after}/trivy/`):

| Target | Baseline (`Before`) | Post-Remediation (`After`) | Remaining Findings & Root Cause |
|---|---:|---:|---|
| **`loan-tracker-backend:v1`** | `79` (`3C, 56H, 19M, 1L`) | **`0`** | Fixed via multi-stage build, `apk upgrade`, `bcrypt` `6.0.0`, `mongoose` `9.13.3`, stripping bundled `npm` CLI |
| **`loan-tracker-frontend:v1`** | `104` (`1C, 26H, 20M, 57L`) | **`0`** | Fixed via `apk upgrade --no-cache` on `nginx-unprivileged:alpine` (`brotli`, `libcrypto3`, `curl`, `libxml2`, `expat`) |
| **`Final-app/` Filesystem** | `43` (`2C, 24H, 16M, 1L`) | **`2` Medium (`0C, 0H`)** | Remaining `2` Medium alerts (`minimatch` `10.2.6`) exist only inside `nodemon` (`devDependencies`) and are excluded from production runtime via `npm ci --omit=dev` |
| **Container Secrets** | `0` | **`0`** | `.env*` & `secrets/` excluded by `.dockerignore` and `.gitignore` |
| **`trivy config` (`A1/A6`)** | `3 FAIL` (`1H DS-0002`, `2L DS-0026`) | **`0 FAIL`** | Explicit `USER 101` + `HEALTHCHECK` added to both Dockerfiles |

---

## 6. A3 – Terraform AWS Infrastructure Architecture

Authored and locally validated under `terraform/` (`Terraform v1.17.3`, `hashicorp/aws v6.75.0`, read-only SSO profile `prowler-audit`, region `ap-south-1`):
- **VPC & Segmentation (`terraform/network.tf`):** Dedicated VPC (`10.0.0.0/16`) with DNS support/hostnames enabled, public and private subnets validated by HCL `cidrhost` containment and non-overlap `lifecycle { precondition }` guards, locked-down default SG (`aws_default_security_group.default`), dedicated `public_nacl` and `private_nacl` (zero SSH port `22`, zero RDP port `3389`, restricted ephemeral `32768–65535`).
- **Private Compute & SSM (`terraform/compute.tf`, `terraform/iam.tf`):** EC2 `app_server` placed in `aws_subnet.private` with `associate_public_ip_address = false`, IMDSv2 required (`http_tokens = "required"`), encrypted EBS `gp3` root volume (`encrypted = true`), API termination protection enabled, and least-privilege IAM instance profile (`AmazonSSMManagedInstanceCore` + bucket-scoped S3 actions).
- **VPC Endpoints & Cost Controls:** Zero-cost `$0` S3 Gateway Endpoint (`aws_vpc_endpoint.s3`) enforcing a dual least-privilege policy (bucket-scoped `AllowLoanTrackerBucketOnly` + read-only `AllowAwsRegionRepoSsmEcrRead` for AL2023/SSM/ECR S3 pulls without `*`); optional `enable_ssm_vpc_endpoints = true` (`ssm`, `ssmmessages`, `ec2messages`); optional `enable_nat_gateway = false` default for `$0` baseline; fail-closed `app_trusted_cidr = null`.
- **Plan & Deployment Status:** `terraform plan` validates cleanly (**`Plan: 45 to add, 0 to change, 0 to destroy`**). `terraform apply` intentionally **NOT run** (`$0` AWS spend).

---

## 7. A4 – Checkov Infrastructure Security Assessment

Verified using `bridgecrew/checkov:latest` (`Checkov 3.4.15`) against `/tf` (`reports/checkov/infrastructure-security-report.md` and `reports/network-security/network-tf-vpc-analysis.md`):

| Scan Target | Baseline (`Before`) | Post-Remediation (`After`) | Pass Rate Change |
|---|---:|---:|---|
| **`network.tf`** | `25 PASS / 5 FAIL` | **`73 PASS / 1 FAIL / 0 SKIP`** | Resolved all `5` network findings (`CKV2_AWS_12`, `CKV2_AWS_11`, `CKV_AWS_130`, `CKV_AWS_232`, `CKV_AWS_231`) |
| **Full `terraform/`** | `74 PASS / 15 FAIL` (`83.15%`) | **`134 PASS / 5 FAIL / 0 SKIP` (`96.40%`)** | All `9` A4 lab baseline findings + `CKV2_AWS_6`/`61` fixed |

**Remaining 5 Intentional Cost-Controlled Checkov Findings (Not Suppressed):**
1. `CKV_AWS_158` (`aws_cloudwatch_log_group.vpc_flow_logs` — CloudWatch Logs CMK KMS key ~$1/mo).
2. `CKV_AWS_145` (`aws_s3_bucket.documents` — SSE-KMS CMK instead of SSE-S3 AES-256 ~$1/mo).
3. `CKV_AWS_144` (`aws_s3_bucket.documents` — Cross-region S3 replication requires second-region bucket + storage charges).
4. `CKV_AWS_18` (`aws_s3_bucket.documents` — Separate access logging bucket/storage fees).
5. `CKV2_AWS_62` (`aws_s3_bucket.documents` — S3 Event Notifications require SNS/SQS/Lambda target).

---

## 8. A5 – Prowler AWS Security Posture Assessment

Executed non-destructively against AWS account `966765••••03` (`ap-south-1`, org `o-x••••f9l6`) using `prowlercloud/prowler:5.56.0` via read-only IAM Identity Center SSO (`prowler-audit`):
- **Observed Baseline (`reports/prowler/A5/before/prowler-output-<account-id>-20261217123321.csv`):** **`680` checks executed** → **`109` evaluated findings (`55 FAIL` [50.46%], `49 PASS` [44.95%], `5 MANUAL`)** across **`3 Critical, 12 High, 30 Medium, 10 Low`** failures.
- **Prior Improvement Verified in Baseline:** Virtual Root MFA (`iam_root_mfa_enabled`) is **`PASS`** with **`0` active root access keys** (`iam_no_root_access_key`).
- **Complete 109-Finding Classification (`reports/prowler/A5/prowler-findings-classification.md`):**
  - `13` **Remediable without additional AWS costs** (7 IAM password policy rules, `iam_support_role_created`, `iam_avoid_root_usage`, `accessanalyzer_enabled`, org AI opt-out & tag policies, empty `backup_vaults_exist` — frozen pending AWS write approval under `$0` rule).
  - `25` **Requires paid AWS services / hardware** (GuardDuty `2`, Security Hub `2`, AWS Config `2`, Inspector2 `1`, CloudTrail S3 storage `2`, CloudWatch Logs metric filters & alarms `15`, physical root hardware MFA `1`).
  - `8` **AWS-managed configuration** (`/managed/*` org roles & `AWSServiceRoleForSupport` — must not be deleted or stripped).
  - `9` **False positive or not applicable** (Delegated admin `4397••••4841` confirmed as own Identity Center delegated admin `1`; unused Bedrock `4` & SageMaker `3`; intentional single-region `ap-south-1` VPC `1`).
  - `5` **Requires further investigation** (`MANUAL` account contact/security questions `3` + KMS enclave PCR config `2`).
  - `49` **Remediated / Verified compliant** (`PASS` in baseline).
- **Important Honesty Statement:** Zero live AWS mutations were performed after the baseline scan so the `$0` AWS spend constraint and read-only audit boundary were strictly respected.

---

## 9. A6 – Docker Runtime Hardening

Verified against running Compose stack (`reports/after/hardening/` and `reports/hardening/docker-hardening-assessment.md`):
- Rootless execution (`user: "1000:1000"` backend, `"101:101"` frontend Nginx unprivileged).
- Immutable root filesystems (`read_only: true`) with narrow `noexec,nosuid` memory `tmpfs` mounts (`/tmp` 64m backend; `/tmp` 16m, `/var/cache/nginx` 32m, `/var/run` 4m frontend).
- Privilege lockdown (`cap_drop: [ALL]` → `CapBnd=0000000000000000`; `no-new-privileges:true` → `NoNewPrivs=1`).
- Resource bounds (`256m` / `0.5` CPU backend, `128m` / `0.25` CPU frontend, `pids_limit: 100`).
- Secret isolation via `/run/secrets/jwt_secret` and `/run/secrets/mongo_uri` (excluded from `Config.Env`).

---

## 10. A6 – Kubernetes Hardening Implementation

Implemented under `k8s/` for local Docker Desktop Kubernetes or Minikube (`$0` cost, no AWS EKS):
- **Manifests (`k8s/`):** `namespace.yaml` (`pod-security.kubernetes.io/enforce: restricted`), `configmap.yaml`, `secrets.example.yaml` (`k8s/secrets.yaml` gitignored), `backend-deployment.yaml`, `backend-service.yaml`, `frontend-deployment.yaml`, `frontend-service.yaml`, `network-policy.yaml`, `resource-limits.yaml`, `README.md`.
- **Pod & Container Security Controls:**
  - Restricted PSA namespace + `automountServiceAccountToken: false`.
  - Non-root UID/GID `>10000` (`10001:10001` backend, `10101:10101` frontend), `runAsNonRoot: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]`, `readOnlyRootFilesystem: true`, `seccompProfile.type: RuntimeDefault`.
  - Memory-backed `emptyDir` scratch volumes matching A6 Docker `tmpfs` + Secret volume mount `/run/secrets` (`0400`).
  - Liveness and readiness HTTP probes (`/api/health:5001`, `/:8080`), `ResourceQuota`, `LimitRange`, internal `ClusterIP` Services (`backend:5001`, `frontend:8080`), and `default-deny-all` + scoped `NetworkPolicy` isolation (blocking RFC1918/metadata `169.254.0.0/16` while allowing external MongoDB Atlas `27017`/`443` and DNS `53`).
- **Live Local Deployment (`docker-desktop` v1.36.4, `$0` cost) & Validation Results:**
  - **Cluster & Policy Controls Verified Live (`reports/kubernetes/kubernetes-assessment.md`):** Deployed all `9` manifest files in order into `loantracker` (`restricted` PSA), with `k8s/secrets.yaml` generated locally from gitignored `.env`/`secrets/` and ignored by `.gitignore` *(note: Kubernetes `Secret` objects are base64-encoded, not encrypted at rest in default local etcd)*.
  - **`frontend` & `backend` Pods and End-to-End Flow Verified Live (`COMPLETED`):** Both `backend-65cbff9486-c7wkg` (`1/1 Running`, logs: `MongoDB connected`, `Server running on http://localhost:5001`) and `frontend-5576c6ffb9-8mtj9` (`1/1 Running`) passed live health & probes on `docker-desktop`. Via `kubectl port-forward -n loantracker svc/frontend 5174:8080`, all `12` live E2E checks passed against MongoDB Atlas: `GET /` (`200` + CSP/`X-Frame-Options: DENY`), `GET /api/health` (`200 {"status": "ok"}`), unauth `/api/loans` (`401`), Register (`201`), Invalid login (`401`), Valid login (`200`, `HttpOnly; SameSite=Strict`), `POST /api/loans` (`201`), `GET /api/loans` (`200`), `PUT /api/loans/:id` (`200`), cross-user IDOR `GET`/`DELETE` by User B (`404`/`404`), owner `DELETE` (`200`), and `logout` (`200`). *(Note: earlier transient Atlas `SSL alert number 80` resolved once the Atlas IP / cluster allowed the active public IP.)*
  - **Static Security Scans (`reports/kubernetes/`):** All `10` YAML files valid (`yaml.safe_load_all`), `trivy fs --scanners secret` (`0` secrets), `trivy config` (`0 CRITICAL`, `0 HIGH`, `1 MEDIUM` false positive `KSV-01010` on ConfigMap key `PORT`, `1 LOW` `KSV-0039`), and `checkov -d /k8s --framework kubernetes` (`178 PASS / 4 FAIL` — `CKV_K8S_15` `IfNotPresent` & `CKV_K8S_43` local `:v1` tags justified for offline Docker Desktop builds).

---

## 11. A7 – CI/CD DevSecOps Pipeline Architecture

Defined in `.github/workflows/security.yml` (`permissions: contents: read`, triggers on `push: [main]`, `pull_request: [main]`, `workflow_dispatch`):

```mermaid
flowchart TD
    T["Push / PR to main / workflow_dispatch"] --> S["final-semgrep\np/javascript, nodejs, react, jwt\n+ semgrep-rules & optional IDOR"]
    T --> TH["final-trufflehog\ntrufflesecurity/trufflehog:3.100.1\nBuilt-in + custom-detector.yml"]
    T --> Z["final-zap\nmongo:7 + Final-app + zaproxy:2.17.0"]
    T --> TV["final-trivy\naquasec/trivy:0.77.0\nImages + FS + Config + SBOMs"]
    T --> TF["final-terraform\n1.17.3 fmt + offline validate"]
    T --> CK["final-checkov\nbridgecrew/checkov:3.4.15\nTerraform + Kubernetes"]
    T --> PR["prowler-cloud-security\nOIDC ap-south-1 + Prowler 5.56.0\nCSV, HTML, OCSF JSON"]
    S --> G["final-security-gate\nscripts/check_results.py + all 7 jobs\nFails closed if Prowler BLOCKED/SKIPPED"]
    TH --> G
    Z --> G
    TV --> G
    TF --> G
    CK --> G
    PR --> G
    G -->|All 7 PASS| P["Pipeline PASS + Evidence Upload"]
```

- **Important Gate Design & Unified Pipeline (`.github/workflows/security.yml` & `cloud-security.yml`):**
  - `.github/workflows/security.yml` executes all `7` scanners in parallel (`final-semgrep`, `final-trufflehog`, `final-zap`, `final-trivy` + CycloneDX SBOMs, `final-terraform`, `final-checkov`, and **`prowler-cloud-security`** with job-level `id-token: write`) feeding **`final-security-gate`**.
  - `prowler-cloud-security` authenticates via AWS OIDC (`secrets.AWS_ROLE_ARN || vars.AWS_ROLE_ARN`, region `ap-south-1`), redacts any AWS account IDs/ARNs/Org IDs from workflow logs, runs pinned `prowlercloud/prowler@sha256:2c9025d2...` (`5.56.0`), and uploads HTML/CSV/OCSF reports (`final-prowler-reports`). If `AWS_ROLE_ARN` is absent, it writes `BLOCKED` status and `final-security-gate` explicitly reports **BLOCKED** and fails closed (`exit 1`) rather than marking the pipeline green.
  - `.github/workflows/cloud-security.yml` is retained strictly on `workflow_dispatch` (no `push`/`pull_request` triggers) as an optional standalone manual cloud-only scan without duplicating CI executions ([SPRINT2_WORKFLOW_AUDIT.md](./SPRINT2_WORKFLOW_AUDIT.md), [github-oidc-setup.md](../prowler/A5/github-oidc-setup.md)).
  - `scripts/check_results.py` & `tests/test_check_results.py` (`16` tests covering Semgrep, TruffleHog, OWASP ZAP, Trivy, Checkov exceptions, and Prowler `BLOCKED`/`skipped`/`COMPLETED` states) enforce zero bypasses. Prior **Run #20 (`50241172548`, commit `76e0f63`)** passed all `7` non-Prowler jobs; the newly integrated `prowler-cloud-security` job & updated gate await manual push and AWS OIDC `AWS_ROLE_ARN` setup.

---

## 12. Remaining Risks, Tradeoffs, and Cost Constraints

1. **AWS `$0` Spend Freeze:** CloudTrail S3 log storage, CloudWatch alarms (`11–15`), GuardDuty, Security Hub, AWS Config, Inspector2, NAT Gateway (`enable_nat_gateway = false`), and KMS CMKs (`CKV_AWS_158`, `CKV_AWS_145`) were excluded intentionally to ensure zero AWS charges.
2. **Backend DevDependencies (`2 Medium`):** `minimatch@10.2.6` (`nodemon` devDependency) appears in lockfile scanning only; excluded from container image via `npm ci --omit=dev`.
3. **Kubernetes Secret At-Rest Limitation & Dynamic Atlas IPs:** Local K8s `Secret` objects are base64-encoded unless etcd encryption at rest is configured; whenever a local developer ISP public IP changes, Atlas Network Access must include the new IP (earlier `SSL alert 80` resolved once active IP matched).
4. **Live AWS Remediation Pending:** Because the local profile `prowler-audit` is strictly read-only (`SecurityAudit` + `ViewOnlyAccess`), zero live AWS IAM/Org/AccessAnalyzer writes were executed.
5. **Public Repository Metadata & Pager Cleanup Audit:** No live AWS keys, private keys, `.tfstate`, `.env`, `k8s/secrets.yaml`, or real Atlas connection strings are tracked in Git. The stray root `less` pager artifact committed in `3d8c145` has been deleted cleanly from the working tree (`.lesshst` added to `.gitignore`), and Markdown documentation redacts inline account/org/SAML identifiers (`966765••••03`, `o-x••••f9l6`, `4397••••4841`). Raw historical Prowler exports (`reports/*/prowler/`, `70` files) retain unredacted AWS metadata in public Git history; changing repo visibility to Private or rewriting Git history awaits explicit owner approval.

---

## 13. Complete Evidence Index

| Stage / Artefact | Primary Files & Directories |
|---|---|
| **App & Sprint 1 Evidence** | `Final-app/`, `semgrep-rules/`, `semgrep-rules-optional/`, `trufflehog-rules/`, `zap-rules/`, `reports/before/{semgrep-*,trufflehog-*,zap}/`, `reports/after/{semgrep-*,trufflehog-*,zap}/` |
| **A1 & A6 Docker** | `compose.yaml`, `DOCKER_SETUP.md`, `Final-app/*/Dockerfile`, `Final-app/backend/config/secrets.js`, `reports/before/hardening/`, `reports/after/hardening/`, `reports/hardening/docker-hardening-assessment.md` |
| **A2 Trivy** | `reports/trivy/vulnerability-assessment.md`, `reports/trivy/trivy-version.txt`, `reports/before/trivy/`, `reports/after/trivy/` |
| **A3 & A4 Terraform / Checkov** | `terraform/`, `terraform/README.md`, `reports/before/checkov/`, `reports/after/checkov/`, `reports/checkov/infrastructure-security-report.md`, `reports/network-security/network-tf-vpc-analysis.md` |
| **A5 Prowler** | `reports/prowler/A5/before/`, `reports/prowler/A5/remediation-plan.md`, `reports/prowler/A5/prowler-findings-classification.md` |
| **A6 Kubernetes** | `k8s/` (`namespace.yaml`, `configmap.yaml`, `secrets.example.yaml`, `*-deployment.yaml`, `*-service.yaml`, `network-policy.yaml`, `resource-limits.yaml`, `README.md`), `reports/kubernetes/` (`kubernetes-assessment.md`, `k8s-cluster-snapshot.txt`, `trivy-k8s-config.txt`, `trivy-k8s-secrets.txt`, `checkov-k8s.txt`, `yaml-validation.txt`) |
| **A7 CI/CD Pipeline** | `.github/workflows/security.yml`, `ci/expected.json`, `scripts/check_results.py`, `tests/test_check_results.py` |
| **A8 Final Deliverables** | `reports/final/FINAL_SPRINT2_SECURITY_REPORT.md`, `reports/final/FINAL_COMPLETION_CHECKLIST.md`, `reports/final/SPRINT2_DEMO_GUIDE.md`, `reports/final/SPRINT2_WORKFLOW_AUDIT.md` |

---

## 14. Step-by-Step Viva Demonstration Guide

### Step 1 – Live Hardened Docker App & E2E Flow (`A1` & `A6`)
```powershell
docker compose ps
Invoke-RestMethod http://127.0.0.1:5174/api/health
```
- Show browser on `http://127.0.0.1:5174`, inspect `HttpOnly` auth cookie in DevTools, create/update/delete a Loan record, and point out `read_only: true`, `cap_drop: ALL`, `NoNewPrivs: 1`, and `/run/secrets/*` via:
```powershell
docker compose exec backend id
docker compose exec backend ls -l /run/secrets
docker compose exec backend sh -c "cat /proc/1/status | grep -E 'NoNewPrivs|CapBnd'"
```

### Step 2 – Trivy Clean Container Verification (`A2`)
```powershell
docker run --rm -v trivy-cache:/root/.cache/ aquasec/trivy:0.77.0 image --severity CRITICAL,HIGH,MEDIUM,LOW loan-tracker-backend:v1
docker run --rm -v trivy-cache:/root/.cache/ aquasec/trivy:0.77.0 image --severity CRITICAL,HIGH,MEDIUM,LOW loan-tracker-frontend:v1
```
- Explain `79 -> 0` (backend) and `104 -> 0` (frontend), plus why `nodemon` `minimatch` stays out of production builds (`npm ci --omit=dev`).

### Step 3 – Terraform IaC & Checkov (`A3` & `A4`)
```powershell
terraform -chdir=terraform fmt -check -recursive
terraform -chdir=terraform validate
terraform -chdir=terraform plan
docker run --rm -v "${PWD}/terraform:/tf:ro" bridgecrew/checkov:latest -d /tf --framework terraform --compact --quiet
```
- Show private EC2 (no public IP, IMDSv2, encrypted EBS), 3 SSM endpoints, `$0` scoped S3 Gateway Endpoint, and explain why the 5 remaining Checkov checks (`CKV_AWS_158`, `145`, `144`, `18`, `CKV2_AWS_62`) were kept documented for `$0` cost discipline.

### Step 4 – Prowler Read-Only AWS Posture (`A5`)
- Open `reports/prowler/A5/before/prowler-output-<account-id>-20261217123321.html` and `reports/prowler/A5/prowler-findings-classification.md`.
- Walk through `680` checks executed / `109` evaluated (`55 FAIL`, `49 PASS`, `5 MANUAL`) and explain virtual Root MFA PASS, delegated admin `4397••••4841` false positive, AWS `/managed/` roles vs Terraform custom service roles, and paid vs `$0` findings.

### Step 5 – Kubernetes Hardening Controls (`A6`)
- Walk through `k8s/namespace.yaml`, `k8s/backend-deployment.yaml`, `k8s/network-policy.yaml`, and `k8s/README.md`:
```powershell
kubectl get pods,svc,networkpolicy,resourcequota,limitrange -n loantracker -o wide
kubectl port-forward -n loantracker svc/frontend 5174:8080
docker run --rm -v trivy-cache:/root/.cache/ -v "${PWD}/k8s:/k8s:ro" aquasec/trivy:0.77.0 config --severity CRITICAL,HIGH,MEDIUM,LOW /k8s
docker run --rm -v "${PWD}/k8s:/k8s:ro" bridgecrew/checkov:latest -d /k8s --framework kubernetes --skip-path /k8s/secrets.yaml --compact --quiet
```
- Note: Ensure current client public IP is active in **MongoDB Atlas → Network Access** (`kubectl rollout restart deployment/backend -n loantracker`) before live K8s API/CRUD browser demo.

### Step 6 – CI/CD Security Pipeline (`A7`)
```powershell
python -B -m unittest discover -s tests -v
```
- Open `.github/workflows/security.yml`, `ci/expected.json`, and `scripts/check_results.py`, highlighting how Semgrep, TruffleHog, OWASP ZAP, Trivy (including `/repo/k8s`), and the Python gate enforce zero-bypass builds.

---

## 15. Future Production Enhancements

1. Enable **TLS ingress termination** via Kubernetes Ingress Controller / AWS ALB with ACM certificates and HSTS.
2. Add **AWS PrivateLink** (MongoDB Atlas M10+) or provisioned NAT Gateway for private-subnet database egress without public IP exposure.
3. Promote container images to **digest-pinned private registry references** (e.g., ECR immutable tags) to satisfy `CKV_K8S_15` (`Always`) and `CKV_K8S_43`.
4. Provision approved AWS **CloudTrail S3 trail + IAM Password Policy + Access Analyzer** when transitioning out of `$0` student sandbox mode.

---

## 16. Sprint 2 Verification Snapshot Summary

- **Docker Compose Config & Containers:** `backend` (`healthy`), `frontend` (`healthy`, `127.0.0.1:5174->8080`).
- **Trivy Images:** Backend `0` CVEs, Frontend `0` CVEs; Config `/repo` gate (`CRITICAL,HIGH`): `0` failures.
- **Terraform:** `fmt`, `validate`, `plan` (`45` to add, `0` to change, `0` to destroy) with `$0` AWS spend.
- **Checkov:** `terraform/` (`134 PASS / 5 FAIL`); `k8s/` (`178 PASS / 4 FAIL`).
- **Prowler A5:** `680` checks / `109` evaluated findings fully classified (`55 FAIL`, `49 PASS`, `5 MANUAL`).
- **Kubernetes (`loantracker`):** Both `backend` & `frontend` **`1/1 Running`**; all `12` live E2E SPA/Health/Auth/CRUD/IDOR checks `PASS`.
- **GitHub Actions & Local CI Gate:** Remote `Run #20` (`50241172548`, `76e0f63`) passed `7/7` pre-Prowler jobs; updated `security.yml` now integrates `prowler-cloud-security` (`8` jobs total) with `16` passing CI gate unit tests (`cloud-security.yml` retained for manual-only dispatch).

---

## 17. Final Conclusion

LoanTracker-SecurityAudit completes Sprint 1 and Sprint 2 security engineering across application code, secrets management, container builds, runtime hardening, Kubernetes manifests, AWS Terraform IaC, Checkov policy checks, Prowler cloud posture analysis, and automated GitHub Actions DevSecOps gating—while strictly preserving historical baseline evidence, zero leaked credentials, working end-to-end MongoDB Atlas functionality, and a verified `$0` AWS spend posture.
