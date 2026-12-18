# Sprint 2 DevSecOps Workflow Audit & EMS Adaptation Report

- **Repository:** `LoanTracker-SecurityAudit` (`main`)
- **Workflows Covered:** [`.github/workflows/security.yml`](../../.github/workflows/security.yml) and [`.github/workflows/cloud-security.yml`](../../.github/workflows/cloud-security.yml)
- **Strict Budget & Cloud Constraint:** **`₹0 / $0` additional AWS spending** (`terraform apply`/`destroy` prohibited; Prowler strictly read-only; no automatic container registry publishing)

---

## 1. Existing LoanTracker Pipeline Before Adaptation

LoanTracker already implemented and verified (`Run #17`, commit `0eb1ec1`, `5/5` jobs `success`):
- **`final-semgrep`:** `p/javascript`, `p/nodejs`, `p/react`, `p/jwt` + `semgrep-rules/` + `semgrep-rules-optional/` on `Final-app/backend` and `Final-app/frontend` with `SEMGREP_SEND_METRICS: "off"`.
- **`final-trufflehog`:** `trufflesecurity/trufflehog:3.100.1` built-in + `trufflehog-rules/custom-detector.yml` + `exclude-paths.txt` on `Final-app/`.
- **`final-zap`:** Ephemeral `mongo:7` service + `Final-app/backend` (`PORT=5001`, random ephemeral `JWT_SECRET`) + `ghcr.io/zaproxy/zaproxy:2.17.0` (`zap-baseline.py -t http://127.0.0.1:5001/api/health`).
- **`final-trivy`:** Multi-stage builds (`loan-tracker-backend:v1`, `loan-tracker-frontend:v1`), image vulnerability & secret scans, FS devDep scan, `/repo` config scan (Dockerfiles, Compose, `k8s/`).
- **`final-security-gate`:** Enforces `ci/expected.json` rules via `scripts/check_results.py` and `tests/test_check_results.py`.

---

## 2. Capabilities Evaluated from Reference EMS Workflows

| EMS Reference Feature | Decision for LoanTracker | Adaptation Details |
|---|---|---|
| **Docker Compose Config Validation** (`security.yml`) | **Adapted & Added** | Added `docker compose -f compose.yaml config --quiet` in `final-trivy` (verified working even without secret files on CI checkout). |
| **CycloneDX SBOM Generation** (`security.yml`) | **Adapted & Added** | Added pinned `aquasec/trivy:0.77.0 image --format cyclonedx` for `loan-tracker-backend:v1` & `loan-tracker-frontend:v1` (`131` & `72` components), uploaded as `final-sbom-reports`. |
| **Checkov Terraform & K8s Scanning** (`security.yml`) | **Adapted & Added** | Added `final-checkov` job using pinned `bridgecrew/checkov:3.4.15` over `terraform/` (`checkov-terraform.json`) and `k8s/` (`checkov-k8s.json`, skipping `k8s/secrets.yaml`), gated strictly in `scripts/check_results.py` against documented `$0` & local-image allowlists. |
| **Offline Terraform Validation** | **Newly Added** | Added `final-terraform` (`hashicorp/setup-terraform@v3`, `1.17.3`) running `fmt -check -recursive`, `init -backend=false`, `validate -json` (`$0`, zero AWS mutations). |
| **Consolidated Evidence Bundle** (`aggregate-reports`) | **Adapted & Integrated** | Updated `final-security-gate` to download all `8` artifact sets (including `final-prowler-reports`), run `scripts/check_results.py`, enforce all `7` upstream jobs (`final-semgrep`, `final-trufflehog`, `final-zap`, `final-trivy`, `final-terraform`, `final-checkov`, `prowler-cloud-security`), and upload consolidated `final-security-evidence`. |
| **Auto Registry Publish** (`publish` to `ghcr.io`) | **Excluded** | Explicitly omitted per Sprint 2 `₹0` / no automatic container publishing rule. |
| **Prowler in Main Pipeline** (`prowler-cloud-security`) | **Integrated into `security.yml`** | Added `prowler-cloud-security` job (`permissions: id-token: write`, `ap-south-1`, `prowlercloud/prowler@sha256:2c9025d2...` `5.56.0`, redacted CI logs, CSV/HTML/OCSF upload as `final-prowler-reports`), gated strictly in `final-security-gate` so unconfigured OIDC fails/reports `BLOCKED` instead of green. |
| **Standalone Manual Cloud Scan** (`cloud-security.yml`) | **Retained (`workflow_dispatch` only)** | Retained strictly on `workflow_dispatch` (no `push` or `pull_request` triggers) so there are zero duplicate Prowler runs on commits while preserving an independent fast manual cloud-only scan option (`prowler-cloud-report`). |
| **EMS Paths, Ports, Semgrep `auto` & Secrets** | **Removed / Replaced** | Rejected `ems-*` names, `backend/`/`frontend/`, `:8080/api/health`, `--config auto` (incompatible with `SEMGREP_SEND_METRICS: off`), and `:latest` floating tags. |

---

## 3. Local & Live Validation Results

| Check / Tool | Scope | Result | Status |
|---|---|---|---|
| **Workflow & Manifest YAML** | `.github/workflows/*.yml`, `k8s/*.yaml`, `ci/expected.json` | All `2` workflows + `10` K8s manifests + `expected.json` valid; `0` missing paths | **PASS** |
| **CI Gate Unit Tests** | `python -B -m unittest discover -s tests -v` | `16` tests (`11` original + `2` Checkov Terraform/K8s + `3` Prowler gate tests) | **PASS** |
| **End-to-End CI Gate Sim** | `scripts/check_results.py` on live Checkov, Trivy, SBOM, TruffleHog, Semgrep, ZAP | Backend `C:0 H:0`, Frontend `C:0 H:0`, FS `M:2`, Config `C:0 H:0 M:1 L:1`, Checkov TF `134/5`, K8s `178/4` | **PASS (`exit 0`)** |
| **Terraform Offline Checks** | `terraform/` (`fmt`, `validate`, read-only `plan`) | `fmt` exit `0`, `validate` valid (`0` errors), `plan: 45 to add, 0 to change, 0 to destroy` | **PASS** |
| **Read-Only Prowler Docker** | `prowler-audit` SSO (`ap-south-1`, `--services accessanalyzer`) | Executed `5.56.0` cleanly via temp SSO env vars (`exit 3`, `1` Low `accessanalyzer_enabled` `FAIL`, `$0` changes) | **PASS** |
| **Kubernetes Stack & E2E** | `docker-desktop` (`v1.36.4`, `loantracker` namespace) | `backend` `1/1 Running`, `frontend` `1/1 Running`, all `12` HTTP SPA/Health/Auth/CRUD/IDOR checks passed | **PASS** |
| **GitHub Actions Remote (`security.yml`)** | Unified `8`-job `.github/workflows/security.yml` (includes `prowler-cloud-security` & updated `final-security-gate`) | Pre-Prowler **Run #20 (`50241172548`, commit `76e0f63`): `7/7` jobs `success`**; updated `8`-job workflow validated locally (awaiting push & AWS OIDC `AWS_ROLE_ARN`) | **PENDING OIDC / PUSH** |
| **GitHub Actions Remote (`cloud-security.yml`)** | `.github/workflows/cloud-security.yml` (`workflow_dispatch` only, OIDC, `ap-south-1`, `secrets.AWS_ROLE_ARN \|\| vars.AWS_ROLE_ARN`, CSV/HTML/OCSF verify) | Registered on GitHub (`id=458875040`, state `active`); verified AWS IAM has `0` OIDC providers & `0` GitHub IAM roles via `prowler-audit`, so live remote run is **BLOCKED** pending manual OIDC setup | **BLOCKED (AWS OIDC Provider & Role Missing)** |

---

## 4. GitHub Actions Configuration Prerequisites (`security.yml` & `cloud-security.yml`)

See the complete step-by-step setup guide and least-privilege trust policy in [github-oidc-setup.md](../prowler/A5/github-oidc-setup.md):
1. Create AWS IAM OIDC Identity Provider for `https://token.actions.githubusercontent.com` (`Audience: sts.amazonaws.com`).
2. Create a read-only IAM Role (`SecurityAudit` + `ViewOnlyAccess`) restricted to `repo:ibrahimarshath/LoanTracker-SecurityAudit:ref:refs/heads/main`, `repo:ibrahimarshath/LoanTracker-SecurityAudit:pull_request`, and `repo:ibrahimarshath/LoanTracker-SecurityAudit:environment:cloud-security`.
3. Add `AWS_ROLE_ARN` at the **Repository** level under **GitHub Repository Settings → Secrets and variables → Actions** (so both `security.yml` and `cloud-security.yml` inherit it).
4. Push changes to `main` (or trigger manually via **workflow_dispatch**) to run all `8` jobs in `security.yml` (uploading `final-prowler-reports`), or trigger **Actions → AWS Cloud Security Assessment (LoanTracker A5) → Run workflow** for a standalone cloud-only scan (`prowler-cloud-report`).
