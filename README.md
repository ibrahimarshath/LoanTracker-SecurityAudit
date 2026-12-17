# Loan Tracker Security Audit

[![MERN DevSecOps Security Pipeline](https://github.com/ibrahimarshath/LoanTracker-SecurityAudit/actions/workflows/security.yml/badge.svg)](https://github.com/ibrahimarshath/LoanTracker-SecurityAudit/actions/workflows/security.yml)

Two versions of the same MERN loan application:

- **Initial-app** - baseline with planted weaknesses (ports 5000 / 5173)
- **Final-app** - remediated version (ports 5001 / 5174)

Both read their MongoDB settings from `backend/.env` (already included, same Atlas cluster, separate database names).
**Never commit `.env` to GitHub.** It is listed in `.gitignore`.

## 1. Local Development (Host Node & Vite Processes)

Run `Initial-app` (vulnerable baseline: backend `5000`, frontend `5173`) or `Final-app` (remediated: backend `5001`, frontend `5174`) directly on your machine without containers.

### Local Environment Setup
- `Initial-app/backend/.env` and `Final-app/backend/.env` hold local MongoDB Atlas connection strings, `PORT`, `JWT_SECRET`, and `DB_NAME` (`loan_tracker` vs. `loan_tracker_final`).
- **Never commit `.env` files to GitHub.** `.env` and `.env.*` are excluded in `.gitignore`.

### Install & Start Local Development Servers
```bash
npm run install:all
```

Use separate terminals for the pair you are running or scanning:
```bash
npm run initial:backend     # http://localhost:5000
npm run initial:frontend    # http://localhost:5173
npm run final:backend       # http://localhost:5001
npm run final:serve         # http://localhost:5174 (Vite production build for ZAP)
```
`npm run final:frontend` starts the Final frontend in Vite hot-reload development mode instead of production preview.
Local health checks: `http://localhost:5000/api/health` and `http://localhost:5001/api/health`.

---

## 2. Planted weaknesses in Initial-app (for the scans)

| Tool | Expected findings in Initial-app | Source |
|---|---|---|
| Semgrep, no custom rules (`--config auto`) | 2 (hardcoded JWT secret on `jwt.sign` and `jwt.verify`) | `backend/middleware/auth.js` |
| Semgrep, custom rules | 2 (`create(req.body)`, stack trace in error response) | `routes/loans.js`, `middleware/errorHandler.js` |
| OWASP ZAP | missing CSP, anti-clickjacking, HSTS, X-Content-Type-Options, plus informational alerts | frontend on 5173 |
| TruffleHog, built-in detectors | 2 (GitHub token, MongoDB connection string) | `deploy/deploy-notes.txt` |
| TruffleHog, custom detectors | 2 (`FAKE_CLASSROOM_SECRET`, `LOANAPP_TOKEN_...`) | `backend/middleware/auth.js`, `deploy/internal-services.txt` |

All planted secrets are synthetic. The IDOR bug (get/update/delete by id) also exists in Initial-app; demonstrate it manually with two users.
Its optional Semgrep rule is in `semgrep-rules-optional/` so it is not part of the 2 custom findings.

Final-app should give **0** findings in every scan above.

## 3. Scan commands (run from this folder)

### Semgrep - without custom rules
```bash
semgrep scan --config auto Initial-app/backend Initial-app/frontend
semgrep scan --config auto --json --output reports/before/semgrep-builtin/semgrep-builtin.json Initial-app/backend Initial-app/frontend

semgrep scan --config auto Final-app/backend Final-app/frontend
semgrep scan --config auto --json --output reports/after/semgrep-builtin/semgrep-builtin.json Final-app/backend Final-app/frontend
```

### Semgrep - with custom rules
```bash
semgrep scan --config semgrep-rules/ Initial-app/backend Initial-app/frontend
semgrep scan --config semgrep-rules/ --json --output reports/before/semgrep-custom/semgrep-custom.json Initial-app/backend Initial-app/frontend

semgrep scan --config semgrep-rules/ Final-app/backend Final-app/frontend
semgrep scan --config semgrep-rules/ --json --output reports/after/semgrep-custom/semgrep-custom.json Final-app/backend Final-app/frontend
```
Optional IDOR rule: `semgrep scan --config semgrep-rules-optional/ Initial-app/backend`

### TruffleHog - built-in detectors
Scan each app folder separately (a git scan covers the whole repository history, so use filesystem scans):
```bash
trufflehog filesystem Initial-app --no-verification --exclude-paths trufflehog-rules/exclude-paths.txt
trufflehog filesystem Initial-app --no-verification --json --exclude-paths trufflehog-rules/exclude-paths.txt > reports/before/trufflehog-builtin/trufflehog-builtin.json

trufflehog filesystem Final-app --no-verification --exclude-paths trufflehog-rules/exclude-paths.txt
trufflehog filesystem Final-app --no-verification --json --exclude-paths trufflehog-rules/exclude-paths.txt > reports/after/trufflehog-builtin/trufflehog-builtin.json
```

### TruffleHog - with custom detectors
This run also includes the built-in detectors, so it should show the 2 built-in findings plus the 2 custom ones (named `CustomRegex`).
```bash
trufflehog filesystem Initial-app --no-verification --config trufflehog-rules/custom-detector.yml --exclude-paths trufflehog-rules/exclude-paths.txt
trufflehog filesystem Initial-app --no-verification --json --config trufflehog-rules/custom-detector.yml --exclude-paths trufflehog-rules/exclude-paths.txt > reports/before/trufflehog-custom/trufflehog-custom.json

trufflehog filesystem Final-app --no-verification --config trufflehog-rules/custom-detector.yml --exclude-paths trufflehog-rules/exclude-paths.txt
trufflehog filesystem Final-app --no-verification --json --config trufflehog-rules/custom-detector.yml --exclude-paths trufflehog-rules/exclude-paths.txt > reports/after/trufflehog-custom/trufflehog-custom.json
```
`exclude-paths.txt` skips `.env` (your real Atlas credentials), `node_modules`, lock files and build output.

### OWASP ZAP
1. Start the app to scan (Initial: `initial:backend` + `initial:frontend`; Final: `final:backend` + `final:serve`).
2. In ZAP use Manual Explore on `http://localhost:5173` (Initial) or `http://localhost:5174` (Final).
3. Register, log in, add / edit / delete a loan, log out. Then run an Active Scan on the frontend URL only.
4. Export the HTML report to `reports/before/zap/` (Initial) or `reports/after/zap/` (Final).

Scan only your own local apps with disposable test data.

## 4. Reports folder
```
reports/
├── before/   (Initial-app results)
│   ├── semgrep-builtin/  semgrep-custom/  zap/
│   └── trufflehog-builtin/  trufflehog-custom/
└── after/    (Final-app results, same layout)
```

## 5. GitHub Actions DevSecOps Security Pipeline (Final-app Only)

The repository includes an automated CI security pipeline in `.github/workflows/security.yml` using least-privilege permissions (`contents: read`). In GitHub Actions, **only `Final-app/` is scanned**; `Initial-app/` remains intact in the repository strictly for manual before-and-after baseline demonstrations.

### Pipeline Architecture
```text
Push to main / PR to main / workflow_dispatch
                     |
                     v
            GitHub Actions CI
                     |
                     v
          Final-app Security Scan
                     |
       +-------------+-------------+-------------+
       |             |             |             |
       v             v             v             v
    Semgrep      OWASP ZAP     TruffleHog      Trivy
   (SAST on     (DAST on      (Secrets on  (Images/FS/Config
  Final-app/)  127.0.0.1:5001) Final-app/)  on Final-app/)
       |             |             |             |
       +-------------+-------------+-------------+
                     |
                     v
          Download Scan Artifacts
                     |
                     v
          scripts/check_results.py
             vs ci/expected.json
                     |
              +------+------+
              |             |
              v             v
            PASS          FAIL
```

### Workflow Triggers & Execution
- **Push to `main`**: Runs automatically when commits are pushed to `main`.
- **Pull requests targeting `main`**: Validates proposed changes before merge.
- **Manual execution (`workflow_dispatch`)**: Open **Actions → MERN DevSecOps Security Pipeline → Run workflow** on GitHub.

### Security Tools in CI (`Final-app/` Only)
1. **Semgrep (SAST)** (`final-semgrep`):
   - Scans `Final-app/backend/` and `Final-app/frontend/` (excluding `node_modules`, `dist`, and `build`) with `SEMGREP_SEND_METRICS=off` using:
     - Registry rulesets: `--config p/javascript --config p/nodejs --config p/react --config p/jwt` → `semgrep-builtin.json`
     - Custom rules: `--config semgrep-rules/` → `semgrep-custom.json`
     - Optional IDOR rule (reported separately): `--config semgrep-rules-optional/` → `semgrep-optional-idor.json`
   - Passes `--error` so any finding or scanner failure fails the job while `if: always()` still uploads all generated reports.
2. **TruffleHog (Secret Detection)** (`final-trufflehog`):
   - Uses pinned official image `trufflesecurity/trufflehog:3.100.1` to run `filesystem` scans on `Final-app/` with `--no-verification`, `--results=unverified`, `--fail`, and `trufflehog-rules/exclude-paths.txt`:
     - Built-in detectors → `trufflehog-builtin.json`
     - Built-in + custom detectors (`trufflehog-rules/custom-detector.yml`) → `trufflehog-custom.json`
   - Writes JSON directly to files without printing secret values to logs.
3. **OWASP ZAP (DAST)** (`final-zap`):
   - Starts a temporary `mongo:7` service container (never MongoDB Atlas) and generates an ephemeral `JWT_SECRET` at runtime.
   - Installs `Final-app/backend` dependencies with `npm ci`, starts the API on port `5001`, waits for `http://127.0.0.1:5001/api/health`, and runs `ghcr.io/zaproxy/zaproxy:2.17.0` `zap-baseline.py` with `zap-rules/baseline.conf` to produce `zap-report.html` and `zap-report.json`.
4. **Trivy (Container, Dependency, Secret & Config Scan)** (`final-trivy`):
   - Builds `loan-tracker-backend:v1` and `loan-tracker-frontend:v1` and runs pinned `aquasec/trivy:0.77.0` across both images (`trivy-backend.json`, `trivy-frontend.json`), `Final-app/` lockfiles (`trivy-fs.json`), and Docker/Compose config (`trivy-config.json`).
   - Preserves complete JSON reports across all severities while enforcing a `0 CRITICAL` / `0 HIGH` / `0 Secrets` security gate.

### Final Security Gate (`final-security-gate`)
The `final-security-gate` job waits for all four scan jobs (`if: ${{ !cancelled() }}`), downloads their artifacts into `reports-ci/final/`, and runs:
```bash
python scripts/check_results.py --expected ci/expected.json --reports-dir reports-ci/final --summary-file "$GITHUB_STEP_SUMMARY"
```
Expected Final-app policy (`ci/expected.json`):
| Tool | Expected CI Result |
|---|---|
| Semgrep registry | `0` findings (`>= 1` file scanned, `0` scanner errors) |
| Semgrep custom | `0` findings |
| Semgrep optional IDOR | `0` findings |
| TruffleHog built-in | `0` findings |
| TruffleHog custom | `0` findings |
| OWASP ZAP | `0` High / `0` Medium / `0` Low alerts (`>= 1` scanned site) |
| Trivy backend & frontend images | `0` Critical / `0` High / `0` Secrets |
| Trivy `Final-app/` FS & config | `0` Critical / `0` High / `0` Secrets |

If any report is missing, invalid JSON, reports scanner errors, scans 0 files, or contains prohibited findings, `check_results.py` writes the failure details to the GitHub Actions Job Summary and exits non-zero.

### Downloading Reports from GitHub Actions
1. Open **GitHub Repository → Actions → MERN DevSecOps Security Pipeline → Latest workflow run**.
2. Scroll to **Artifacts** at the bottom of the run summary:
   - `final-semgrep-reports` (`semgrep-builtin.json`, `semgrep-custom.json`, `semgrep-optional-idor.json`)
   - `final-trufflehog-reports` (`trufflehog-builtin.json`, `trufflehog-custom.json`)
   - `final-zap-reports` (`zap-report.html`, `zap-report.json`)
   - `final-trivy-reports` (`trivy-backend.json`, `trivy-frontend.json`, `trivy-fs.json`, `trivy-config.json`)
3. Download any archive to inspect the full JSON/HTML output. Existing manual before-and-after evidence in `reports/before/` and `reports/after/` remains untouched.

### Manual Initial-vs-Final Assessment vs. Automated Final-app CI
- **Manual assessment (`reports/before/` & `reports/after/`)**: Demonstrates the full before-and-after comparison across both `Initial-app/` (ports `5000`/`5173`) and `Final-app/` (ports `5001`/`5174`), including manual authenticated ZAP scans of the React frontend UI.
- **Automated GitHub Actions CI (`reports-ci/final/`)**: Acts as a regression security gate on `Final-app/` only so every push or PR to `main` is verified to remain free of vulnerabilities and secrets.

### Known Limitations
- **Limited DAST scope in CI**: `zap-baseline.py` targets `http://127.0.0.1:5001/api/health` using passive baseline scanning; it does not crawl authenticated loan CRUD endpoints or the React frontend UI (`5174`), so it complements—but does not replace—the manual authenticated ZAP scan saved under `reports/after/zap/`.
- **TruffleHog `--no-verification` and `Final-app/` filesystem scope**: TruffleHog flags unverified patterns without contacting external providers and scans only `Final-app/` (not full Git history, which intentionally retains `Initial-app/` synthetic baseline secrets).
- **HSTS on plain HTTP**: Localhost/CI HTTP targets (`http://127.0.0.1:5001`) do not enforce HSTS; HSTS requires TLS/HTTPS in production.
- **Branch protection**: Blocking PR merges on a failed `Final Security Gate` requires configuring GitHub branch protection or repository rulesets.

## 6. Hardened Docker Deployment (`Final-app` Only)

Use Docker Compose (`compose.yaml`) to run the production-built `Final-app` stack inside non-root, runtime-hardened containers (`read_only: true`, `cap_drop: ALL`, `no-new-privileges:true`, bounded `tmpfs`/CPU/memory/PIDs, segmented Docker networks, and Docker Compose secrets). `Initial-app/` stays uncontainerized as the vulnerable baseline. For complete troubleshooting and architecture notes, see [`DOCKER_SETUP.md`](DOCKER_SETUP.md).

### Docker Architecture
```text
Browser (http://localhost:5174)
        |
        v  (127.0.0.1:5174 -> 8080, loantracker-securityaudit_frontend-net)
+--------------------------------------------------+
| frontend (loan-tracker-frontend:v1)              |
| - nginxinc/nginx-unprivileged:alpine (UID 101)   |
| - cap_drop: ALL, read_only, NoNewPrivs=1         |
| - Strict CSP & proxies /api/ -> http://backend:5001 |
+--------------------------------------------------+
        |  frontend-net (internal 5001/tcp only; not published on host)
        v
+--------------------------------------------------+
| backend (loan-tracker-backend:v1)                |
| - node:22-alpine (UID 1000 / node, prod deps)    |
| - cap_drop: ALL, read_only, NoNewPrivs=1         |
| - Reads /run/secrets/jwt_secret & mongo_uri      |
+--------------------------------------------------+
        |  loantracker-securityaudit_backend-net (egress)
        v
MongoDB Atlas (external managed database)
```

### Docker Environment & Runtime Secrets Setup
1. **Non-secret host settings (`.env`):** Copy `.env.example` to `.env` in the repository root (`PORT=5001`, `DB_NAME=loan_tracker_final`, `CLIENT_ORIGIN=http://localhost:5174`).
2. **Docker runtime secrets (`secrets/`):** Create two gitignored secret files next to `compose.yaml` (see [`secrets/README.md`](secrets/README.md)):
   - `secrets/jwt_secret.txt` → mounted at `/run/secrets/jwt_secret` inside `backend`
   - `secrets/mongo_uri.txt` → mounted at `/run/secrets/mongo_uri` inside `backend`
3. `.env`, `.env.*`, and `secrets/*.txt` are excluded from Git (`.gitignore`) and Docker build contexts (`.dockerignore`), so credentials never enter image layers or `docker inspect` container env metadata. `Final-app/backend/config/secrets.js` falls back cleanly to `process.env` only when running locally or in CI without Docker secrets.

### Build, Start, Health Checks, and Stop Commands
```bash
# Validate Compose configuration and build loan-tracker-backend:v1 & loan-tracker-frontend:v1
docker compose config
docker compose build

# Start stack in background (frontend waits until backend passes its healthcheck)
docker compose up -d

# Inspect container health, ports, and logs
docker compose ps -a
docker compose logs -f

# Stop and remove containers and Compose-created networks
docker compose down
```
After source or Nginx changes, rebuild and recreate containers cleanly with `docker compose up -d --build`.

### Container Access URLs & Troubleshooting
- **Frontend (Nginx) & Proxied API Health:** `http://localhost:5174` and `http://localhost:5174/api/health` (`{"status":"ok"}`). Port `5001` is exposed only on the internal Docker network.
- **Database connectivity errors:** Verify `secrets/mongo_uri.txt` contains a valid Atlas URI and allow your current public IP in MongoDB Atlas Network Access.

## 7. Trivy Container & Dependency Assessment (A2)

Trivy (`aquasec/trivy:0.77.0`) assesses `Final-app` Docker images (`loan-tracker-backend:v1`, `loan-tracker-frontend:v1`), dependency lockfiles, secrets, and Compose/Dockerfiles:
- **Results (`Before -> After`):** Backend image `79 -> 0` CVEs; Frontend image `104 -> 0` CVEs; Filesystem `43 -> 2 Medium` (`minimatch` in dev-only `nodemon`); Misconfigurations `3 -> 0`; Secrets `0 -> 0`.
- **Report Location:** [`reports/trivy/vulnerability-assessment.md`](reports/trivy/vulnerability-assessment.md) and `reports/{before,after}/trivy/`.

## 8. Terraform & Checkov IaC Security (A3 & A4)

The `terraform/` directory defines a non-deployed private-first AWS baseline in `ap-south-1`: VPC, public/private subnets, private EC2 host (`associate_public_ip_address = false`, zero SSH ingress, IMDSv2 + termination protection), `AmazonSSMManagedInstanceCore` + SSM Interface VPC Endpoints (`ssm`, `ssmmessages`, `ec2messages`), `$0` S3 Gateway Endpoint, optional NAT Gateway (`enable_nat_gateway = false` default), fail-closed HTTPS ingress (`app_trusted_cidr = null`), VPC Flow Logs, and private AES-256 versioned S3 bucket with `$0` lifecycle cleanup. **Never run `terraform apply` or `terraform destroy`.**
- **Checkov `3.4.15` Results (`Before -> After`):** `74 -> 111` passed checks, `15 -> 5` failed checks (`83.15% -> 95.69%` pass rate across `42` resources; all `9` baseline lab findings + `CKV2_AWS_6`/`61` resolved, with `5` cost-bearing checks documented honestly).
- **Read-Only Plan (`prowler-audit`):** `Plan: 39 to add, 0 to change, 0 to destroy` (`ap-south-1`).
- **Report Location:** [`reports/checkov/infrastructure-security-report.md`](reports/checkov/infrastructure-security-report.md), [`reports/terraform/prowler-remediation-mapping.md`](reports/terraform/prowler-remediation-mapping.md), and [`terraform/README.md`](terraform/README.md).

## 9. Prowler AWS Cloud Security Assessment (A5)

Prowler (`v5.56.0`) assessed account `966765••••03` (`ap-south-1`) using short-lived AWS IAM Identity Center SSO credentials (`prowler-audit` / `ProwlerAudit`, strictly read-only `ViewOnlyAccess` + `SecurityAudit`):
- **Scope & Results:** `201` checks executed across `iam`, `ec2`, `vpc`, `s3`, `cloudtrail`, `cloudwatch` (`34 PASS`, `38 FAIL`: `3 Critical`, `6 High`, `26 Medium`, `3 Low` in both baseline and verification runs; `ec2` passed `3/3`, zero unapproved AWS mutations or paid cloud resources created).
- **Report Location:** [`reports/prowler/prowler-assessment.md`](reports/prowler/prowler-assessment.md) and `reports/{before,after}/prowler/`.

## 10. Security Reports Hub (A1–A6)

- **Master Executive Report:** [`reports/Assessment_Report.md`](reports/Assessment_Report.md)
- **Full Evidence Index:** [`reports/README.md`](reports/README.md) (links every SAST, DAST, Secret, Trivy, Terraform, Checkov, Prowler, and Docker Hardening report).
