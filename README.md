# Loan Tracker Security Audit

[![MERN DevSecOps Security Pipeline](https://github.com/ibrahimarshath/LoanTracker-SecurityAudit/actions/workflows/security.yml/badge.svg)](https://github.com/ibrahimarshath/LoanTracker-SecurityAudit/actions/workflows/security.yml)

Two versions of the same MERN loan application:

- **Initial-app** - baseline with planted weaknesses (ports 5000 / 5173)
- **Final-app** - remediated version (ports 5001 / 5174)

Both read their MongoDB settings from `backend/.env` (already included, same Atlas cluster, separate database names).
**Never commit `.env` to GitHub.** It is listed in `.gitignore`.

## 1. Install and run (from this folder)

```bash
npm run install:all
```

Then use four terminals (or only the pair you need):

```bash
npm run initial:backend     # http://localhost:5000
npm run initial:frontend    # http://localhost:5173
npm run final:backend       # http://localhost:5001
npm run final:serve         # http://localhost:5174  (production build, use for ZAP)
```
`npm run final:frontend` runs the Final frontend in development mode instead.

Health checks: http://localhost:5000/api/health and http://localhost:5001/api/health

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

## 6. Docker Containerization (`Final-app` Only)

`Final-app` can be built and run as isolated, non-root containers using Docker Compose (`compose.yaml`). `Initial-app` is intentionally left uncontainerized as the vulnerable baseline.

### Docker Architecture
```text
Browser (http://localhost:5174)
        |
        v  (127.0.0.1:5174 -> 8080)
+-----------------------------------+
| frontend (nginxinc/nginx-         |
|           unprivileged:alpine)    |
| - Serves Vite production dist/    |
| - SPA fallback -> /index.html     |
| - Strict CSP & security headers   |
| - Proxies /api/ -> backend:5001   |
+-----------------------------------+
        |  Docker bridge network (loan-tracker-net)
        v  (internal port 5001 only)
+-----------------------------------+
| backend (node:22-alpine, user node)|
| - Express API + helmet + JWT      |
| - Rate limiting & ownership checks|
+-----------------------------------+
        |
        v  (MONGO_URI from root .env)
MongoDB Atlas (or configured MongoDB)
```

### Prerequisites
- Docker Engine / Docker Desktop with Docker Compose (`docker compose version`).
- A MongoDB Atlas connection string (or reachable MongoDB instance) and a strong random `JWT_SECRET` (at least 32 characters).

### Environment Setup
1. Copy the root `.env.example` to `.env`:
   ```bash
   cp .env.example .env
   ```
2. Edit `.env` with your real database connection string and a fresh random `JWT_SECRET`:
   ```env
   PORT=5001
   MONGO_URI=mongodb+srv://<username>:<password>@<cluster>.mongodb.net/?retryWrites=true&w=majority
   DB_NAME=loan_tracker_final
   JWT_SECRET=replace_with_a_long_random_secret_at_least_32_characters
   CLIENT_ORIGIN=http://localhost:5174
   ```
   `.env` is gitignored and excluded via `.dockerignore` so credentials are never baked into Docker images or committed to Git.

### Build, Start, Inspect, and Stop Commands
```bash
# Build images
docker compose build

# Start containers in the background (waits for backend healthcheck)
docker compose up -d

# Check container status and health
docker compose ps

# Follow container logs
docker compose logs -f

# Stop and remove containers and network
docker compose down
```

### Rebuilding After Code Changes
Whenever you modify `Final-app/backend/`, `Final-app/frontend/`, or `nginx.conf`, rebuild and recreate the containers:
```bash
docker compose up -d --build
```

### Application Access URLs
- **Frontend (Nginx)**: `http://localhost:5174` (routes `/register`, `/login`, `/`)
- **Backend Health (via Nginx reverse proxy)**: `http://localhost:5174/api/health`
- Backend port `5001` is intentionally `expose`d only on the internal `loan-tracker-net` Docker network and not published to the host.

### Troubleshooting
- **`MONGO_URI` / `JWT_SECRET` missing error on `docker compose up`**: Ensure a root `.env` file exists next to `compose.yaml` (copied from `.env.example`) with non-empty values.
- **`Database connection failed` in `docker compose logs backend`**: Verify your Atlas username/password, ensure your current outbound IP is allowed in MongoDB Atlas Network Access, and confirm `DB_NAME=loan_tracker_final` is set.
- **Port `5174` already in use**: Stop any local `vite` / `vite preview` dev process running on port `5174` before running `docker compose up -d`.
- **Frontend changes not showing**: Run `docker compose up -d --build` because the React bundle is compiled into the Nginx image at build time.

## 7. Trivy Container & Dependency Assessment (`Final-app` Only)

Trivy (`aquasec/trivy:0.77.0`) scans the `Final-app` Docker images (`loan-tracker-backend:v1`, `loan-tracker-frontend:v1`), dependency lockfiles (`package-lock.json`), embedded secrets, and container/Compose configurations (`Dockerfiles`, `compose.yaml`).

- **Reports location:** `security-reports/trivy/` (before/after JSON and text reports plus `vulnerability-assessment.md`).
- **Run locally via Docker Desktop** (using the reusable `trivy-cache` volume):
  ```bash
  docker volume create trivy-cache
  docker run --rm -v trivy-cache:/root/.cache/ -v /var/run/docker.sock:/var/run/docker.sock aquasec/trivy:0.77.0 image loan-tracker-backend:v1
  docker run --rm -v trivy-cache:/root/.cache/ -v /var/run/docker.sock:/var/run/docker.sock aquasec/trivy:0.77.0 image loan-tracker-frontend:v1
  docker run --rm -v trivy-cache:/root/.cache/ -v "$(pwd):/repo:ro" aquasec/trivy:0.77.0 fs --scanners vuln --include-dev-deps /repo/Final-app
  ```

## 8. Terraform AWS Infrastructure as Code (`terraform/`)

The `terraform/` directory defines the AWS baseline infrastructure for a future LoanTracker deployment (VPC, public and private subnets, Internet Gateway, route tables, least-privilege security group restricting SSH and HTTPS to trusted CIDRs, encrypted EC2 instance with IMDSv2 enforced, and private AES-256 encrypted, versioned S3 bucket).

- **Validate locally (no live AWS provisioning):**
  ```bash
  cd terraform
  terraform init
  terraform fmt -recursive
  terraform validate
  terraform plan
  ```
- **Scope boundary:** Terraform stops at validation and `terraform plan`. Never execute `terraform apply` or `terraform destroy` for this assessment.
