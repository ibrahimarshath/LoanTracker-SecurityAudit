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

## 5. GitHub Actions DevSecOps Security Pipeline

The repository includes an automated CI security pipeline in `.github/workflows/security.yml` using least-privilege permissions (`contents: read`).

### Pipeline Architecture
```text
Push / PR to main / workflow_dispatch
                 |
                 v
        GitHub Actions CI
                 |
   +-------------+-------------+
   |             |             |
   v             v             v
Semgrep     TruffleHog     OWASP ZAP
(Initial &  (Initial &     (Initial:5000 &
 Final)      Final)         Final:5001)
   |             |             |
   +-------------+-------------+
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
- **Push to `main`**: Runs automatically on commits pushed to `main`.
- **Pull requests targeting `main`**: Validates proposed changes before merge.
- **Manual run (`workflow_dispatch`)**: Open **Actions → MERN DevSecOps Security Pipeline → Run workflow** on GitHub.

### Security Tools in CI
1. **Semgrep (SAST)** (`initial-semgrep`, `final-semgrep`):
   - Runs `semgrep scan --config auto`, `semgrep scan --config semgrep-rules/`, and `semgrep scan --config semgrep-rules-optional/` across backend and frontend code (excluding `node_modules`, `dist`, and `build`).
2. **TruffleHog (Secret Detection)** (`initial-trufflehog`, `final-trufflehog`):
   - Runs containerized `trufflesecurity/trufflehog:3.100` `filesystem` scans separately on `Initial-app/` and `Final-app/` using built-in detectors and `trufflehog-rules/custom-detector.yml`, with `trufflehog-rules/exclude-paths.txt`.
   - Uses `--no-verification` and writes JSON reports directly to files without printing detected values to logs.
3. **OWASP ZAP (DAST)** (`initial-zap`, `final-zap`):
   - Starts an isolated `mongo:7` service container (never MongoDB Atlas) and an ephemeral random `JWT_SECRET`.
   - Installs backend dependencies via `npm ci`, starts `Initial-app/backend` on port `5000` and `Final-app/backend` on port `5001`, waits for `/api/health`, and runs `ghcr.io/zaproxy/zaproxy:2.17.0` `zap-baseline.py` with `zap-rules/baseline.conf`.

### Expected Baseline vs. Remediated Results (`ci/expected.json`)
| Security tool | Initial-app (expected) | Final-app (policy) |
|---|---|---|
| Semgrep registry (`--config auto`) | `2` (`hardcoded-jwt-secret`) | `0` |
| Semgrep custom (`semgrep-rules/`) | `2` (`stack-trace-in-error-response`, `direct-request-body-in-create`) | `0` |
| Semgrep optional IDOR (`semgrep-rules-optional/`) | `3` (`record-lookup-by-id-without-owner-check`) | `0` |
| TruffleHog built-in | `2` (`Github`, `MongoDB`) | `0` |
| TruffleHog built-in + custom | `4` (2 built-in + 2 `CustomRegex`) | `0` |
| OWASP ZAP baseline (`/api/health`) | `>= 1` non-info finding | `0` High / Medium / Low |

### Final Security Gate (`final-security-gate`)
The `final-security-gate` job waits for all six scan jobs (`if: ${{ !cancelled() }}`), downloads every JSON artifact, and executes:
```bash
python scripts/check_results.py --expected ci/expected.json --reports-dir ci-reports --summary-file "$GITHUB_STEP_SUMMARY"
```
It writes a before-and-after markdown table to the GitHub Actions Job Summary and fails (non-zero exit) if any expected `Initial-app` vulnerability disappears, any prohibited `Final-app` finding appears, any upstream job fails, or any report is missing/malformed.

### Downloading Reports from GitHub Actions
1. Open **GitHub Repository → Actions → MERN DevSecOps Security Pipeline → Latest run**.
2. Scroll to **Artifacts** at the bottom of the run summary:
   - `initial-semgrep-reports` / `final-semgrep-reports`
   - `initial-trufflehog-reports` / `final-trufflehog-reports`
   - `initial-zap-reports` / `final-zap-reports`
3. Download each ZIP archive to inspect the JSON and HTML reports.

### Known Limitations
- **Limited DAST scope in CI**: `zap-baseline.py` targets `/api/health` (`127.0.0.1:5000` and `127.0.0.1:5001`) using passive baseline scanning; it does not crawl authenticated loan CRUD endpoints or the React frontend UI. Full manual/active frontend ZAP reports remain preserved in `reports/before/zap/` and `reports/after/zap/`.
- **ZAP `-I` flag behavior**: `zap-baseline.py` uses `-I` so warning-level rules still produce complete JSON/HTML reports; enforcement is performed explicitly by `scripts/check_results.py` against `ci/expected.json`.
- **TruffleHog `--no-verification` and filesystem scope**: TruffleHog does not verify secrets against live providers and scans `Initial-app/` and `Final-app/` filesystems separately (rather than full Git history, which retains `Initial-app` synthetic test artifacts).
- **HSTS on plain HTTP**: Localhost/CI HTTP targets (`http://127.0.0.1:...`) do not enforce HSTS; HSTS requires TLS/HTTPS in production.
- **Branch protection**: Blocking PR merges on failed security gates requires configuring GitHub branch protection / rulesets requiring the `Final Security Gate` status check.
