# Loan Tracker Security Audit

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
