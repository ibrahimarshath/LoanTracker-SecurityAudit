# Artefact 2 (A2) – Container Vulnerability Assessment Report

*Cybersecurity Sprint 2 – Cloud-Native Security & Container Hardening | Atria University*

---

## 1. Student and Project Details

| Particulars | Details |
|---|---|
| **Student Name** | Ibrahim Arshath |
| **Student ID** | AU24UG-016 |
| **Project Name** | LoanTracker – Security Audit |
| **GitHub Repository URL** | https://github.com/ibrahimarshath/LoanTracker-SecurityAudit.git |
| **Assessment Date** | 2026-12-09 (Baseline and post-remediation scans executed `2026-12-09 UTC`) |
| **Security Tool** | Trivy (Aqua Security container, filesystem, secret, and configuration scanner) |
| **Trivy Version** | `0.77.0` (`aquasec/trivy:0.77.0`, Vulnerability DB v2 updated `2026-12-07 01:06:13 UTC`, cached in Docker volume `trivy-cache`) |

---

## 2. Docker Image Details

Only the remediated `Final-app` stack is containerized in `compose.yaml` (`Initial-app/` remains uncontainerized as the intentionally vulnerable baseline). Database persistence uses a managed MongoDB Atlas cluster rather than a containerized database image.

| Component | Image Name and Tag | Base Image |
|---|---|---|
| **Frontend** | `loan-tracker-frontend:v1` (`Before ID: sha256:2d93115458ef28119262862abf9c1b74d5f56542dd6c8d957ffec40d3271434f` / `After ID: sha256:8cf08c0bdf56973936bf9d191fd6928409ff3d02a0c8c52a03f72f34e54c2149`) | `nginxinc/nginx-unprivileged:alpine` (Alpine Linux 3.24 runtime; built via `node:22-alpine` multi-stage build) |
| **Backend** | `loan-tracker-backend:v1` (`Before ID: sha256:23de6dfc029813f76139c40f082f230ef32328b989c9383acca960581ff4943c` / `After ID: sha256:571662d7725a53895b3617d8ffd0550137072757c51387e463bf24cdf88d5d2b`) | `node:22-alpine` (Alpine Linux 3.25.0; hardened to multi-stage build in `Final-app/backend/Dockerfile`) |
| **Database (if containerized)** | Not Applicable (not containerized) | Managed MongoDB Atlas cluster configured via `MONGO_URI`; ephemeral `mongo:7` is used only for isolated CI DAST (ZAP) and local end-to-end testing. |

---

## 3. Vulnerability Assessment Summary

### Baseline Scan Results (Before Remediation)

Measured directly from `reports/before/trivy/frontend-before.json`, `reports/before/trivy/backend-before.json`, and `reports/before/trivy/filesystem-before.json`:

| Scanning Target | Critical | High | Medium | Low | Unknown | Total |
|---|---:|---:|---:|---:|---:|---:|
| **Frontend Image** (`loan-tracker-frontend:v1`) | 1 | 26 | 20 | 57 | 0 | **104** |
| **Backend Image** (`loan-tracker-backend:v1`) | 3 | 56 | 19 | 1 | 0 | **79** |
| **Database Image (if applicable)** | N/A | N/A | N/A | N/A | N/A | **N/A** |
| **Project Filesystem** (`Final-app/` lockfiles) | 2 | 24 | 16 | 1 | 0 | **43** |

- All **226** combined baseline vulnerability entries (`104` frontend image, `79` backend image, and `43` filesystem lockfile findings across `Final-app/backend/package-lock.json` [30: `2` Critical, `22` High, `6` Medium] and `Final-app/frontend/package-lock.json` [13: `2` High, `10` Medium, `1` Low]) had upstream fixes available.
- Baseline secret detection reported **0** secrets, and baseline misconfiguration scanning reported **3** failures (`1` High, `2` Low).

### Post-Remediation Comparison Summary (After Remediation)

Measured separately from `reports/after/trivy/` after Dockerfile hardening and safe dependency upgrades:

| Scanning Target (After Remediation) | Critical | High | Medium | Low | Unknown | Total |
|---|---:|---:|---:|---:|---:|---:|
| **Frontend Image** (`loan-tracker-frontend:v1`) | 0 | 0 | 0 | 0 | 0 | **0** |
| **Backend Image** (`loan-tracker-backend:v1`) | 0 | 0 | 0 | 0 | 0 | **0** |
| **Database Image (if applicable)** | N/A | N/A | N/A | N/A | N/A | **N/A** |
| **Project Filesystem** (`Final-app/` lockfiles) | 0 | 0 | 2 | 0 | 0 | **2** |

- Post-remediation secret detection remained **0**, and configuration failures dropped from **3** to **0**.
- The complete project filesystem is **not** vulnerability-free: `2` Medium findings remain in `Final-app/backend/package-lock.json` (devDependencies only; excluded from production images).

---

## 4. Major Vulnerability Findings

Five significant baseline findings prioritized by Critical and High severity from `backend-before.json`, `frontend-before.json`, and `filesystem-before.json`:

| Sl. No. | Component | Vulnerable Package | CVE ID | Severity | Installed Version | Fixed Version |
|---:|---|---|---|---|---|---|
| 1 | Backend Image (`Node.js` app dependency) | `mongodb` | `CVE-2026-126837` | Critical | `6.20.0` | `7.8.0` |
| 2 | Backend Image (Transitive via `bcrypt` / `node-pre-gyp`) | `tar` | `CVE-2026-59873` | Critical | `6.2.1` | `7.5.19` |
| 3 | Backend Image (Bundled `npm` CLI in `node:22-alpine`) | `cross-spawn` | `CVE-2026-137199` | Critical | `7.0.6` | `7.1.0, 6.0.7` |
| 4 | Frontend Image (`alpine 3.24.2` OS package) | `brotli-libs` | `CVE-2026-111497` | Critical | `1.2.0-r1` | `1.2.1-r0` |
| 5 | Project Filesystem (`Final-app/frontend/package-lock.json`) | `react-router` | `CVE-2026-139998` | High | `6.30.6` | `7.18.3, 8.3.1` |

Additional notable baseline findings in those same scans included:
- **Backend Image (`79` total)**: `CVE-2026-119179` (`High`) in `mongodb 6.20.0`, 25 additional `High`/`Medium` CVEs in `tar 6.2.1`, and 50 additional CVEs (`brace-expansion`, `pacote`, `sigstore`, `ip-address`, `tar 7.5.22`, `glob`, `minimatch`) inside `/usr/local/lib/node_modules/npm`.
- **Frontend Image (`104` total)**: Alpine 3.24.2 OS CVEs in `curl`/`libcurl 8.22.0-r0` (`CVE-2026-92392`), `libcrypto3`/`libssl3 3.5.9-r0` (`CVE-2026-107494`, `CVE-2026-124709`), `libexpat 2.9.0-r0`, `libxml2 2.13.9-r2`, `libxslt`, `musl`, `busybox`, and `zlib`.
- **Project Filesystem (`43` total)**: `vite 5.4.21` (`CVE-2026-112942`, `High`) and `esbuild 0.21.5` (`GHSA-67mh-4wv8-2f99`, `Medium`) in `Final-app/frontend/package-lock.json`.

---

## 5. Secret Detection and Misconfiguration Findings

- **Secret Detection (`secrets-before.json` & `secrets-after.json`)**: **No findings detected** (`0` secrets across `Final-app/` filesystem, `loan-tracker-backend:v1`, and `loan-tracker-frontend:v1` before and after remediation). Both `Final-app/backend/.dockerignore` and `Final-app/frontend/.dockerignore` exclude `.env` and `.env.*` from Docker build contexts, and local host `.env*` files are skipped in filesystem secret reports so live MongoDB Atlas credentials are never exposed.
- **Misconfiguration Detection (`misconfiguration-before.json` & `misconfiguration-after.json`)**: Baseline `trivy config` detected **3 failures** across both Dockerfiles and **0 failures** in `compose.yaml` or `nginx.conf`. All 3 Dockerfile failures were resolved in the post-remediation scan (**0 failures**).

| Sl. No. | Component/File | Finding | Type (Secret/Misconfiguration) | Severity |
|---:|---|---|---|---|
| 1 | `Final-app/` FS, `loan-tracker-backend:v1`, `loan-tracker-frontend:v1` | No findings detected (`0` secrets in built images and `Final-app/` source; `.env*` excluded via `.dockerignore` and skipped on host FS to protect Atlas credentials). | Secret | None (`0`) |
| 2 | `Final-app/frontend/Dockerfile` | `DS-0002`: Image user should not be `'root'` (upstream image uses UID `101`, but no explicit `USER` line was declared in the Dockerfile). | Misconfiguration | High |
| 3 | `Final-app/frontend/Dockerfile` | `DS-0026`: No `HEALTHCHECK` defined. | Misconfiguration | Low |
| 4 | `Final-app/backend/Dockerfile` | `DS-0026`: No `HEALTHCHECK` defined. | Misconfiguration | Low |

---

## 6. Recommended Remediation

| Sl. No. | Identified Security Issue | Recommended Solution |
|---:|---|---|
| 1 | Vulnerable `mongodb` (`6.20.0`) and transitive `tar` (`6.2.1` via `bcrypt` / `@mapbox/node-pre-gyp`) in backend image and lockfile | Upgrade `mongoose` (`^8.5.1` → `^9.13.3`, pulling `mongodb 7.9.1`) and `bcrypt` (`^5.1.1` → `^6.0.0`, removing `@mapbox/node-pre-gyp` and `tar`). |
| 2 | 51 CVEs in bundled `npm` CLI (`/usr/local/lib/node_modules/npm`) inside backend runtime image | Convert `Final-app/backend/Dockerfile` to a multi-stage build, remove unused `npm`/`npx`/`yarn` binaries from the runtime stage, and execute `CMD ["node", "server.js"]` directly as `USER node`. |
| 3 | 104 Alpine 3.24.2 OS package CVEs (`brotli-libs`, `curl`, `libcrypto3`, `libssl3`, `libexpat`, `libxml2`, `busybox`, `musl`, `zlib`) in frontend Nginx image | Run `apk upgrade --no-cache` during Docker image builds (switching `USER 0` → upgrade → `USER 101`) and rebuild images with `--no-cache`. |
| 4 | Dockerfile misconfigurations `DS-0002` (missing explicit `USER`) and `DS-0026` (missing `HEALTHCHECK`) | Add explicit `USER 101` in `Final-app/frontend/Dockerfile` and add `HEALTHCHECK` probes to both Dockerfiles (`:8080/` for frontend, `:5001/api/health` for backend). |
| 5 | Frontend lockfile CVEs (`react-router 6.30.6`, `vite 5.4.21`, `esbuild 0.21.5`) and development-dependency findings | Upgrade `react-router-dom` (`^7.18.7`), `vite` (`^7.3.7`), `@vitejs/plugin-react` (`^5.2.0`), and `nodemon` (`^3.1.14`), and install runtime container packages with `npm ci --omit=dev`. |

**Remaining Development-Dependency Findings (`filesystem-after.json`)**:
Upgrading packages reduced filesystem lockfile findings from `43` to `2` Medium findings, not `0`. Specifically, `reports/after/trivy/filesystem-after.json` still records **2 Medium** vulnerabilities (`CVE-2026-118764` and `CVE-2026-140006` in `minimatch 10.2.6`, fixed in `11.0.1` / `11.0.8`), pulled transitively by devDependency `nodemon@3.1.14` in `Final-app/backend/package-lock.json`. Because `Final-app/backend/Dockerfile` uses `npm ci --omit=dev`, `nodemon` and `minimatch` are excluded from the production `loan-tracker-backend:v1` container image.

---

## 7. Assessment Evidence

All raw JSON, text, and Markdown Trivy scan artefacts are archived in the repository:

| Evidence Category | Archived Report Files | Screenshot Attachment Status |
|---|---|---|
| **1. Docker images** | Image metadata (`ImageID`, tags, OS) in `reports/before/trivy/{backend,frontend}-before.json` and `reports/after/trivy/{backend,frontend}-after.json` | **Pending user capture** — attach screenshot of `docker images` showing `loan-tracker-backend:v1` and `loan-tracker-frontend:v1` |
| **2. Frontend image scan** | `reports/before/trivy/frontend-before.txt`, `reports/before/trivy/frontend-before.json`, `reports/after/trivy/frontend-after.txt`, `reports/after/trivy/frontend-after.json` | **Pending user capture** — attach screenshot of `trivy image loan-tracker-frontend:v1` |
| **3. Backend image scan** | `reports/before/trivy/backend-before.txt`, `reports/before/trivy/backend-before.json`, `reports/after/trivy/backend-after.txt`, `reports/after/trivy/backend-after.json` | **Pending user capture** — attach screenshot of `trivy image loan-tracker-backend:v1` |
| **4. Database image scan** | Not Applicable (MongoDB Atlas managed cloud database used; no DB container in `compose.yaml`) | **Not Applicable** |
| **5. Filesystem scan** | `reports/before/trivy/filesystem-before.json`, `reports/after/trivy/filesystem-after.json` | **Pending user capture** — attach screenshot of `trivy fs --scanners vuln --include-dev-deps Final-app` |
| **6. Secret & misconfiguration scan** | `reports/before/trivy/secrets-before.json`, `reports/after/trivy/secrets-after.json`, `reports/before/trivy/misconfiguration-before.json`, `reports/after/trivy/misconfiguration-after.json` | **Pending user capture** — attach screenshot of `trivy fs --scanners secret` and `trivy config` |
| **Supporting Tool & Summary Files** | `reports/trivy/trivy-version.txt`, `reports/trivy/vulnerability-assessment.md` | Verified against original JSON outputs |

---

## 8. Conclusion

- **Major baseline security findings**: Baseline Trivy scanning (`0.77.0`) uncovered **79** vulnerabilities (`3` Critical, `56` High, `19` Medium, `1` Low) in `loan-tracker-backend:v1`, **104** vulnerabilities (`1` Critical, `26` High, `20` Medium, `57` Low) in `loan-tracker-frontend:v1`, **43** lockfile vulnerabilities (`2` Critical, `24` High, `16` Medium, `1` Low) in `Final-app/`, and **3** Dockerfile configuration failures (`1` High `DS-0002`, `2` Low `DS-0026`), with **0** leaked secrets.
- **Security improvements performed**: Both Dockerfiles were hardened (`apk upgrade --no-cache`, explicit non-root `USER node` / `USER 101`, `HEALTHCHECK` instructions, multi-stage backend build removing runtime `npm` CLI packages, and direct `node server.js` execution), and npm dependencies were safely upgraded (`bcrypt ^6.0.0`, `mongoose ^9.13.3` / `mongodb 7.9.1`, `react-router-dom ^7.18.7`, `vite ^7.3.7`, `nodemon ^3.1.14`) with end-to-end authentication and Loan CRUD verified in Docker Compose.
- **Actual after-scan results**: Post-remediation Trivy scans verified **0** vulnerabilities in `loan-tracker-backend:v1`, **0** vulnerabilities in `loan-tracker-frontend:v1`, **0** secret findings, and **0** Dockerfile/Compose misconfigurations, while `Final-app/` filesystem lockfile findings dropped from **43** to **2** Medium findings.
- **Remaining limitations**: The repository filesystem is not vulnerability-free because `2` Medium findings (`CVE-2026-118764`, `CVE-2026-140006` in `minimatch 10.2.6` via `nodemon@3.1.14`) remain in `Final-app/backend/package-lock.json` (`devDependencies` only). Container images still require periodic `--no-cache` rebuilds for upstream Alpine/Node patches, `.env*` files must remain excluded from builds and committed reports, and visual terminal screenshots still need to be captured and attached if required by the final submission portal.
