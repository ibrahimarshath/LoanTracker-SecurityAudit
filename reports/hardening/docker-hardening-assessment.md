# Artefact 6 (A6) – Docker Runtime Hardening Assessment Report

*Cybersecurity Sprint 2 – Cloud-Native Security & Container Hardening | Atria University*

---

## 1. Student and Project Details

| Field | Details |
|---|---|
| **Student Name** | Ibrahim Arshath |
| **Student ID** | AU24UG-016 |
| **Project Name** | LoanTracker – Security Audit (`Final-app/`) |
| **GitHub Repository URL** | https://github.com/ibrahimarshath/LoanTracker-SecurityAudit.git |
| **Assessment Date** | `2026-12-16` |
| **Docker Engine Version** | `29.10.1` (`Docker Desktop 4.101.0`, `linux/amd64`) |
| **Reference** | `A6_Docker_Hardening_Examples_1-9_HalfWay.pdf` (Docker Hardening Examples 1–9) |

---

## 2. Objective & Scope

Apply Docker runtime security hardening controls to the `Final-app/` MERN stack defined in `compose.yaml`, following A6 Examples 1–9 while preserving existing A2 image hardening, application functionality, security headers, and MongoDB Atlas compatibility (`Initial-app/` remains untouched).

---

## 3. Baseline vs. Hardened Comparison (`docker inspect` & `/proc/1/status`)

| Security Control | Before (Baseline) | After (Hardened) | Verification Method |
|---|---|---|---|
| **Backend Non-root User** | `node` (`uid=1000`) | `1000:1000` (`uid=1000(node)`) | `docker compose exec backend id` |
| **Frontend Non-root User** | `101` (`uid=101(nginx)`) | `101:101` (`uid=101(nginx)`) | `docker compose exec frontend id` |
| **CapDrop (`HostConfig.CapDrop`)** | `null` (`CapBnd=00000000a80425fb`) | `ALL` (`CapBnd=0000000000000000`) | `/proc/1/status` & `docker inspect` |
| **NoNewPrivileges (`HostConfig.SecurityOpt`)** | `null` (`NoNewPrivs: 0`) | `no-new-privileges:true` (`NoNewPrivs: 1`) | `/proc/1/status` & `docker inspect` |
| **Read-Only Root Filesystem** | `false` (`BACKEND_WORKDIR_WRITABLE`) | `true` (`Read-only file system` on write attempts) | `sh -c "echo blocked > ..."` |
| **Writable Scratch Mounts (`tmpfs`)** | Unbounded container writable layer | `/tmp` (`64m`, `noexec,nosuid`) on backend; `/tmp` (`16m`), `/var/cache/nginx` (`32m`), `/var/run` (`4m`) on frontend | `compose.yaml` + `/tmp/test.txt` write test |
| **Memory Limit (`HostConfig.Memory`)** | `0` (unlimited) | `268435456` (`256m`) backend / `134217728` (`128m`) frontend | `docker inspect` |
| **CPU Limit (`HostConfig.NanoCpus`)** | `0` (unlimited) | `500000000` (`0.5`) backend / `250000000` (`0.25`) frontend | `docker inspect` |
| **PID Limit (`HostConfig.PidsLimit`)** | `null` (unlimited) | `100` (both containers) | `docker inspect` |
| **Network Segmentation** | Single bridge `loan-tracker-net` | `frontend-net` (frontend + backend) & `backend-net` (backend Atlas egress) | `docker inspect` `NetworkSettings.Networks` |
| **Secret Handling** | `MONGO_URI` and `JWT_SECRET` in `Config.Env` | Docker Compose `secrets:` (`/run/secrets/jwt_secret`, `/run/secrets/mongo_uri`) loaded by `Final-app/backend/config/secrets.js`; removed from `Config.Env` | `docker inspect` `EnvKeys` + `ls -l /run/secrets` |
| **Published Host Ports** | `127.0.0.1:5174->8080/tcp` (frontend only) | Preserved (`127.0.0.1:5174->8080/tcp`; backend `5001/tcp` internal) | `docker compose ps` |

---

## 4. Implementation Details

1. **`compose.yaml` Hardening:** Added `user`, `read_only: true`, `cap_drop: [ALL]`, `security_opt: [no-new-privileges:true]`, `tmpfs` (`rw,noexec,nosuid`), `mem_limit`, `cpus`, `pids_limit`, segmented networks (`frontend-net`, `backend-net`), and top-level/service `secrets:` (`jwt_secret`, `mongo_uri`).
2. **Application Secret Loader (`Final-app/backend/config/secrets.js`):** Added `readSecret(secretName, envVarName)` to read `/run/secrets/jwt_secret` and `/run/secrets/mongo_uri` first, falling back to `process.env.JWT_SECRET` and `process.env.MONGO_URI` so local Node execution and GitHub Actions CI (`final-zap`) continue working cleanly. Updated `server.js`, `config/db.js`, and `middleware/auth.js`.
3. **Secret & Build Hygiene:** Created `secrets/README.md`, ignored `secrets/*.txt` in `.gitignore`, and excluded `secrets` in both `Final-app/backend/.dockerignore` and `Final-app/frontend/.dockerignore`.

---

## 5. Verification, Limitations & Evidence Locations

- **Before Evidence:** `reports/before/hardening/` (`container-inspect.json`, `docker-compose-ps.txt`, `docker-images.txt`, `docker-version.txt`, `baseline-runtime-checks.txt`, `baseline-security-assessment.md`)
- **After Evidence:** `reports/after/hardening/` (`backend-inspect.json`, `frontend-inspect.json`, `docker-compose-ps.txt`, `hardened-container-verification.txt`, `application-test-results.md`)
- **Functional E2E Verification:** Confirmed SPA headers, healthcheck, unauthenticated `401` denial, registration, login (`HttpOnly; Secure; SameSite=Strict` cookie), `me`, Loan CRUD (`POST`/`GET`/`PUT`/`DELETE`), and logout all succeed over hardened containers.
- **Limitation Noted:** Kubernetes hardening (Part B of A6) is outside the current single-host Docker Compose scope, and live Atlas DB connection from this host requires updating MongoDB Atlas Network Access with the host's current IP address.
