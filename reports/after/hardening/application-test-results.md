# Hardened Container Functional & Security Test Results (A6 After-State)

- **Assessment Date:** `2026-12-16`
- **Scope:** Full runtime security verification and API CRUD verification through the hardened Docker Compose stack (`compose.yaml`)
- **Frontend Access URL:** `http://127.0.0.1:5174` (Nginx unprivileged reverse proxy -> internal backend `http://backend:5001`)
- **Evidence Files:**
  - `reports/after/hardening/backend-inspect.json`
  - `reports/after/hardening/frontend-inspect.json`
  - `reports/after/hardening/docker-compose-ps.txt`
  - `reports/after/hardening/hardened-container-verification.txt`

---

## 1. Runtime Hardening Verification Summary

| Check | Backend Container (`loan-tracker-backend:v1`) | Frontend Container (`loan-tracker-frontend:v1`) | Result |
|---|---|---|---|
| **Container Health** | `Up 16 seconds (healthy)` (`5001/tcp` internal only) | `Up 8 seconds (healthy)` (`127.0.0.1:5174->8080/tcp`) | **PASS** |
| **Non-root User (`whoami` / `id`)** | `node` (`uid=1000(node) gid=1000(node)`) | `nginx` (`uid=101(nginx) gid=101(nginx)`) | **PASS** |
| **CapDrop & Bounding Set (`/proc/1/status`)** | `CapDrop=ALL`, `CapEff=0000000000000000`, `CapBnd=0000000000000000` | `CapDrop=ALL`, `CapEff=0000000000000000`, `CapBnd=0000000000000000` | **PASS** |
| **No New Privileges** | `SecurityOpt=no-new-privileges:true`, `NoNewPrivs: 1` | `SecurityOpt=no-new-privileges:true`, `NoNewPrivs: 1` | **PASS** |
| **Read-Only Root Filesystem** | `ReadonlyRootfs=True`; write to `/app/Final-app/backend/test.txt` failed (`Read-only file system`) | `ReadonlyRootfs=True`; write to `/usr/share/nginx/html/test.txt` failed (`Read-only file system`) | **PASS** |
| **Restricted `tmpfs` Mounts** | `/tmp:rw,noexec,nosuid,size=64m` writable | `/tmp` (`16m`), `/var/cache/nginx` (`32m`), `/var/run` (`4m`) writable | **PASS** |
| **Resource & PID Limits** | `Memory=268435456` (`256 MiB`), `NanoCpus=500000000` (`0.5 vCPU`), `PidsLimit=100` | `Memory=134217728` (`128 MiB`), `NanoCpus=250000000` (`0.25 vCPU`), `PidsLimit=100` | **PASS** |
| **Network Segmentation** | `frontend-net` + `backend-net` | `frontend-net` only | **PASS** |
| **Secret Isolation** | `/run/secrets/jwt_secret` & `/run/secrets/mongo_uri` mounted; omitted from `Config.Env` | No application secrets mounted | **PASS** |

---

## 2. End-to-End Application Tests

> **Database Note:** Live MongoDB Atlas rejected this host machine's current IP address (whitelist restriction). Functional E2E tests were executed by attaching an ephemeral `mongo:7` container to `backend-net` via `/run/secrets/mongo_uri`, then immediately restoring the production MongoDB Atlas URI in `secrets/mongo_uri.txt` and removing the temporary container so `compose.yaml` stays strictly MongoDB Atlas-backed.

| Test Case | Endpoint / Target | Observed Response | Status |
|---|---|---|---|
| **SPA & Security Headers** | `GET http://127.0.0.1:5174/` | `200`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff` | **PASS** |
| **Nginx Proxy -> Backend Health** | `GET /api/health` | `200`, `{"status":"ok"}` | **PASS** |
| **Unauthenticated Route Protection** | `GET /api/loans` | `401 Unauthorized` | **PASS** |
| **User Registration** | `POST /api/auth/register` | `201 Created` | **PASS** |
| **User Login & Cookie Security Flags** | `POST /api/auth/login` | `200 OK`, `Set-Cookie` includes `HttpOnly`, `Secure`, `SameSite=Strict` | **PASS** |
| **Authenticated Session Check** | `GET /api/auth/me` | `200 OK` | **PASS** |
| **Create Loan Application** | `POST /api/loans` | `201 Created` (`status: "pending"`) | **PASS** |
| **List User Loans** | `GET /api/loans` | `200 OK` (`count=1`) | **PASS** |
| **Read Single Loan** | `GET /api/loans/:id` | `200 OK` | **PASS** |
| **Update Loan Application** | `PUT /api/loans/:id` | `200 OK` (`amount=26000`) | **PASS** |
| **Delete Loan Application** | `DELETE /api/loans/:id` | `200 OK` | **PASS** |
| **Logout Cookie Clearing** | `POST /api/auth/logout` | `200 OK` (`token` cookie cleared) | **PASS** |
