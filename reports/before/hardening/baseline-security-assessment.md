# Docker Runtime Hardening Baseline Assessment (A6 Before-State)

> **Scope:** Unhardened baseline inspection of `compose.yaml`, `Final-app/backend`, and `Final-app/frontend` captured **before** applying A6 runtime hardening controls. Image-level hardening controls already introduced in A2 (multi-stage build, non-root `USER`, `apk upgrade`, removal of `npm`/`yarn`, internal backend port `5001`, localhost-only frontend binding `127.0.0.1:5174:8080`, and container `HEALTHCHECK`) are preserved and documented as existing baseline controls.

---

## 1. Environment & Docker Engine Metadata

- **Assessment Phase:** Before A6 Runtime Hardening
- **Docker Engine Version:** `29.10.1` (`Docker Desktop 4.101.0`, API `1.57`, `linux/amd64`)
- **Backend Image:** `loan-tracker-backend:v1` (`96635d98d619`, `287MB` virtual / `68.3MB` content)
- **Frontend Image:** `loan-tracker-frontend:v1` (`90f5297c64dd`, `113MB` virtual / `32.4MB` content)
- **Raw Evidence Files:**
  - `reports/before/hardening/container-inspect.json` *(environment secrets redacted)*
  - `reports/before/hardening/docker-compose-ps.txt`
  - `reports/before/hardening/docker-images.txt`
  - `reports/before/hardening/docker-version.txt`
  - `reports/before/hardening/baseline-runtime-checks.txt`

---

## 2. Baseline Runtime Security Controls Table

| Security Control | Backend Container (`loantracker-securityaudit-backend-1`) | Frontend Container (`loantracker-securityaudit-frontend-1`) | Baseline Status |
|---|---|---|---|
| **Non-root User (`User`)** | `node` (`uid=1000`, `gid=1000`) | `101` (`uid=101(nginx)`, `gid=101(nginx)`) | Implemented (from A2) |
| **Privileged Mode (`Privileged`)** | `false` | `false` | Secure default |
| **Linux Capabilities Dropped (`CapDrop`)** | `null` (not explicitly dropped; `CapBnd=00000000a80425fb`) | `null` (not explicitly dropped; `CapBnd=00000000a80425fb`) | **Gap (A6 Ex 3)** |
| **Privilege Escalation Prevention (`no-new-privileges`)** | `null` (`NoNewPrivs: 0` in `/proc/1/status`) | `null` (`NoNewPrivs: 0` in `/proc/1/status`) | **Gap (A6 Ex 4)** |
| **Read-only Root Filesystem (`ReadonlyRootfs`)** | `false` (`/app/Final-app/backend` writable at runtime) | `false` (container filesystem writable) | **Gap (A6 Ex 5)** |
| **Memory Limit (`HostConfig.Memory`)** | `0` (unlimited host memory) | `0` (unlimited host memory) | **Gap (A6 Ex 6)** |
| **CPU Limit (`HostConfig.NanoCpus`)** | `0` (unlimited host CPU) | `0` (unlimited host CPU) | **Gap (A6 Ex 6)** |
| **PIDs Limit (`HostConfig.PidsLimit`)** | `null` (unlimited processes) | `null` (unlimited processes) | **Gap (A6 Ex 6)** |
| **Network Segmentation** | Single shared bridge `loantracker-securityaudit_loan-tracker-net` | Single shared bridge `loantracker-securityaudit_loan-tracker-net` | **Partial / Single Flat Network (A6 Ex 7)** |
| **Secret Handling (`Config.Env` vs `/run/secrets`)** | Passed as container environment variables (`MONGO_URI`, `JWT_SECRET` in `docker inspect`) | N/A | **Gap (A6 Ex 8–9)** |
| **Port Exposure (`PortBindings`)** | Internal `5001/tcp` only (`PortBindings={}`) | `127.0.0.1:5174->8080/tcp` | Implemented (from A2) |
| **Healthcheck** | Enabled (`node -e fetch('http://127.0.0.1:5001/api/health')`) | Enabled (`curl -fsS http://127.0.0.1:8080/`) | Implemented (from A2) |
| **Restart Policy** | `unless-stopped` | `unless-stopped` | Implemented (from A2) |

---

## 3. Baseline Findings & Verification Output

1. **Writable Container Filesystems:** Executing `touch /app/Final-app/backend/.baseline_write_test` inside the running backend container succeeded (`BACKEND_WORKDIR_WRITABLE`), confirming an attacker with RCE could modify application files or drop payloads on disk.
2. **Default Privilege & Capability Bounding Set:** Inspecting `/proc/1/status` in both containers showed `NoNewPrivs: 0` and full default Docker capability bounding set `CapBnd: 00000000a80425fb` because neither `cap_drop: [ALL]` nor `security_opt: [no-new-privileges:true]` was configured in `compose.yaml`.
3. **Unbounded Compute & Process Resources:** `docker inspect` recorded `Memory: 0`, `NanoCpus: 0`, and `PidsLimit: null`, leaving the host vulnerable to CPU, RAM, or fork-bomb resource exhaustion from a single compromised container.
4. **Environment-Variable Secret Injection:** `MONGO_URI` and `JWT_SECRET` were injected via `docker inspect` `Config.Env`, exposing sensitive values to any process, child shell, or `docker inspect` viewer with access to container metadata rather than mounted runtime secret files under `/run/secrets/`.
5. **Flat Network Topology:** Both services shared a single bridge network (`loantracker-securityaudit_loan-tracker-net`), rather than separating frontend-facing traffic (`frontend-net`) from backend external MongoDB Atlas egress (`backend-net`).

---

## 4. Planned A6 Runtime Hardening Controls

1. Drop all Linux capabilities (`cap_drop: [ALL]`) on both services.
2. Enforce `security_opt: [no-new-privileges:true]` so `NoNewPrivs: 1`.
3. Enable `read_only: true` on both services with minimal `rw,noexec,nosuid` `tmpfs` mounts (`/tmp` for backend; `/tmp`, `/var/cache/nginx`, `/var/run` for Nginx).
4. Set explicit CPU, memory, and PID limits (`mem_limit`, `cpus`, `pids_limit`).
5. Segment networks into `frontend-net` and `backend-net` while preserving MongoDB Atlas connectivity.
6. Replace environment-variable injection of `JWT_SECRET` and `MONGO_URI` in `compose.yaml` with Docker Compose `secrets:` (`/run/secrets/jwt_secret`, `/run/secrets/mongo_uri`) supported by `Final-app/backend/config/secrets.js` with safe fallback to environment variables for local and CI runs.
