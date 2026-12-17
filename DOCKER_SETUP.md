# Docker Setup Guide – LoanTracker-SecurityAudit (`Final-app` Only)

Complete reference for building, running, inspecting, and troubleshooting the containerized MERN **LoanTracker** application (`Final-app/`). `Initial-app/` intentionally remains uncontainerized as the vulnerable baseline.

---

## 1. Docker Architecture

```text
Host Browser (http://localhost:5174)
        |
        v  127.0.0.1:5174 -> 8080/tcp
+--------------------------------------------------+
| frontend (loan-tracker-frontend:v1)              |
| - nginxinc/nginx-unprivileged:alpine (UID 101)   |
| - Serves Vite production bundle (/usr/share/...) |
| - Security headers + SPA fallback -> /index.html |
| - Proxies /api/ -> http://backend:5001           |
| - read_only, cap_drop: ALL, no-new-privileges    |
+--------------------------------------------------+
        |  loantracker-securityaudit_frontend-net (bridge)
        v  internal 5001/tcp only (not published to host)
+--------------------------------------------------+
| backend (loan-tracker-backend:v1)                |
| - node:22-alpine (UID 1000 / user node)          |
| - Express REST API + helmet + JWT (HS256 cookie) |
| - Reads /run/secrets/jwt_secret & mongo_uri      |
| - read_only, cap_drop: ALL, no-new-privileges    |
+--------------------------------------------------+
        |  loantracker-securityaudit_backend-net (bridge egress)
        v
MongoDB Atlas (external managed database)
```

---

## 2. Folder Structure

```text
LoanTracker-SecurityAudit/
├── compose.yaml                       # Multi-service Compose definition & runtime hardening
├── .env.example                       # Safe placeholder template for local/Compose settings
├── .env                               # Non-secret host env overrides (gitignored)
├── .gitignore                         # Excludes .env, .env.*, and secrets/*.txt
├── DOCKER_SETUP.md                    # This guide
├── secrets/
│   ├── README.md                      # Instructions for runtime secret files
│   ├── jwt_secret.txt                 # Runtime JWT signing key (gitignored)
│   └── mongo_uri.txt                  # MongoDB Atlas connection string (gitignored)
└── Final-app/
    ├── backend/
    │   ├── Dockerfile                 # Multi-stage node:22-alpine build (USER node)
    │   ├── .dockerignore              # Excludes node_modules, .git, .env*, secrets, reports
    │   ├── config/secrets.js          # Reads /run/secrets/* with process.env fallback
    │   └── server.js                  # Express entrypoint (PORT 5001)
    └── frontend/
        ├── Dockerfile                 # Multi-stage Vite build -> nginx-unprivileged:alpine (USER 101)
        ├── .dockerignore              # Excludes node_modules, .git, .env*, secrets, dist, reports
        ├── nginx.conf                 # SPA fallback, CSP/security headers, /api/ proxy
        └── vite.config.js             # Vite build configuration (VITE_API_BASE_URL=/api)
```

---

## 3. Image and Container Details

| Component | Image Name & Tag | Container Name | Base Runtime Image | Execution User | Resource Limits |
|---|---|---|---|---|---|
| **Backend** | `loan-tracker-backend:v1` | `loantracker-securityaudit-backend-1` | `node:22-alpine` (multi-stage, prod deps only) | `1000:1000` (`node`) | `256 MiB` RAM, `0.5` CPU, `100` PIDs |
| **Frontend** | `loan-tracker-frontend:v1` | `loantracker-securityaudit-frontend-1` | `nginxinc/nginx-unprivileged:alpine` | `101:101` (`nginx`) | `128 MiB` RAM, `0.25` CPU, `100` PIDs |
| **Database** | *External (MongoDB Atlas)* | — | — | — | Managed externally via `MONGO_URI` |

Hardening controls enforced on both services in `compose.yaml`:
- `read_only: true` with size-bounded `noexec,nosuid` `tmpfs` mounts (`/tmp` for backend; `/tmp`, `/var/cache/nginx`, `/var/run` for frontend).
- `cap_drop: [ALL]` and `security_opt: [no-new-privileges:true]`.
- `restart: unless-stopped`.
- Native container `HEALTHCHECK` (`backend` blocks `frontend` startup until `backend` is `healthy`).

---

## 4. Ports and Network Details

| Scope | Target | Configuration | Purpose |
|---|---|---|---|
| **Host -> Frontend** | `127.0.0.1:5174 -> 8080/tcp` | Published to localhost only | Serves React UI & proxies `/api/` |
| **Backend Container** | `5001/tcp` (`expose` only) | Internal only (not published to host) | Minimizes attack surface; reached via `http://backend:5001` |
| **Frontend Network** | `loantracker-securityaudit_frontend-net` | Docker bridge | Connects `frontend` and `backend` |
| **Backend Egress Network** | `loantracker-securityaudit_backend-net` | Docker bridge | Allows `backend` outbound TLS connections to MongoDB Atlas |

> **Security Note:** Instead of exposing port `5001` publicly on the host or using a single flat `loan-tracker-net`, the hardened Compose layout segments traffic into `frontend-net` and `backend-net` and exposes backend port `5001` strictly inside the container network.

---

## 5. Environment Variable & Runtime Secret Setup

1. Copy `.env.example` to `.env` in the repository root and confirm non-secret defaults:
   ```env
   PORT=5001
   DB_NAME=loan_tracker_final
   CLIENT_ORIGIN=http://localhost:5174
   ```
2. Provide sensitive values via gitignored runtime secret files mounted to `/run/secrets/` inside `backend` (`secrets/README.md`):
   - `secrets/mongo_uri.txt` — your MongoDB Atlas URI (`mongodb+srv://...`)
   - `secrets/jwt_secret.txt` — a strong random JWT signing secret (`>= 32` characters)
3. Verify `.env`, `.env.*`, and `secrets/*.txt` remain ignored in `.gitignore` and excluded by `.dockerignore` files before committing changes.

---

## 6. Build Commands

Validate the Compose file first, then build both images (`loan-tracker-backend:v1` and `loan-tracker-frontend:v1`):

```powershell
docker compose config
docker compose build
```

---

## 7. Start and Stop Commands

```powershell
# Start both services in detached mode (frontend waits until backend is healthy)
docker compose up -d

# Stop and remove containers and Compose-created networks (does not delete volumes or images)
docker compose down
```

---

## 8. Logs and Debugging Commands

```powershell
# View logs from both services
docker compose logs -f

# View recent logs from backend only (DB connection and API startup)
docker compose logs --tail=50 backend

# View recent logs from frontend Nginx only
docker compose logs --tail=50 frontend

# Test internal backend healthcheck directly inside the container
docker compose exec backend node -e "fetch('http://127.0.0.1:5001/api/health').then(r=>console.log(r.status))"

# Test frontend-to-backend communication over frontend-net
docker compose exec frontend curl -fsS http://backend:5001/api/health
```

---

## 9. How to Rebuild Images

Whenever you change application source code, `Dockerfile`, or `Final-app/frontend/nginx.conf`:

```powershell
docker compose up -d --build
```

For a completely clean build without layer cache (without running `prune`):

```powershell
docker compose build --no-cache
docker compose up -d --force-recreate
```

---

## 10. How to Check Containers, Images, and Health Status

```powershell
# Check built images
docker images

# Check Compose container status and health
docker compose ps -a

# Inspect runtime security attributes
docker inspect --format "{{.Name}} Health={{.State.Health.Status}} User={{.Config.User}} Readonly={{.HostConfig.ReadonlyRootfs}} CapDrop={{.HostConfig.CapDrop}}" loantracker-securityaudit-backend-1 loantracker-securityaudit-frontend-1
```

Expected access URLs when running:
- **Application UI:** `http://localhost:5174`
- **Health endpoint (via Nginx proxy):** `http://localhost:5174/api/health` (`{"status":"ok"}`)

---

## 11. Common Troubleshooting Steps

- **`JWT_SECRET is missing` or `MONGO_URI is missing`:** Verify `secrets/jwt_secret.txt` and `secrets/mongo_uri.txt` exist and are non-empty, or check `compose.yaml` `secrets:` paths.
- **Backend stuck in `health: starting` or restarting with Atlas whitelist error:** Check `docker compose logs backend`. If MongoDB Atlas reports your IP is not whitelisted, add your current public IP in **MongoDB Atlas → Network Access**.
- **`10-listen-on-ipv6-by-default.sh: info: can not modify /etc/nginx/conf.d/default.conf (read-only file system?)` in frontend logs:** Expected informational message caused by `read_only: true`; Nginx continues starting cleanly on port `8080`.
- **Port `5174` conflict on startup:** Stop any local `vite` or `vite preview` server occupying `localhost:5174` before running `docker compose up -d`.
- **Container exits with permission or write errors:** Because both services enforce `read_only: true`, runtime temporary writes must go to `/tmp` (`backend`) or `/tmp`, `/var/cache/nginx`, `/var/run` (`frontend`).
