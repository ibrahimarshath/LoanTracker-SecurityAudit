# LoanTracker Final-app

Security-hardened version of the MERN Loan Application Tracker, serving as the single CI-monitored and containerized production stack (backend on internal port `5001`, frontend Nginx proxy on `http://127.0.0.1:5174`).

---

## Security Improvements Over `Initial-app`

1. **Runtime Secret Management:** `JWT_SECRET` and `MONGO_URI` are read via `backend/config/secrets.js` from Docker Compose `/run/secrets/` (`jwt_secret`, `mongo_uri`) with safe fallback to `.env` / environment variables for local development and CI—removing hardcoded secrets from code and omitting secrets from container environment metadata.
2. **Cookie-Based JWT Sessions:** JWTs are issued with `HttpOnly`, `SameSite=Strict`, and `Secure` cookie attributes rather than storing tokens in browser `localStorage`, verified explicitly with `HS256`.
3. **NoSQL Injection & Mass-Assignment Prevention:** Strong request type validation rejects query-operator objects (`$gt`, `$ne`) and enforces allowlisted Loan application fields (`applicantName`, `amount`, `purpose`, `income`).
4. **Object-Level Authorization (IDOR Fix):** `GET`, `PUT`, and `DELETE` endpoints under `/api/loans/:id` validate ObjectIds and scope queries by `{ _id, createdBy: req.user.id }`.
5. **Security Headers, Rate Limiting & Error Hygiene:** `helmet()`, strict `CLIENT_ORIGIN` CORS, JSON `10kb` payload limit, `express-rate-limit` on `/api/auth`, sanitized generic error responses, and hardened Nginx response headers (`CSP`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`).

---

## Running Locally vs. Hardened Docker Compose

### Option A: Hardened Docker Compose (Recommended)
From the repository root (`LoanTracker-SecurityAudit/`):
1. Populate root `.env` (from `.env.example`) AND gitignored secret files `secrets/jwt_secret.txt` and `secrets/mongo_uri.txt`.
2. Build and launch non-root, read-only containers (`cap_drop: ALL`, `no-new-privileges:true`, bounded `tmpfs`/CPU/memory/PIDs, segmented `frontend-net` and `backend-net`):
   ```bash
   docker compose up -d --build
   ```
3. Access the UI and proxied health endpoint at `http://localhost:5174` and `http://localhost:5174/api/health`.

### Option B: Local Node Processes
From the repository root:
```bash
npm run install:all
npm run final:backend   # http://localhost:5001 (reads Final-app/backend/.env)
npm run final:serve     # http://localhost:5174 (Vite production build)
```
