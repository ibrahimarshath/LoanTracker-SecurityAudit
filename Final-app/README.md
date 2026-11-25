# Loan Application Tracker - Final (Remediated)

Same features as `Initial-app`, with the security weaknesses fixed.
Runs on its own ports and its own database so it can run next to the initial app.

| | Initial-app | Final-app |
|---|---|---|
| Backend | 5000 | 5001 |
| Frontend | 5173 | 5174 |
| Database | `loan_tracker` | `loan_tracker_final` (set by `DB_NAME` in `backend/.env`) |

## Run
```bash
cd backend  && npm install && npm run dev
cd frontend && npm install && npm run serve    # production build on http://localhost:5174 (use this for ZAP)
# or: npm run dev                              # development server on http://localhost:5174
```

## Fixes applied
| # | Weakness (initial) | Fix (final) |
|---|---|---|
| 1 | Hardcoded JWT secret | `process.env.JWT_SECRET`; app refuses to start without it; HS256 pinned |
| 2 | `create(req.body)` mass assignment | Field allowlist and type validation; `status` cannot be set by the client |
| 3 | Get/update/delete by id only (IDOR) | Queries include `createdBy: req.user.id`; invalid ids return 404 |
| 4 | Stack trace in 500 responses | Generic message; details logged server-side only |
| 5 | Missing frontend security headers | CSP, X-Frame-Options, nosniff, HSTS, Referrer/Permissions/Cross-Origin policies, Cache-Control (`vite.config.js`) |
| 6 | No headers on API | `helmet()` |
| 7 | Operator objects could reach the login query | Type checks on email and password |
| 8 | Unlimited login attempts | `express-rate-limit` on register and login |
| 9 | Fake secrets in `deploy/` notes (Initial only) | Removed; no secrets in the repo |
