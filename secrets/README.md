# Docker Runtime Secrets (Git-Ignored)

Docker Compose mounts runtime secrets into `/run/secrets/` inside the backend container instead of exposing credentials in container environment variables:

- `secrets/jwt_secret.txt` -> `/run/secrets/jwt_secret`
- `secrets/mongo_uri.txt` -> `/run/secrets/mongo_uri`

Both `.txt` files are excluded from Git (`.gitignore`) and Docker build contexts (`.dockerignore`). Create them locally before running `docker compose up -d`.
