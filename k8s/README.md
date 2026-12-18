# Kubernetes Hardening Manifests (`k8s/` – A6 Part B)

Local Kubernetes deployment manifests for **LoanTracker `Final-app`** (`loan-tracker-backend:v1` and `loan-tracker-frontend:v1`) deployed on **Docker Desktop Kubernetes (`docker-desktop`)** at **strict `₹0 / $0` cost** (no AWS EKS or cloud infrastructure).

---

## 1. Security Controls Implemented

| Control | Manifest | Configuration |
|---|---|---|
| **Dedicated Restricted Namespace** | `namespace.yaml` | `loantracker` namespace enforcing Pod Security Standards `restricted` (`enforce`, `audit`, `warn`). |
| **Non-Root Execution** | `backend-deployment.yaml`, `frontend-deployment.yaml` | `runAsNonRoot: true`, `runAsUser: 10001` (backend) / `10101` (frontend) (`>10000` UID avoids host UID overlap), `seccompProfile: RuntimeDefault`. |
| **Privilege Escalation & Capabilities** | Both Deployments | `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]`, `automountServiceAccountToken: false`. |
| **Read-Only Root Filesystem** | Both Deployments | `readOnlyRootFilesystem: true` with size-bounded memory-backed `emptyDir` scratch mounts (`/tmp`, `/var/cache/nginx`, `/var/run`). |
| **Runtime Secret Isolation** | `secrets.example.yaml`, `backend-deployment.yaml` | Secrets mounted read-only at `/run/secrets/jwt_secret` and `/run/secrets/mongo_uri` (`defaultMode: 0400`); excluded from container env vars and ignored by Git (`k8s/secrets.yaml` in `.gitignore`). |
| **Resource & Namespace Quotas** | `resource-limits.yaml`, Both Deployments | Container CPU/memory `requests` and `limits`, plus `ResourceQuota` (`loantracker-quota`) and `LimitRange` (`loantracker-limits`). |
| **Health Probes** | Both Deployments | HTTP `livenessProbe` & `readinessProbe` against `/api/health:5001` (backend) and `/:8080` (frontend). |
| **Least-Privilege Network Isolation** | `network-policy.yaml`, Services | Both Services are internal `ClusterIP` (backend `5001` never published externally); `default-deny-all` NetworkPolicy allows only `frontend -> backend:5001`, CoreDNS `53`, and non-private external MongoDB Atlas `27017`/`443` (blocking `169.254.0.0/16` metadata SSRF). |

> **Secret Limitation:** Kubernetes `Secret` objects (`loantracker-secrets`) are **base64-encoded**, not encrypted at rest by default inside local etcd unless etcd EncryptionConfiguration / KMS encryption is configured. Never commit `k8s/secrets.yaml` to Git.

---

## 2. Deployment & Verification Commands (`docker-desktop`, `₹0`)

```powershell
# 1. Verify local Kubernetes context (MUST be docker-desktop)
kubectl config current-context
kubectl cluster-info
kubectl get nodes

# 2. Build local container images (no external registry push)
docker build -t loan-tracker-backend:v1 ./Final-app/backend
docker build --build-arg VITE_API_BASE_URL=/api -t loan-tracker-frontend:v1 ./Final-app/frontend

# 3. Apply resources in order
kubectl apply -f k8s/namespace.yaml
kubectl apply -f k8s/configmap.yaml
# Generate k8s/secrets.yaml locally from gitignored .env / secrets/*.txt (never commit k8s/secrets.yaml)
kubectl apply -f k8s/secrets.yaml
kubectl apply -f k8s/resource-limits.yaml
kubectl apply -f k8s/backend-deployment.yaml -f k8s/backend-service.yaml
kubectl apply -f k8s/frontend-deployment.yaml -f k8s/frontend-service.yaml
kubectl apply -f k8s/network-policy.yaml

# 4. Inspect cluster state and test locally
kubectl get pods,svc,networkpolicy -n loantracker -o wide
kubectl port-forward -n loantracker svc/frontend 5174:8080
```

---

## 3. Security Validation & Observed Deployment Status

- **Trivy K8s Config (`aquasec/trivy:0.77.0`):** `0` Critical, `0` High (`KSV-01010` Med false positive on `"PORT"` key in `configmap.yaml`; `KSV-0039` Low on `LimitRange`).
- **Trivy K8s Secrets:** `0` secrets across repository manifests and sanitized report artifacts.
- **Checkov K8s (`bridgecrew/checkov:latest`):** `178` passed, `4` failed (`CKV_K8S_15` `IfNotPresent` & `CKV_K8S_43` local `:v1` tags justified for offline local Docker Desktop builds).
- **Live Cluster Verification (`reports/kubernetes/kubernetes-assessment.md`):**
  - Both `frontend` (`1/1 Running`) and `backend` (`1/1 Running`) are healthy on `docker-desktop` (`MongoDB connected`, `Server running on http://localhost:5001`), with CoreDNS -> `backend.loantracker.svc.cluster.local` + `NetworkPolicy` external egress isolation verified.
  - All `12` live E2E HTTP/Auth/CRUD/IDOR checks passed through `kubectl port-forward -n loantracker svc/frontend 5174:8080` (`GET / -> 200` + CSP, `/api/health -> 200`, unauth `401`, register `201`, invalid login `401`, valid login `200`, Loan `POST/GET/PUT/DELETE`, cross-user IDOR `404`, `logout -> 200`).
