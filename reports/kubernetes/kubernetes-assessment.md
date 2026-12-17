# A6 Part B – Local Kubernetes Deployment & Hardening Assessment (`reports/kubernetes/`)

- **Cluster Context:** `docker-desktop` (`desktop-control-plane`, `Ready`, Kubernetes `v1.36.4`, `containerd://2.3.4`)
- **Namespace:** `loantracker` (`pod-security.kubernetes.io/enforce: restricted`, `audit: restricted`, `warn: restricted`)
- **Cost & Scope:** **Strict `₹0 / $0` Local Deployment Only.** Zero AWS EKS, cloud infrastructure, LoadBalancers, paid registries, or AWS changes were executed.

---

## 1. Architecture & Deployed Resources

| Resource | File | Purpose & Security Configuration |
|---|---|---|
| **Namespace** | `k8s/namespace.yaml` | Enforces Kubernetes Pod Security Standards `restricted` profile |
| **ConfigMap** | `k8s/configmap.yaml` | Non-secret settings: `PORT=5001`, `DB_NAME=loan_tracker_final`, `CLIENT_ORIGIN=http://localhost:5174` |
| **Secret** | `k8s/secrets.yaml` *(gitignored)* | Generated locally from root `.env` / `secrets/` (`jwt_secret`, `mongo_uri`); mounted read-only at `/run/secrets` (`0400`) |
| **Quota & Limits** | `k8s/resource-limits.yaml` | `ResourceQuota` (`10` pods, `1` CPU / `512Mi` req, `2` CPU / `1Gi` lim) + `LimitRange` |
| **Backend Deployment** | `k8s/backend-deployment.yaml` | `loan-tracker-backend:v1` (`IfNotPresent`), `runAsUser: 10001`, `readOnlyRootFilesystem: true`, `cap_drop: ALL`, `allowPrivilegeEscalation: false`, `RuntimeDefault` seccomp, `/tmp` memory `emptyDir` (`64Mi`), HTTP probes `/api/health:5001` |
| **Backend Service** | `k8s/backend-service.yaml` | Internal `ClusterIP` (`10.96.232.112:5001`) — not exposed publicly |
| **Frontend Deployment** | `k8s/frontend-deployment.yaml` | `loan-tracker-frontend:v1` (`IfNotPresent`), `runAsUser: 10101`, `readOnlyRootFilesystem: true`, `cap_drop: ALL`, `allowPrivilegeEscalation: false`, `RuntimeDefault` seccomp, `/tmp` (`16Mi`), `/var/cache/nginx` (`32Mi`), `/var/run` (`4Mi`), HTTP probes `/:8080` |
| **Frontend Service** | `k8s/frontend-service.yaml` | Internal `ClusterIP` (`10.96.171.84:8080`) accessed via local `kubectl port-forward` |
| **Network Policies** | `k8s/network-policy.yaml` | `default-deny-all` + `allow-frontend-traffic` (`8080` in, `backend:5001` + DNS `53` out) + `allow-backend-traffic` (`frontend -> 5001` in, DNS `53` + public `27017`/`443` out blocking RFC1918 & `169.254.0.0/16`) |

> **Security Limitation – Kubernetes Secrets at Rest:** `Secret` objects in `loantracker-secrets` are **base64-encoded**, not encrypted at rest by default inside local Docker Desktop etcd unless `EncryptionConfiguration` / KMS provider encryption is explicitly enabled. Keep `k8s/secrets.yaml` excluded from Git.

---

## 2. Security Scan Results

| Check | Tool / Scope | Result | Notes & Justified Exceptions | Evidence File |
|---|---|---|---|---|
| **YAML Syntax** | Python `yaml.safe_load_all` (`10` files) | **PASS (`10/10`)** | All `k8s/*.yaml` files parsed cleanly (secret values redacted) | [yaml-validation.txt](./yaml-validation.txt) |
| **Trivy Config Scan** | `aquasec/trivy:0.77.0` (`CRITICAL,HIGH,MEDIUM,LOW`) | **`0` Critical / `0` High** (`1` Med, `1` Low) | `KSV-01010` (Med) is a false-positive match on key name `"PORT"` in `configmap.yaml`; `KSV-0039` (Low) flags `LimitRange` defaults | [trivy-k8s-config.txt](./trivy-k8s-config.txt) |
| **Trivy Secret Scan** | `aquasec/trivy:0.77.0` (`k8s/`, excluding live `secrets.yaml`) | **`0` Secrets** | Verified no hardcoded credentials in versioned manifests or saved evidence snapshots | [trivy-k8s-secrets.txt](./trivy-k8s-secrets.txt) |
| **Checkov K8s Scan** | `bridgecrew/checkov:latest` (`--framework kubernetes`) | **`178` Passed / `4` Failed** | Remaining `4`: `CKV_K8S_15` (`IfNotPresent`) and `CKV_K8S_43` (local `:v1` tag instead of registry digest) on both Deployments — required for `$0` offline Docker Desktop images | [checkov-k8s.txt](./checkov-k8s.txt) |

---

## 3. Live Deployment, Connectivity & Functional Test Results

Captured directly against `docker-desktop` (`reports/kubernetes/k8s-cluster-snapshot.txt`):

| Test / Check | Observed Result | Status |
|---|---|---|
| **Cluster Context & Node** | `docker-desktop` active; `desktop-control-plane` `Ready` (`v1.36.4`) | **PASS** |
| **Namespace & PSA Enforcement** | All `9` manifests accepted under `restricted` Pod Security Admission | **PASS** |
| **Frontend Pod Status** | `frontend-5576c6ffb9-8mtj9` **`1/1 Running`** (Ready; rolled out cleanly after CoreDNS startup) | **COMPLETED** |
| **Frontend Port-Forward & Headers** | `kubectl port-forward -n loantracker svc/frontend 5174:8080` → `GET /` HTTP **`200`** with `Content-Security-Policy`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer` | **COMPLETED** |
| **NetworkPolicy Isolation** | `frontend` resolved `backend.loantracker.svc.cluster.local` (`10.96.232.112`); external egress to `https://1.1.1.1` blocked (`EGRESS_BLOCKED_AS_EXPECTED`) | **COMPLETED** |
| **Backend Secret Mount & Atlas Network** | `/run/secrets/jwt_secret` & `/run/secrets/mongo_uri` mounted (`0400`); CoreDNS resolved `3` SRV records (`27017`), `/etc/ssl/certs/ca-certificates.crt` (`178,791` bytes) verified, TCP `27017` reached Atlas (`159.41.168.179`) | **COMPLETED** |
| **Backend Pod Readiness (`connectDB`)** | `backend-65cbff9486-c7wkg` `0/1 CrashLoopBackOff`; identical `ERR_SSL_TLSV1_ALERT_INTERNAL_ERROR` (`SSL alert number 80`) reproduced across Windows host (TLS 1.2, 1.3 & diagnostic `rejectUnauthorized: false`), Docker container, and K8s pod — proving external Atlas TLS rejection prior to ServerHello (IP Access List / cluster pause) | **BLOCKED (External Atlas)** |
| **Backend `/api/health`, Auth (`register`/`valid`/`invalid`), Loan CRUD & Ownership via K8s** | `/api/health` timed out (`service/backend` has `0` ready endpoints); auth, CRUD, and ownership tests cannot run in K8s until Atlas allows the client handshake (`Docker Compose` E2E previously verified when prior IP was active) | **NOT TESTED / BLOCKED (External Atlas)** |

---

## 4. Non-Cloud Confirmation & Demonstration Commands

Confirmed: local `docker-desktop` cluster only, **₹0 / $0 AWS spending**, zero `terraform apply`, zero AWS EKS/EC2/cloud resources created.

```powershell
# Inspect deployed resources and policies
kubectl get pods,svc,networkpolicy,resourcequota,limitrange -n loantracker

# Once current public IP is whitelisted in MongoDB Atlas Network Access:
kubectl rollout restart deployment/backend -n loantracker
kubectl rollout status deployment/backend -n loantracker --timeout=90s
kubectl port-forward -n loantracker svc/frontend 5174:8080
```
