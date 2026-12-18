# Sprint 2 Live Demonstration Guide – LoanTracker-SecurityAudit

- **Student:** Ibrahim Arshath (`AU24UG-016`)
- **Repository:** `https://github.com/ibrahimarshath/LoanTracker-SecurityAudit.git` (`main`)
- **Budget & Environment Rule:** **Strict `₹0 / $0` AWS Spending** — Local Docker Desktop (`docker-desktop` Kubernetes + Docker Compose) and read-only local Terraform/IAM checks only.

---

## 1. Show Project Architecture

Inspect the two-stage repository layout (`Initial-app/` intentionally vulnerable baseline vs. `Final-app/` remediated application) and consolidated reports:

```powershell
git branch -vv
git log -n 5 --oneline
Get-ChildItem -Name
```

Explain how traffic flows through the hardened stack:
`User (127.0.0.1:5174)` → `Frontend Nginx Unprivileged (:8080, read-only rootfs, cap_drop ALL)` → `/api/` proxy → `Backend Express (:5001, ClusterIP / internal bridge, read-only /run/secrets/*)` → `MongoDB Atlas (TLS 27017 / DNS SRV)`.

---

## 2. Show Docker Containers & Hardening (`A1` & `A6`)

Validate the Compose configuration and inspect running or built local images (`loan-tracker-backend:v1`, `loan-tracker-frontend:v1`):

```powershell
docker compose config --quiet
docker images --format "table {{.Repository}}\t{{.Tag}}\t{{.ID}}\t{{.Size}}" | Select-String -Pattern "REPOSITORY|loan-tracker"
```

*(Note: Ensure only one runtime binds host loopback port `5174` at a time — stop `docker compose stop` when demonstrating `kubectl port-forward svc/frontend 5174:8080`, or vice versa.)*

```powershell
# Optional Docker Compose live runtime demonstration (stop K8s port-forward first)
docker compose up -d --wait
docker compose ps
docker compose exec backend id
docker compose exec backend ls -l /run/secrets
docker compose exec backend sh -c "cat /proc/1/status | grep -E 'NoNewPrivs|CapBnd'"
```

---

## 3. Show Kubernetes Cluster (`A6` – `docker-desktop`, `₹0`)

Verify the local Docker Desktop cluster (zero AWS EKS):

```powershell
kubectl config current-context
kubectl cluster-info
kubectl get nodes -o wide
```

Expected: Context `docker-desktop`, node `desktop-control-plane` in `Ready` state (`v1.36.4`, `containerd://2.3.4`).

---

## 4. Show Kubernetes Pods, Services, Quotas & Probes (`A6`)

Inspect the `loantracker` namespace (enforcing Pod Security Standards `restricted`):

```powershell
kubectl get ns loantracker --show-labels
kubectl get pods,deployments,services,resourcequota,limitrange -n loantracker -o wide
kubectl describe deployment backend frontend -n loantracker
```

Highlight:
- Non-root UIDs `10001` (backend) and `10101` (frontend), `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]`, `RuntimeDefault` seccomp, `automountServiceAccountToken: false`.
- `ClusterIP` Services only (`backend:5001`, `frontend:8080`) — zero public `LoadBalancer` or `NodePort` exposure.

---

## 5. Show NetworkPolicies (`A6`)

```powershell
kubectl get networkpolicy -n loantracker
kubectl describe networkpolicy -n loantracker
```

Demonstrate least-privilege network isolation from inside the running `frontend` pod:

```powershell
kubectl exec -n loantracker deployment/frontend -- sh -c "getent hosts backend && curl -s -o /dev/null -m 3 https://1.1.1.1 || echo 'External egress blocked as expected'"
```

---

## 6. Demonstrate the Frontend (`kubectl port-forward`)

Open a local port-forward tunnel (keep this terminal open during browser demo):

```powershell
kubectl port-forward -n loantracker svc/frontend 5174:8080
```

In a second PowerShell terminal (or browser at `http://localhost:5174`):

```powershell
Invoke-WebRequest http://127.0.0.1:5174/ | Select-Object StatusCode -ExpandProperty Headers
```

Verify HTTP **`200`** plus `Content-Security-Policy`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`.

---

## 7. Demonstrate Backend Health

```powershell
kubectl logs deployment/backend -n loantracker --tail=20
kubectl get events -n loantracker --sort-by=.metadata.creationTimestamp | Select-Object -Last 10
Invoke-RestMethod http://127.0.0.1:5174/api/health
```

Expected: `MongoDB connected` / `Server running on http://localhost:5001` in pod logs and `{"status":"ok"}` (`200`) from `/api/health` with zero exposed secrets. *(If your public ISP IP changes and Atlas returns `SSL alert number 80`, add your current IP in **MongoDB Atlas → Security → Network Access** and run `kubectl rollout restart deployment/backend -n loantracker`.)*

---

## 8. Demonstrate Loan CRUD (Live Through Kubernetes)

Verify unauthenticated denial, login (`HttpOnly` cookie), create, read, update, and delete using non-real test data:

```powershell
# Unauthenticated requests must return 401
try { Invoke-RestMethod http://127.0.0.1:5174/api/loans } catch { $_.Exception.Response.StatusCode }
```

Then open `http://localhost:5174` in the browser to register a dummy test user (`demo@example.com`), create a sample loan application, edit/update it, and delete it while inspecting `HttpOnly` cookie flags in Browser DevTools.

---

## 9. Show Trivy Reports (`A2` & `A6`)

```powershell
Get-Content reports\trivy\vulnerability-assessment.md -TotalCount 40
Get-Content reports\kubernetes\trivy-k8s-config.txt
Get-Content reports\kubernetes\trivy-k8s-secrets.txt
```

Key metrics: Backend image `79 -> 0` CVEs, Frontend image `104 -> 0` CVEs, Filesystem `43 -> 2 Medium` (`devDependencies`-only `nodemon/minimatch`), Kubernetes `0 CRITICAL / 0 HIGH / 0 Secrets`.

---

## 10. Show Semgrep Reports (`Sprint 1` & `A7`)

```powershell
Get-Content reports\after\semgrep-builtin\semgrep-builtin.json | Select-String '"results"'
Get-Content reports\after\semgrep-custom\semgrep-custom.json | Select-String '"results"'
```

Show `Initial-app/` baseline (`2` registry + `2` custom findings) remediated to **`0` findings** in `Final-app/`.

---

## 11. Show Checkov Reports (`A4` & `A6`)

```powershell
Get-Content reports\checkov\infrastructure-security-report.md -TotalCount 60
Get-Content reports\kubernetes\checkov-k8s.txt
```

Run live static Checkov verification (`₹0`, read-only):

```powershell
docker run --rm -v "${PWD}/terraform:/tf:ro" bridgecrew/checkov:latest -d /tf --framework terraform --compact --quiet
docker run --rm -v "${PWD}/k8s:/k8s:ro" bridgecrew/checkov:latest -d /k8s --framework kubernetes --skip-path /k8s/secrets.yaml --compact --quiet
```

- **Terraform:** `74 PASS / 15 FAIL` (`83.15%`) → **`134 PASS / 5 FAIL` (`96.40%`)**
- **Kubernetes:** **`178 PASS / 4 FAIL`**

---

## 12. Show Prowler Reports (`A5`)

```powershell
Get-Content reports\prowler\A5\prowler-findings-classification.md -TotalCount 25
```

Or open the generated HTML dashboard locally in a browser (`reports\prowler\A5\before\prowler-output-<account-id>-20261217123321.html`) and explain all `109` evaluated findings across `680` checks (`55 FAIL`, `49 PASS`, `5 MANUAL`) and the `13` zero-cost vs. `25` paid vs. `8` AWS-managed vs. `9` FP/N/A breakdown.

---

## 13. Show GitHub Actions (`A7` & `A5` Workflows)

Inspect [.github/workflows/security.yml](../../.github/workflows/security.yml), [.github/workflows/cloud-security.yml](../../.github/workflows/cloud-security.yml), [ci/expected.json](../../ci/expected.json), [scripts/check_results.py](../../scripts/check_results.py), and run unit tests:

```powershell
python -B -m unittest discover -s tests -v
```

Show GitHub Actions **Run #20 (`50241172548`, commit `76e0f63`)** (`7/7` jobs `success`) plus the updated unified `8`-job [.github/workflows/security.yml](../../.github/workflows/security.yml) integrating `prowler-cloud-security` (`ap-south-1` OIDC, CSV/HTML/OCSF artifact upload & fail-closed gate) alongside the manual-only [.github/workflows/cloud-security.yml](../../.github/workflows/cloud-security.yml) option ([github-oidc-setup.md](../prowler/A5/github-oidc-setup.md)).

---

## 14. Explain Remaining Security Findings

1. **Terraform (`5` Checkov findings):** `CKV_AWS_158` (Flow Logs KMS CMK ~$1/mo), `CKV_AWS_145` (S3 KMS CMK ~$1/mo), `CKV_AWS_144` (S3 cross-region replication storage/transfer), `CKV_AWS_18` (S3 access-logging bucket), `CKV2_AWS_62` (S3 event notifications target).
2. **Kubernetes (`4` Checkov + `2` Trivy low/med):** `CKV_K8S_15` (`IfNotPresent`) and `CKV_K8S_43` (local `:v1` tag) are justified for `$0` offline Docker Desktop builds; `KSV-01010` (`PORT` key in `ConfigMap`) is a false positive; `KSV-0039` flags `LimitRange`; Kubernetes `Secret` objects are base64-encoded at rest in local etcd; Atlas IP Access List blocks backend readiness until current public IP is allowed.
3. **Trivy Filesystem (`2 Medium`):** `minimatch@10.2.6` inside dev-only `nodemon` (excluded in runtime containers via `npm ci --omit=dev`).
4. **Prowler (`55 FAIL`):** Frozen without live AWS mutation per strict `$0` spend & read-only `prowler-audit` role constraints.

---

## 15. Explain Why AWS Deployment Was Avoided (`₹0` Budget)

Running `terraform apply` for private EC2 + 3 SSM VPC Interface Endpoints (`~$21.60/mo`) + optional NAT Gateway (`~$32/mo+`), GuardDuty, Security Hub, AWS Config (`$0.003`/item), CloudWatch Alarms (`11–15`), and KMS CMKs would immediately create recurring AWS charges. All Terraform code was strictly validated locally (`fmt`, `validate`, read-only `plan: 45 to add`) and containerized runtime workloads were demonstrated at **`₹0`** on local Docker Desktop (`docker-desktop`).
