# AWS OIDC Setup Guide for GitHub Actions Prowler (`cloud-security.yml`)

- **Workflow:** [`.github/workflows/cloud-security.yml`](../../../.github/workflows/cloud-security.yml)
- **Trigger:** `workflow_dispatch` (manual execution only, avoiding unexpected scan noise on code/documentation pushes)
- **Region:** `ap-south-1` (Mumbai)
- **Cost:** **`₹0 / $0`** (IAM Identity Providers, IAM Roles, and GitHub OIDC federation are free AWS IAM features; Prowler performs read-only API calls only and never enables GuardDuty, Security Hub, AWS Config, or Inspector2)

---

## 1. Current AWS Account Check (`prowler-audit` Read-Only Inspection)

Inspected via read-only SSO profile `prowler-audit`:
- `aws iam list-open-id-connect-providers`: **`OpenIDConnectProviderList: []`** (no GitHub OIDC identity provider configured yet).
- `aws iam list-roles`: Only IAM Identity Center SSO role (`AWSReservedSSO_ProwlerAudit_<sso-hash>`) exists — no GitHub Actions assumable role exists yet.

Therefore, until you complete Steps 2–4 below manually in your AWS account and GitHub repository settings, `.github/workflows/cloud-security.yml` fails closed as **BLOCKED** rather than fabricating Prowler results.

---

## 2. Step A – Create the AWS IAM OIDC Identity Provider (`$0`)

1. Open **AWS Console → IAM → Identity providers → Add provider**.
2. Choose **OpenID Connect**:
   - **Provider URL:** `https://token.actions.githubusercontent.com`
   - **Audience:** `sts.amazonaws.com`
3. Confirm and create the provider (`arn:aws:iam::<YOUR_AWS_ACCOUNT_ID>:oidc-provider/token.actions.githubusercontent.com`).

---

## 3. Step B – Create a Read-Only IAM Role Restricted to This Repo & Branch (`$0`)

1. Create an IAM role named `LoanTrackerGitHubProwlerReadOnlyRole`.
2. Attach **only AWS read-only audit managed policies** (never `AdministratorAccess`):
   - `arn:aws:iam::aws:policy/SecurityAudit`
   - `arn:aws:iam::aws:policy/job-function/ViewOnlyAccess`
3. Set the **Trust Policy** to restrict federation strictly to `ibrahimarshath/LoanTracker-SecurityAudit` on `main` (replacing `<YOUR_AWS_ACCOUNT_ID>` with your 12-digit AWS account ID):

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": {
        "Federated": "arn:aws:iam::<YOUR_AWS_ACCOUNT_ID>:oidc-provider/token.actions.githubusercontent.com"
      },
      "Action": "sts:AssumeRoleWithWebIdentity",
      "Condition": {
        "StringEquals": {
          "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
          "token.actions.githubusercontent.com:sub": [
            "repo:ibrahimarshath/LoanTracker-SecurityAudit:ref:refs/heads/main",
            "repo:ibrahimarshath/LoanTracker-SecurityAudit:environment:cloud-security"
          ]
        }
      }
    }
  ]
}
```

> **Note on `Condition.sub`:** Including both `ref:refs/heads/main` and `environment:cloud-security` ensures OIDC works whether you run `.github/workflows/cloud-security.yml` with the `cloud-security` GitHub environment enabled or directly from `main`.

---

## 4. Step C – Configure GitHub Actions `AWS_ROLE_ARN`

1. In GitHub repository `ibrahimarshath/LoanTracker-SecurityAudit`:
   - Go to **Settings → Secrets and variables → Actions** (or **Settings → Environments → `cloud-security`**).
   - Under **Variables** (or **Secrets**), add:
     - **Name:** `AWS_ROLE_ARN`
     - **Value:** `arn:aws:iam::<YOUR_AWS_ACCOUNT_ID>:role/LoanTrackerGitHubProwlerReadOnlyRole`

---

## 5. Step D – Trigger the Scan & Download Reports

1. Open **GitHub → Actions → AWS Cloud Security Assessment (LoanTracker A5)**.
2. Click **Run workflow** (`branch: main`, `aws_region: ap-south-1`, `scan_scope: loantracker-core` or `full-region`).
3. After completion, review the severity/service table in the **Workflow Run Summary** and download **`prowler-cloud-report`** containing `.csv`, `.html`, and `.ocsf.json` reports.
