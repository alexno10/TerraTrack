# CI/CD Integration Guide

TerraTrack is built for deterministic, fail-closed CI pipelines. All machine-readable output goes to `stdout`, while warnings, denied IAM actions, and errors go strictly to `stderr`.

## Exit Code Contract

Precedence order (highest to lowest): `2 > 3 > 4 > 1 > 0`.

| Code | Meaning | Recommended CI Action |
| :---: | :--- | :--- |
| `0` | Clean pass (all required checks completed; no findings `>= --fail-on`) | Allow merge / pass stage. |
| `1` | Policy threshold exceeded (findings `>= --fail-on`) | Block PR or fail security gate and surface findings. |
| `2` | Invalid CLI usage, corrupt input file, or account/region mismatch | Fix pipeline flags, plan generation, or AWS target config. |
| `3` | Operational error (credentials, network, AWS client init) | Retry or fix runner IAM/network setup. |
| `4` | Assurance incomplete (failed required check: `AccessDenied`, CW timeout, malformed runtime JSON) | Do not treat as a clean pass; inspect `stderr` and `checks[]` where `status == "failed"`. |

`--fail-on none` suppresses exit code `1` for report-only pipelines, while preserving exit codes `2`, `3`, and `4` so broken checks never pass silently.

## GitHub Action (`action.yml`)

TerraTrack ships a ready-to-use composite GitHub Action at the repository root. Reference `alexno10/TerraTrack@main` (or a tagged release such as `alexno10/TerraTrack@v0.1.0` once published).

### 1. Pull Request Offline Plan Gate (Zero AWS Credentials)

```yaml
name: TerraTrack PR Scan

on:
  pull_request:

jobs:
  terratrack-scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - uses: hashicorp/setup-terraform@v3
        with:
          terraform_wrapper: false

      - name: Generate Terraform Plan JSON
        run: |
          terraform init -backend=false
          terraform plan -out=tfplan
          terraform show -json tfplan > plan.json

      - name: Run TerraTrack Scan
        id: terratrack
        uses: alexno10/TerraTrack@main
        with:
          command: scan
          plan: plan.json
          fail-on: high
          output: json
          no-timestamp: "true"
          report-file: terratrack-report.json
```

### 2. Pull Request Drift & Live Reconciliation (`compare --live`)

Requires an OIDC-assumed read-only AWS role matching the IAM policy in [docs/aws-iam-and-security.md](aws-iam-and-security.md):

```yaml
      - name: Reconcile Plan, State, and Live AWS
        uses: alexno10/TerraTrack@main
        with:
          command: compare
          plan: plan.json
          state: terraform.tfstate
          live: "true"
          region: us-east-1
          fail-on: medium
          output: json
          no-timestamp: "true"
          report-file: terratrack-compare.json
```

### 3. Scheduled Live Posture & Flow Logs Audit (`analyze --live`)

```yaml
      - name: Verify Read-Only Permissions
        uses: alexno10/TerraTrack@main
        with:
          command: doctor
          region: us-east-1
          runtime-cw-log-group: /aws/vpc/flow-logs

      - name: Run Live Posture and Runtime Assurance
        uses: alexno10/TerraTrack@main
        with:
          command: analyze
          live: "true"
          region: us-east-1
          vpc-id: vpc-0123456789abcdef0
          runtime-cw-log-group: /aws/vpc/flow-logs
          runtime-window: 7d
          runtime-min-window: 7d
          fail-on: medium
          output: json
          no-timestamp: "true"
          report-file: terratrack-posture.json
```

### Action Inputs & Outputs

- **Inputs:** `command`, `plan`, `state`, `live`, `region`, `profile`, `vpc-id`, `runtime-evidence`, `runtime-cw-log-group`, `runtime-window`, `runtime-min-window`, `runtime-cw-timeout`, `fail-on`, `output`, `compact`, `no-timestamp`, `report-file`, `summary`, `go-version`.
- **Outputs:** `exit-code`, `report-path`, `findings-total`, `critical-count`, `high-count`.
- When `output: json` and `summary: "true"` are set, the action appends a concise Markdown summary table to `$GITHUB_STEP_SUMMARY` while preserving TerraTrack's exact exit code (`0`, `1`, `2`, `3`, or `4`).

## Working with JSON Output (`v1`)

With `-o json --no-timestamp`, repeated runs on identical inputs produce byte-identical JSON sorted by severity descending, rule ID ascending, resource address ascending, and title ascending.

Inspecting a report with `jq`:

```bash
# List failed required checks (exit code 4 diagnostics)
jq '.checks[] | select(.status == "failed")' terratrack-report.json

# List confirmed CRITICAL findings
jq '.findings[] | select(.severity == "critical" and .verification_status == "confirmed")' terratrack-report.json

# Check summary counters
jq '.summary' terratrack-report.json
```

For air-gapped or offline runtime verification pipelines, generate a normalized `v1` Flow Log payload per [docs/runtime-evidence-schema.md](runtime-evidence-schema.md) and pass `--runtime-evidence <file>`.
