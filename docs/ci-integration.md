# CI/CD Integration Guide

TerraTrack is built for deterministic, fail-closed CI pipelines. All machine-readable output (`json` or `sarif`) goes to `stdout`, while warnings, denied IAM actions, and errors go strictly to `stderr`.

## Exit Code Contract

Precedence order (highest to lowest): `2 > 3 > 4 > 1 > 0`.

| Code | Meaning | Recommended CI Action |
| :---: | :--- | :--- |
| `0` | Clean pass (all required checks completed; no findings `>= --fail-on`) | Allow merge / pass stage. |
| `1` | Policy threshold exceeded (findings `>= --fail-on`) | Block PR or fail security gate and surface findings. |
| `2` | Invalid CLI usage, corrupt input or `.terratrack.yaml` config file, or account/region mismatch | Fix pipeline flags, config syntax, plan generation, or AWS target config. |
| `3` | Operational error (credentials, network, AWS client init) | Retry or fix runner IAM/network setup. |
| `4` | Assurance incomplete (failed required check: `AccessDenied`, Flow Log query timeout/error, malformed runtime JSON) | Do not treat as a clean pass; inspect `stderr` and `checks[]` where `status == "failed"`. |

`--fail-on none` suppresses exit code `1` for report-only pipelines, while preserving exit codes `2`, `3`, and `4` so broken checks never pass silently.

## GitHub Action (`action.yml`)

TerraTrack ships a ready-to-use composite GitHub Action at the repository root. Pin it to a tagged release such as `alexno10/TerraTrack@v0.2.0` (or a full commit SHA).

### 1. Pull Request Offline Plan Gate with JSON Summary (Zero AWS Credentials)

```yaml
name: TerraTrack PR Scan

on:
  pull_request:

permissions:
  contents: read

jobs:
  terratrack-scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1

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
        uses: alexno10/TerraTrack@v0.2.0
        with:
          command: scan
          plan: plan.json
          fail-on: high
          output: json
          no-timestamp: "true"
          report-file: terratrack-report.json
```

### 2. SARIF Upload to GitHub Code Scanning

Run TerraTrack with `format: sarif` (CLI `--format sarif`) and upload the resulting SARIF 2.1.0 report with `github/codeql-action/upload-sarif`. Guard the upload step with `if: ${{ !cancelled() && hashFiles('terratrack.sarif') != '' }}` so findings that cause exit code `1` still publish alerts to the **Security > Code scanning** tab.

```yaml
name: TerraTrack Code Scanning

on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read
  security-events: write

jobs:
  terratrack-sarif:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1

      - uses: hashicorp/setup-terraform@v3
        with:
          terraform_wrapper: false

      - name: Generate Terraform Plan JSON
        run: |
          terraform init -backend=false
          terraform plan -out=tfplan
          terraform show -json tfplan > plan.json

      - name: Run TerraTrack (SARIF)
        uses: alexno10/TerraTrack@v0.2.0
        with:
          command: scan
          plan: plan.json
          fail-on: high
          format: sarif
          no-timestamp: "true"
          report-file: terratrack.sarif

      - name: Upload SARIF to GitHub Code Scanning
        if: ${{ !cancelled() && hashFiles('terratrack.sarif') != '' }}
        uses: github/codeql-action/upload-sarif@536ab0cf61cdc964bbc218ac93b5274e7c297b2c # v4
        with:
          sarif_file: terratrack.sarif
          category: terratrack
```

### 3. Using `.terratrack.yaml` Suppressions and Port Policies in CI

`scan`, `compare`, and `analyze` automatically discover `.terratrack.yaml` (or `.terratrack.yml`) in the working directory. See [docs/configuration.md](configuration.md) for the full schema.

- Pass `config: path/to/.terratrack.yaml` (`--config`) when storing a shared security policy in a subdirectory or central path.
- Pass `no-config: "true"` (`--no-config`) in enforcement jobs that must ignore repository-local overrides or suppressions.
- Active suppressions are recorded in `suppressed_findings[]` (JSON) and emitted as native SARIF `suppressions` (`kind: "inSource"`, `status: "accepted"`).
- Expired suppressions never silence findings and emit deterministic warnings on `stderr`, JSON `warnings[]`, and SARIF `invocations[0].toolExecutionNotifications`.

```yaml
      - name: Run TerraTrack with Explicit Policy File
        uses: alexno10/TerraTrack@v0.2.0
        with:
          command: scan
          plan: plan.json
          config: security/.terratrack.yaml
          fail-on: medium
          format: sarif
          no-timestamp: "true"
          report-file: terratrack.sarif
```

### 4. Pull Request Drift & Live Reconciliation (`compare --live`)

Requires an OIDC-assumed read-only AWS role matching the IAM policy in [docs/aws-iam-and-security.md](aws-iam-and-security.md):

```yaml
      - name: Reconcile Plan, State, and Live AWS
        uses: alexno10/TerraTrack@v0.2.0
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

### 5. Scheduled Live Posture & Flow Logs Audits (`analyze --live`)

#### CloudWatch Logs Insights

```yaml
      - name: Verify Read-Only Permissions (CloudWatch)
        uses: alexno10/TerraTrack@v0.2.0
        with:
          command: doctor
          region: us-east-1
          runtime-cw-log-group: /aws/vpc/flow-logs

      - name: Run Live Posture and CloudWatch Flow Logs Audit
        uses: alexno10/TerraTrack@v0.2.0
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

#### Amazon S3 Flow Logs (Plain Text, GZIP, or Parquet)

```yaml
      - name: Verify Read-Only Permissions (S3)
        uses: alexno10/TerraTrack@v0.2.0
        with:
          command: doctor
          region: us-east-1
          runtime-s3-bucket: my-vpc-flow-logs-bucket
          runtime-s3-prefix: AWSLogs/123456789012/vpcflowlogs/us-east-1/

      - name: Run Live Posture and S3 Flow Logs Audit
        uses: alexno10/TerraTrack@v0.2.0
        with:
          command: analyze
          live: "true"
          region: us-east-1
          vpc-id: vpc-0123456789abcdef0
          runtime-s3-bucket: my-vpc-flow-logs-bucket
          runtime-s3-prefix: AWSLogs/123456789012/vpcflowlogs/us-east-1/
          runtime-window: 7d
          runtime-min-window: 7d
          fail-on: medium
          output: json
          no-timestamp: "true"
          report-file: terratrack-s3-posture.json
```

#### Amazon Athena Flow Logs

```yaml
      - name: Verify Read-Only Permissions (Athena)
        uses: alexno10/TerraTrack@v0.2.0
        with:
          command: doctor
          region: us-east-1
          runtime-athena-database: flow_logs_db
          runtime-athena-workgroup: primary

      - name: Run Live Posture and Athena Flow Logs Audit
        uses: alexno10/TerraTrack@v0.2.0
        with:
          command: analyze
          live: "true"
          region: us-east-1
          vpc-id: vpc-0123456789abcdef0
          runtime-athena-database: flow_logs_db
          runtime-athena-table: vpc_flow_logs
          runtime-athena-output: s3://my-athena-results-bucket/terratrack/
          runtime-athena-workgroup: primary
          runtime-window: 7d
          runtime-min-window: 7d
          fail-on: medium
          format: sarif
          no-timestamp: "true"
          report-file: terratrack-athena-posture.sarif
```

### Action Inputs & Outputs

- **Inputs:**
  - Core: `command` (`scan`, `compare`, `analyze`, `doctor`), `plan`, `state`, `live`, `region`, `profile`, `vpc-id`.
  - Configuration: `config` (`--config`), `no-config` (`--no-config`).
  - Runtime Flow Logs: `runtime-evidence`, `runtime-cw-log-group`, `runtime-s3-bucket`, `runtime-s3-prefix`, `runtime-athena-database`, `runtime-athena-table`, `runtime-athena-output`, `runtime-athena-workgroup`, `runtime-window`, `runtime-min-window`, `runtime-cw-timeout`.
  - Reporting & execution: `fail-on`, `output` (`text`, `json`, `sarif`), `format` (alias for `output`: `text`, `json`, `sarif`), `compact`, `no-timestamp`, `report-file`, `summary`, `go-version`.
- **Outputs:** `exit-code`, `report-path`, `findings-total`, `critical-count`, `high-count`.
- When `format` is set on `scan`, `compare`, or `analyze`, it takes precedence over `output` (for `doctor`, use `output: text` or `output: json`).
- When JSON output is selected (`output: json` or `format: json`), `command != doctor`, and `summary: "true"` is set, the action appends a concise Markdown summary table to `$GITHUB_STEP_SUMMARY` and populates `findings-total`, `critical-count`, and `high-count`, while preserving TerraTrack's exact exit code (`0`, `1`, `2`, `3`, or `4`).

## Working with JSON (`v1`) and SARIF (`2.1.0`) Output

With `-o json --no-timestamp` or `--format sarif --no-timestamp`, repeated runs on identical inputs produce byte-identical output sorted by severity descending, rule ID ascending, resource address ascending, and title ascending.

Inspecting a JSON `v1` report with `jq`:

```bash
# List failed required checks (exit code 4 diagnostics)
jq '.checks[] | select(.status == "failed")' terratrack-report.json

# List confirmed CRITICAL findings
jq '.findings[] | select(.severity == "critical" and .verification_status == "confirmed")' terratrack-report.json

# Inspect active suppressions and expired-suppression warnings
jq '{suppressed: (.suppressed_findings // [] | length), warnings: (.warnings // [])}' terratrack-report.json

# Check summary counters
jq '.summary' terratrack-report.json
```

Inspecting a SARIF 2.1.0 report with `jq`:

```bash
# Verify SARIF schema version and count emitted results
jq '{version: .version, results: (.runs[0].results | length), successful: .runs[0].invocations[0].executionSuccessful}' terratrack.sarif
```

For air-gapped or offline runtime verification pipelines, generate a normalized `v1` Flow Log payload per [docs/runtime-evidence-schema.md](runtime-evidence-schema.md) and pass `--runtime-evidence <file>`.
