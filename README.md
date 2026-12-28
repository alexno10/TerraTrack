<div align="center">

<img src="docs/assets/terratrack-banner.svg" alt="TerraTrack: AWS Terraform network exposure, drift, and runtime assurance" width="1200" height="300">

**Know what Terraform plans. See what AWS runs. Verify what Flow Logs prove.**

[![CI](https://github.com/alexno10/TerraTrack/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/alexno10/TerraTrack/actions/workflows/ci.yml)
[![Go](https://img.shields.io/badge/Go-1.25%2B-00ADD8?logo=go&logoColor=white)](go.mod)
[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)

[Installation](#installation) | [Quickstart](#quickstart) | [GitHub Action](#github-action) | [Capabilities](#capabilities) | [How it works](#how-it-works) | [Documentation](#documentation) | [Contributing](#contributing)

</div>

---

## From plan to live AWS, with evidence

A Terraform plan describes intended configuration. State files record what Terraform believes it manages. Live AWS APIs expose what actually exists in the account. VPC Flow Logs show what network traffic is actually reaching your workloads.

Those four sources do not always agree.

**TerraTrack** is an agentless, read-only AWS Terraform assurance CLI that reconciles all four layers to detect effective public exposure, security-relevant drift, unused permissive rules, and missing Flow Log visibility. It starts offline, uses your existing read-only AWS credentials only when requested, and grades every finding as `confirmed`, `inferred`, or `not_verified`.

| Before apply | After apply | At runtime |
| :--- | :--- | :--- |
| Scan `plan.json` locally, resolving `after_unknown` references, NACLs, Prefix Lists, and ALB/NLB forwarding paths across modules. | Reconcile plan, state, and read-only live AWS VPC, EC2, RDS, ELBv2, ECS, and EKS resources. | Correlate VPC Flow Logs (offline JSON, CloudWatch Insights, S3 GZIP/Parquet, or Athena) with exposed ports. |
| `terratrack scan` | `terratrack compare` / `analyze` | `--runtime-evidence` / `--runtime-cw-log-group` / `--runtime-s3-bucket` / `--runtime-athena-database` |

> [!NOTE]
> TerraTrack is at CLI version **v0.2.0** (AWS single account, single region per invocation). It complements, rather than replaces, AWS IAM guardrails or runtime enforcement tools.

## Installation

Download a signed pre-built binary from [GitHub Releases](https://github.com/alexno10/TerraTrack/releases) and verify `checksums.txt.sigstore.json` with Cosign (see [docs/installation/download-guide.md](docs/installation/download-guide.md#download-signed-release-binaries)), or install from source on Linux or macOS with:

```bash
curl -fsSL https://raw.githubusercontent.com/alexno10/TerraTrack/main/install.sh | sh
```

See [docs/installation/download-guide.md](docs/installation/download-guide.md) for Cosign + SHA-256 verification, custom install locations, pinned revisions, Windows PowerShell builds, and building from source.

> [!TIP]
> Pre-built GitHub Release archives require no local Go toolchain. The [installer](install.sh) builds from source with [Go 1.25 or later](https://go.dev/dl/) and requires `curl` and `tar`. [Pin a revision](docs/installation/download-guide.md#choose-a-source-revision) for reproducible source installs.

## Quickstart

### Run your first scan

Verify your installation and scan one of the bundled fixtures locally. No AWS credentials, Terraform installation, or network access are required for `terratrack scan`.

```bash
terratrack version
git clone --depth 1 https://github.com/alexno10/TerraTrack.git
terratrack scan ./TerraTrack/testdata/fixtures/fresh-plan-unknowns/plan.json --fail-on none
```

The `fresh-plan-unknowns` fixture represents an unapplied plan where VPC, subnet, IGW, and security group IDs are unknown (`after_unknown: true`). TerraTrack resolves references in two passes and flags **TT-NET-001** (`CRITICAL`, `inferred`) on exposed port `tcp/5432`. With the default `--fail-on medium` threshold, this fixture exits with code `1`.

Sample `.tf` configurations are also available under [testdata/terraform/](testdata/terraform/README.md) (`exposed-rds`, `mitigated-sg`, `public-ec2-eip`, `private-secure`, `alb-private-ec2`, and `nacl-mitigated`) so you can run `terraform plan && terraform show -json` yourself.

Use these commands against your own Terraform stacks:

```bash
# 1. Generate plan JSON (no apply required)
terraform plan -out=tfplan
terraform show -json tfplan > plan.json

# 2. Pure offline static scan (zero AWS network calls)
terratrack scan plan.json

# 3. Export SARIF 2.1.0 for GitHub Code Scanning
terratrack scan plan.json --format sarif --no-timestamp > terratrack.sarif

# 4. Compare plan against state and read-only live AWS
terratrack compare plan.json --state terraform.tfstate --live --region us-east-1

# 5. Inspect live VPC posture + VPC Flow Logs via CloudWatch, S3, or Athena
terratrack analyze --live --region us-east-1 \
  --vpc-id vpc-0123456789abcdef0 \
  --runtime-cw-log-group /aws/vpc/flow-logs
```

No AWS call is ever attempted during `terratrack scan`. Live cloud inspection requires an explicit `--live` flag.

### See it in action

<img src="docs/assets/terratrack-demo.svg" alt="TerraTrack compare output showing confirmed CRITICAL TT-NET-003 on exposed RDS port 5432" width="1200" height="520">

*Formatted excerpt of real output from `testdata/fixtures/exposed-rds`: `TT-NET-003` confirms external `ACCEPT` traffic on `tcp/5432` and automatically supersedes `TT-NET-001`.*

## GitHub Action

TerraTrack includes a composite GitHub Action (`action.yml`) for PR gates, GitHub Security Code Scanning uploads, and scheduled posture checks.

```yaml
name: TerraTrack Plan Gate

on:
  pull_request:

permissions:
  contents: read
  security-events: write

jobs:
  terratrack:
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

See [docs/ci-integration.md](docs/ci-integration.md) for JSON output summaries, `.terratrack.yaml` suppressions in CI, `compare --live`, `analyze --live` with CloudWatch/S3/Athena Flow Logs, `doctor`, and Action output variables (`exit-code`, `report-path`, `findings-total`, `critical-count`, `high-count`).

## Capabilities

| Area | What TerraTrack checks |
| :--- | :--- |
| **Static plan analysis** | Recursive module traversal, `count`/`for_each` indexing, two-pass `after_unknown` resolution, and deletion/replacement handling. |
| **Effective reachability** | Main route table fallback, active IGW vs `blackhole` and Egress-Only IGW (`eigw-*`), Network ACLs (`aws_network_acl`), Managed Prefix List expansion (`pl-*`), EIP associations, `map_public_ip_on_launch`, and RDS subnet groups. |
| **Load balancers & workloads** | End-to-end internet-facing ALB/NLB -> Target Group -> ENI/instance forwarding path tracing, plus EC2, RDS, ECS services, and EKS public API server (`tcp/6443`) coverage. |
| **Topology-aware exposure** | Separates exposed sensitive ports (`TT-NET-001`) from private-only or NACL-mitigated permissive rules (`TT-NET-002`) to cut alert noise. |
| **Runtime traffic proof** | Confirms active external `ACCEPT` traffic (`TT-NET-003`, superseding `TT-NET-001`) and flags unused broad CIDRs (`TT-NET-004`) across offline JSON, CloudWatch Logs Insights, S3 (text/GZIP/Parquet), and Athena Flow Logs. |
| **Security-relevant drift** | Detects unapplied security fixes (`TT-DRIFT-001`), ClickOps shadow SG rules (`TT-DRIFT-002`), and unmanaged public exposure drift (`TT-DRIFT-003`). |
| **Observability gaps** | Flags VPCs/subnets missing active `ALL`/`ACCEPT` Flow Logs (`TT-OBS-001`) and enforces minimum Flow Log age (`created_at`). |
| **RDS ENI disambiguation** | Deterministically resolves RDS ENIs in live AWS and marks contended/ambiguous RDS ENIs `not_verified` rather than misattributing traffic. |
| **Configuration & suppressions** | Project-level [`.terratrack.yaml`](docs/configuration.md) for custom sensitive port policies, severity overrides, and time-bound auditable suppressions. |
| **Deterministic reporting** | Stable finding IDs, canonical JSON `v1`, SARIF 2.1.0 (`--format sarif`) for GitHub Code Scanning, compact terminal output, and fail-closed CI exit codes (`0` to `4`). |

<details>
<summary><strong>Live AWS checks and Flow Logs options</strong></summary>

### Read-only live reconciliation

```bash
terratrack doctor --region us-east-1
terratrack compare plan.json --state terraform.tfstate --live --region us-east-1
```

Live checks execute only read-only `Describe*`, `List*`, `ec2:GetManagedPrefixListEntries`, and `sts:GetCallerIdentity` calls, automatically scope `compare --live` to VPCs referenced in plan/state, and abort with exit code `2` if Terraform inputs and live AWS refer to different accounts or regions.

### Runtime Flow Log evidence

Pass an offline normalized JSON file (`schema_version: "v1"`):

```bash
terratrack compare plan.json --state terraform.tfstate --runtime-evidence flow-evidence.json
```

Query CloudWatch Logs Insights directly (strictly scoped to resolved target ENIs):

```bash
terratrack analyze --live --region us-east-1 \
  --runtime-cw-log-group /aws/vpc/flow-logs \
  --runtime-window 7d \
  --runtime-min-window 7d
```

Stream and aggregate VPC Flow Logs stored in Amazon S3 (plain text, `.gz` GZIP, or `.parquet` Parquet):

```bash
terratrack analyze --live --region us-east-1 \
  --runtime-s3-bucket my-vpc-flow-logs-bucket \
  --runtime-s3-prefix AWSLogs/123456789012/vpcflowlogs/us-east-1/ \
  --runtime-window 7d
```

Or run an ENI-scoped aggregated SQL query via Amazon Athena:

```bash
terratrack analyze --live --region us-east-1 \
  --runtime-athena-database flow_logs_db \
  --runtime-athena-table vpc_flow_logs \
  --runtime-athena-output s3://my-athena-results-bucket/terratrack/ \
  --runtime-athena-workgroup primary \
  --runtime-window 7d
```

See [docs/runtime-evidence-schema.md](docs/runtime-evidence-schema.md) and [docs/aws-iam-and-security.md](docs/aws-iam-and-security.md).

</details>

## How it works

<img src="docs/assets/terratrack-architecture.svg" alt="TerraTrack architecture showing four input adapters, canonical IR and topology graph, rule engine, and evidence-graded report" width="1200" height="560">

The command and flags determine which layers run. `terratrack scan` evaluates only the local `plan.json` file (plus optional `.terratrack.yaml`) and imports no AWS SDK packages.

### Evidence, not assumptions

| Verification status | Meaning |
| :--- | :--- |
| **`confirmed`** | Backed directly by live AWS state and/or valid VPC Flow Logs meeting coverage and minimum-window checks. |
| **`inferred`** | Reasoned from static Terraform plan/state topology without live AWS or runtime traffic proof. |
| **`not_verified`** | Required observation source was disabled, too young, ambiguous (such as contended RDS ENIs), or denied by IAM. |

Each rule also reports an execution status (`completed`, `skipped`, `not-applicable`, or `failed`). A failed required check never becomes a clean pass.

> [!IMPORTANT]
> TerraTrack evaluates a single AWS account and single region per invocation, and security group egress rules are out of scope. While topology checks evaluate route tables, Network ACLs, Managed Prefix Lists, ALB/NLB paths, and security group ingress rules, only `TT-NET-003` backed by VPC Flow Logs confirms end-to-end packet delivery.

## CLI reference

| Command | Purpose |
| :--- | :--- |
| `terratrack scan <plan.json>` | Pure offline static scan of a Terraform plan JSON (zero AWS network calls). |
| `terratrack compare <plan.json>` | Reconcile plan against state, optional live AWS (`--live`), and optional Flow Logs. |
| `terratrack analyze --live` | Analyze live AWS network posture and runtime assurance (optionally with `--plan` / `--state`). |
| `terratrack doctor` | Verify AWS identity, region, and read-only IAM permissions (plus optional CloudWatch, S3, or Athena probes). |
| `terratrack completion <shell>` | Generate shell completions (`bash`, `zsh`, `fish`, `powershell`). |
| `terratrack version` | Print the CLI version. |

Run `terratrack <command> --help` for the full flag list.

### Use in CI

```bash
terratrack scan plan.json --fail-on high --no-color
```

The default threshold is `medium` (or `severity.fail_on` in `.terratrack.yaml`). Set `--fail-on` to `critical`, `high`, `medium`, `low`, `info`, or `none`.

| Exit code | Meaning |
| :---: | :--- |
| `0` | All required checks completed; no findings at or above `--fail-on`. |
| `1` | All required checks completed; one or more findings meet or exceed `--fail-on`. |
| `2` | Invalid arguments/flags, corrupt input or config file, or account/region mismatch. |
| `3` | Operational error (AWS SDK init, credential, or network error). |
| `4` | Required check failed (`AccessDenied`, runtime Flow Log query error/timeout, or schema-invalid runtime evidence). |

Exit code precedence is strictly `2 > 3 > 4 > 1 > 0`. `--fail-on none` never suppresses exit code `4`.

For CI pipelines, `--output json --no-timestamp` writes byte-identical `schema_version: "v1"` JSON strictly to `stdout`, and `--format sarif --no-timestamp` writes deterministic SARIF 2.1.0, keeping warnings and errors on `stderr`:

```bash
terratrack scan plan.json -o json --no-timestamp > terratrack.json
jq '.summary' terratrack.json
```

## Documentation

| Guide | What you will find |
| :--- | :--- |
| [Installation](docs/installation.md) | Signed GitHub Release binaries, `install.sh`, custom paths, pinned revisions, source builds, and shell completion. |
| [Configuration (.terratrack.yaml)](docs/configuration.md) | Scoped time-bound suppressions, custom sensitive port policies, and severity overrides. |
| [Rule reference](docs/rules.md) | All 8 rules (`TT-NET`, `TT-DRIFT`, `TT-OBS`), custom port tiers, NACL/Prefix List/ALB/ECS/EKS coverage, and deduplication. |
| [Security & AWS IAM](docs/aws-iam-and-security.md) | Zero-network guarantee, least-privilege read-only IAM policy (including ELBv2, ECS, EKS, S3, and Athena), and `doctor` probes. |
| [CI/CD integration](docs/ci-integration.md) | GitHub Action workflows, SARIF Code Scanning upload, `.terratrack.yaml` in CI, S3/Athena Flow Logs, and JSON `v1` parsing. |
| [Runtime evidence schema](docs/runtime-evidence-schema.md) | Offline VPC Flow Logs `v1` JSON schema, defaults, and validation rules. |
| [Architecture](docs/ARCHITECTURE.md) | System design, ingestion pipeline, canonical IR, correlation engine, and v0.2.0 boundaries. |
| [Releasing & verification](RELEASING.md) | Release versioning, GoReleaser workflow, and Cosign / SHA-256 verification steps. |
| [Sample Terraform configs](testdata/terraform/README.md) | Standalone `.tf` scenarios (`exposed-rds`, `mitigated-sg`, `public-ec2-eip`, `private-secure`, `alb-private-ec2`, `nacl-mitigated`). |
| [Contributing](CONTRIBUTING.md) | Local development workflow, testing commands, and contribution principles. |

## Safety by design

- `terratrack scan` never imports AWS SDK packages or opens network connections (enforced by AST tests in CI).
- Live inspection uses only read-only `Describe*`, `List*`, `ec2:GetManagedPrefixListEntries`, `sts:GetCallerIdentity`, and opt-in CloudWatch Logs, S3, or Athena Flow Log query APIs.
- No agents, Lambda collectors, or persistent resources are installed into AWS.
- Cross-account and cross-region mismatches abort with exit code `2` before drift or Flow Log evaluation.
- Missing permissions, disabled Flow Logs, and ambiguous RDS ENI ownership surface explicitly rather than producing false passes.

## Contributing

Bug reports, real-world Terraform plan edge cases, AWS networking expertise, and tests are welcome. For substantial changes, open an issue first to discuss the approach.

```bash
go mod verify
go vet ./...
go test -mod=readonly -race ./...
```

[Open an issue](https://github.com/alexno10/TerraTrack/issues/new) | [View pull requests](https://github.com/alexno10/TerraTrack/pulls) | [Read CONTRIBUTING.md](CONTRIBUTING.md)

## License

TerraTrack is licensed under the [Apache License 2.0](LICENSE).
