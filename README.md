<div align="center">

<img src="docs/assets/terratrack-banner.svg" alt="TerraTrack: AWS Terraform network exposure, drift, and runtime assurance" width="1200" height="300">

**Know what Terraform plans. See what AWS runs. Verify what Flow Logs prove.**

[![CI](https://github.com/alexno10/TerraTrack/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/alexno10/TerraTrack/actions/workflows/ci.yml)
[![Go](https://img.shields.io/badge/Go-1.24%2B-00ADD8?logo=go&logoColor=white)](go.mod)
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
| Scan `plan.json` locally, resolving `after_unknown` references across modules. | Reconcile plan, state, and read-only live AWS VPC/EC2/RDS resources. | Correlate VPC Flow Logs (offline JSON or CloudWatch Insights) with exposed ports. |
| `terratrack scan` | `terratrack compare` / `analyze` | `--runtime-evidence` / `--runtime-cw-log-group` |

> [!NOTE]
> TerraTrack is at CLI version **v0.1.0** (AWS single account, single region per invocation). It complements, rather than replaces, AWS Network ACLs, IAM guardrails, or runtime enforcement tools.

## Installation

Install TerraTrack on Linux or macOS with:

```bash
curl -fsSL https://raw.githubusercontent.com/alexno10/TerraTrack/main/install.sh | sh
```

See [docs/installation/download-guide.md](docs/installation/download-guide.md) for custom install locations, pinned revisions, Windows PowerShell builds, and building from source.

> [!TIP]
> The [installer](install.sh) builds TerraTrack with [Go 1.24 or later](https://go.dev/dl/) and requires `curl` and `tar`. It builds from `main` by default. [Pin a revision](docs/installation/download-guide.md#choose-a-source-revision) for reproducible installs.

## Quickstart

### Run your first scan

Verify your installation and scan one of the bundled fixtures locally. No AWS credentials, Terraform installation, or network access are required for `terratrack scan`.

```bash
terratrack version
git clone --depth 1 https://github.com/alexno10/TerraTrack.git
terratrack scan ./TerraTrack/testdata/fixtures/fresh-plan-unknowns/plan.json --fail-on none
```

The `fresh-plan-unknowns` fixture represents an unapplied plan where VPC, subnet, IGW, and security group IDs are unknown (`after_unknown: true`). TerraTrack resolves references in two passes and flags **TT-NET-001** (`CRITICAL`, `inferred`) on exposed port `tcp/5432`. With the default `--fail-on medium` threshold, this fixture exits with code `1`.

Sample `.tf` configurations are also available under [testdata/terraform/](testdata/terraform/README.md) (`exposed-rds`, `mitigated-sg`, `public-ec2-eip`, and `private-secure`) so you can run `terraform plan && terraform show -json` yourself.

Use these commands against your own Terraform stacks:

```bash
# 1. Generate plan JSON (no apply required)
terraform plan -out=tfplan
terraform show -json tfplan > plan.json

# 2. Pure offline static scan (zero AWS network calls)
terratrack scan plan.json

# 3. Compare plan against state and read-only live AWS
terratrack compare plan.json --state terraform.tfstate --live --region us-east-1

# 4. Inspect live VPC posture + VPC Flow Logs via CloudWatch Logs Insights
terratrack analyze --live --region us-east-1 \
  --vpc-id vpc-0123456789abcdef0 \
  --runtime-cw-log-group /aws/vpc/flow-logs
```

No AWS call is ever attempted during `terratrack scan`. Live cloud inspection requires an explicit `--live` flag.

### See it in action

<img src="docs/assets/terratrack-demo.svg" alt="TerraTrack compare output showing confirmed CRITICAL TT-NET-003 on exposed RDS port 5432" width="1200" height="520">

*Formatted excerpt of real output from `testdata/fixtures/exposed-rds`: `TT-NET-003` confirms external `ACCEPT` traffic on `tcp/5432` and automatically supersedes `TT-NET-001`.*

## GitHub Action

TerraTrack includes a composite GitHub Action (`action.yml`) for PR gates and scheduled posture checks.

```yaml
name: TerraTrack Plan Gate

on:
  pull_request:

jobs:
  terratrack:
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

      - name: Run TerraTrack
        uses: alexno10/TerraTrack@main
        with:
          command: scan
          plan: plan.json
          fail-on: high
          output: json
          no-timestamp: "true"
          report-file: terratrack-report.json
```

See [docs/ci-integration.md](docs/ci-integration.md) for `compare --live`, `analyze --live`, `doctor`, and Action output variables (`exit-code`, `report-path`, `findings-total`, `critical-count`, `high-count`).

## Capabilities

| Area | What TerraTrack checks |
| :--- | :--- |
| **Static plan analysis** | Recursive module traversal, `count`/`for_each` indexing, two-pass `after_unknown` resolution, and deletion/replacement handling. |
| **Effective reachability** | Main route table fallback, active IGW vs `blackhole` and Egress-Only IGW (`eigw-*`), EIP associations, `map_public_ip_on_launch`, and RDS subnet groups. |
| **Topology-aware exposure** | Separates exposed sensitive ports (`TT-NET-001`) from private-only mitigated permissive rules (`TT-NET-002`) to cut alert noise. |
| **Runtime traffic proof** | Confirms active external `ACCEPT` traffic (`TT-NET-003`, superseding `TT-NET-001`) and flags unused broad CIDRs (`TT-NET-004`) with return-traffic and overlapping-rule filtering. |
| **Security-relevant drift** | Detects unapplied security fixes (`TT-DRIFT-001`), ClickOps shadow SG rules (`TT-DRIFT-002`), and unmanaged public exposure drift (`TT-DRIFT-003`). |
| **Observability gaps** | Flags VPCs/subnets missing active `ALL`/`ACCEPT` Flow Logs (`TT-OBS-001`) and enforces minimum Flow Log age (`created_at`). |
| **RDS ENI disambiguation** | Deterministically resolves RDS ENIs in live AWS and marks contended/ambiguous RDS ENIs `not_verified` rather than misattributing traffic. |
| **Deterministic reporting** | Stable finding IDs, canonical JSON `v1` (`--no-timestamp`), compact terminal output, and fail-closed CI exit codes (`0` to `4`). |

<details>
<summary><strong>Live AWS checks and Flow Logs options</strong></summary>

### Read-only live reconciliation

```bash
terratrack doctor --region us-east-1
terratrack compare plan.json --state terraform.tfstate --live --region us-east-1
```

Live checks execute only read-only `Describe*` and `sts:GetCallerIdentity` calls, automatically scope `compare --live` to VPCs referenced in plan/state, and abort with exit code `2` if Terraform inputs and live AWS refer to different accounts or regions.

### Runtime Flow Log evidence

Pass an offline normalized JSON file (`schema_version: "v1"`):

```bash
terratrack compare plan.json --state terraform.tfstate --runtime-evidence flow-evidence.json
```

Or query CloudWatch Logs Insights directly (strictly scoped to resolved target ENIs):

```bash
terratrack analyze --live --region us-east-1 \
  --runtime-cw-log-group /aws/vpc/flow-logs \
  --runtime-window 7d \
  --runtime-min-window 7d
```

See [docs/runtime-evidence-schema.md](docs/runtime-evidence-schema.md) and [docs/aws-iam-and-security.md](docs/aws-iam-and-security.md).

</details>

## How it works

<img src="docs/assets/terratrack-architecture.svg" alt="TerraTrack architecture showing four input adapters, canonical IR and topology graph, rule engine, and evidence-graded report" width="1200" height="560">

The command and flags determine which layers run. `terratrack scan` evaluates only the local `plan.json` file and imports no AWS SDK packages.

### Evidence, not assumptions

| Verification status | Meaning |
| :--- | :--- |
| **`confirmed`** | Backed directly by live AWS state and/or valid VPC Flow Logs meeting coverage and minimum-window checks. |
| **`inferred`** | Reasoned from static Terraform plan/state topology without live AWS or runtime traffic proof. |
| **`not_verified`** | Required observation source was disabled, too young, ambiguous (such as contended RDS ENIs), or denied by IAM. |

Each rule also reports an execution status (`completed`, `skipped`, `not-applicable`, or `failed`). A failed required check never becomes a clean pass.

> [!IMPORTANT]
> Network ACLs (`aws_network_acl`), Prefix List CIDR expansion (`pl-*`), and security group egress rules are out of scope in v0.1.0. `TT-NET-001` proves routing, public addressing, and security group exposure; only `TT-NET-003` backed by Flow Logs confirms end-to-end packet delivery.

## CLI reference

| Command | Purpose |
| :--- | :--- |
| `terratrack scan <plan.json>` | Pure offline static scan of a Terraform plan JSON (zero AWS network calls). |
| `terratrack compare <plan.json>` | Reconcile plan against state, optional live AWS (`--live`), and optional Flow Logs. |
| `terratrack analyze --live` | Analyze live AWS network posture and runtime assurance (optionally with `--plan` / `--state`). |
| `terratrack doctor` | Verify AWS identity, region, and read-only IAM permissions using small paginated probes. |
| `terratrack completion <shell>` | Generate shell completions (`bash`, `zsh`, `fish`, `powershell`). |
| `terratrack version` | Print the CLI version. |

Run `terratrack <command> --help` for the full flag list.

### Use in CI

```bash
terratrack scan plan.json --fail-on high --no-color
```

The default threshold is `medium`. Set `--fail-on` to `critical`, `high`, `medium`, `low`, `info`, or `none`.

| Exit code | Meaning |
| :---: | :--- |
| `0` | All required checks completed; no findings at or above `--fail-on`. |
| `1` | All required checks completed; one or more findings meet or exceed `--fail-on`. |
| `2` | Invalid arguments/flags, corrupt input file, or account/region mismatch. |
| `3` | Operational error (AWS SDK init, credential, or network error). |
| `4` | Required check failed (`AccessDenied`, CloudWatch timeout/error, or schema-invalid runtime evidence). |

Exit code precedence is strictly `2 > 3 > 4 > 1 > 0`. `--fail-on none` never suppresses exit code `4`.

For CI pipelines, `--output json --no-timestamp` writes byte-identical `schema_version: "v1"` JSON strictly to `stdout`, keeping warnings and errors on `stderr`:

```bash
terratrack scan plan.json -o json --no-timestamp > terratrack.json
jq '.summary' terratrack.json
```

## Documentation

| Guide | What you will find |
| :--- | :--- |
| [Installation](docs/installation.md) | `install.sh`, custom paths, pinned revisions, source builds, and shell completion. |
| [Rule reference](docs/rules.md) | All 8 rules (`TT-NET`, `TT-DRIFT`, `TT-OBS`), port tiers, check matrix, and deduplication. |
| [Security & AWS IAM](docs/aws-iam-and-security.md) | Zero-network guarantee, least-privilege read-only IAM policy, and `doctor` probes. |
| [CI/CD integration](docs/ci-integration.md) | GitHub Action workflows, exit code handling, and JSON `v1` parsing with `jq`. |
| [Runtime evidence schema](docs/runtime-evidence-schema.md) | Offline VPC Flow Logs `v1` JSON schema, defaults, and validation rules. |
| [Architecture](docs/ARCHITECTURE.md) | System design, ingestion pipeline, canonical IR, correlation engine, and v0.1.0 boundaries. |
| [Sample Terraform configs](testdata/terraform/README.md) | Standalone `.tf` scenarios (`exposed-rds`, `mitigated-sg`, `public-ec2-eip`, `private-secure`). |
| [Contributing](CONTRIBUTING.md) | Local development workflow, testing commands, and contribution principles. |

## Safety by design

- `terratrack scan` never imports AWS SDK packages or opens network connections (enforced by AST tests in CI).
- Live inspection uses only read-only `Describe*`, `sts:GetCallerIdentity`, and opt-in CloudWatch Logs query APIs.
- No agents, Lambda collectors, or persistent resources are installed into AWS.
- Cross-account and cross-region mismatches abort with exit code `2` before drift or CloudWatch evaluation.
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
