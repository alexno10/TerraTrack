# TerraTrack Architecture

TerraTrack is a single-binary, agentless, read-only Go CLI (`v0.1.0`) that reconciles four independent sources of truth for AWS Terraform networking and workload exposure:

1. **Declared Intent:** Terraform plan JSON (`terraform show -json`).
2. **Recorded State:** Local `terraform.tfstate` (v4) or `prior_state` embedded in `plan.json`.
3. **Live Cloud State:** Read-only AWS SDK v2 APIs (`--live`).
4. **Runtime Evidence:** VPC Flow Logs via normalized offline JSON (`--runtime-evidence`) or CloudWatch Logs Insights (`--runtime-cw-log-group`).

![TerraTrack four-layer architecture pipeline](assets/terratrack-architecture.svg)

## Core Invariants

- **Zero-network static scan:** `terratrack scan` never initializes AWS clients or makes network calls. An AST import test in `test/integration/cli_test.go` enforces that `internal/cli/scan.go`, `internal/model`, `internal/graph`, `internal/rules`, `internal/engine`, and `internal/report` never import `internal/ingest/aws` or `github.com/aws/*`.
- **Strictly read-only live inspection:** Live collectors invoke only `sts:GetCallerIdentity`, `ec2:Describe*`, `rds:Describe*`, and opt-in CloudWatch Logs query APIs. TerraTrack never mutates AWS resources or Terraform state and never deploys agents or collectors.
- **Evidence over assumptions:** Every finding carries an explicit verification grade (`confirmed`, `inferred`, or `not_verified`).
- **Fail-closed assurance:** Any failed required check (denied IAM action, CloudWatch query error/timeout, or schema-invalid runtime payload) downgrades dependent findings to `not_verified` and forces exit code `4`, even when `--fail-on none` is set.

## Package Structure

| Package | Responsibility |
| :--- | :--- |
| `main.go` | Process entry point delegating to `internal/cli`. |
| `internal/cli` | Cobra commands (`scan`, `compare`, `analyze`, `doctor`, `version`, `completion`), flag validation, stream routing (`stdout` vs `stderr`), and exit code mapping. |
| `internal/model` | Canonical Intermediate Representation (IR): `NetworkTopology`, `SecurityGroupModel`, `IngressRule`, `WorkloadModel`, `FlowObservation`, `FlowLogCoverage`, `CheckResult`, `Finding`, and `Report`. |
| `internal/ingest/tfplan` | Parses `terraform show -json`, walks nested `child_modules`, preserves `count`/`for_each` addresses, tracks `before`/`after` diffs, and resolves `after_unknown` references in two passes. |
| `internal/ingest/tfstate` | Parses Terraform state v4 JSON and extracts the Cloud ID to Terraform address bridge. |
| `internal/ingest/aws` | Read-only AWS SDK v2 collectors for EC2, RDS, EIPs, Flow Logs, STS identity, and minimal paginated `doctor` probes. |
| `internal/ingest/runtime` | Validates and loads offline `v1` runtime evidence JSON files and executes ENI-scoped CloudWatch Logs Insights queries. |
| `internal/graph` | Evaluates effective subnet reachability, security group rule coverage, and workload public addressing over the canonical IR. |
| `internal/rules` | Implements the 8 assurance rules: `TT-NET-001..004`, `TT-DRIFT-001..003`, and `TT-OBS-001`. |
| `internal/engine` | Orchestrates cross-layer correlation, account/region alignment checks, RDS ENI disambiguation, check matrix evaluation, deduplication, and finding cross-linking. |
| `internal/report` | Produces deterministic terminal reports (`text`, `--compact`, `--no-color`) and canonical `schema_version: "v1"` JSON. |
| `test/integration` | End-to-end CLI tests, exit code precedence matrix, AST import guard, and fixture-driven scenarios. |
| `testdata/fixtures` | Nine deterministic JSON scenarios covering exposure, drift, runtime correlation, Flow Log gaps, and ambiguous RDS ENIs. |
| `testdata/terraform` | Standalone `.tf` configurations for generating fresh plans locally. |

## Ingestion and Normalization Pipeline

Each adapter translates raw input into the canonical IR under `internal/model` so graph and rule logic stay isolated from Terraform HCL syntax variants and AWS SDK response structures.

### Terraform Plan and `after_unknown` Resolution (`internal/ingest/tfplan`)

Unapplied plans contain unknown AWS IDs (`after_unknown: true`). The plan parser resolves them in two passes:

1. **Recursive extraction:** Traverses `planned_values.root_module` and all `child_modules`, retaining full addresses including `count` and `for_each` indices. Resources scheduled for deletion (`["delete"]`) are excluded from desired intent while `before` vs `after` snapshots are preserved for `TT-DRIFT-001`.
2. **Pass 1 (known IDs):** Links resources using concrete AWS IDs or names (`vpc-*`, `subnet-*`, `sg-*`, DB subnet group names).
3. **Pass 2 (unknown IDs):** When foreign keys (`vpc_id`, `subnet_id`, `gateway_id`, `route_table_id`, `vpc_security_group_ids`, `security_group_id`, `db_subnet_group_name`) are missing or `after_unknown`, inspects `configuration.root_module` expression references and binds synthetic logical keys (`tf:<canonical_address>`).

When `--state` is omitted and `plan.json` embeds `prior_state`, TerraTrack uses `prior_state` as the Recorded State layer (`state_source: "plan_prior_state"`).

### Security Group Flattening (`internal/model`)

All three Terraform forms (`aws_security_group.ingress`, `aws_security_group_rule`, `aws_vpc_security_group_ingress_rule`) and live AWS `DescribeSecurityGroupRules` records normalize into atomic `IngressRule` entries keyed by `(SGKey, Protocol, FromPort, ToPort, TargetType, CanonicalTarget, OriginLayer)`:

- Protocols normalize to canonical names (`"-1"` -> `"all"` covering `0..65535`, `"6"` -> `"tcp"`, `"17"` -> `"udp"`, `"1"` -> `"icmp"`, `"58"` -> `"icmpv6"`).
- Multi-CIDR lists split into one atomic rule per prefix canonicalized via Go `net/netip.ParsePrefix`.
- `self = true` normalizes to `TargetType = "source_sg"` pointing to the owning security group key.

### Live AWS Collection (`internal/ingest/aws`)

Live inspection runs only when `--live` is passed:

- All `Describe*` calls paginate automatically (`NextToken` / `Marker`).
- `compare --live` automatically scopes live collection to VPCs referenced across plan and state resources (unless overridden by `--vpc-id`), while `analyze --live` scans all VPCs in the region (or those listed in `--vpc-id`) so unmanaged ClickOps resources are discovered.
- `terratrack doctor` avoids `DryRun` (unsupported by RDS and inconsistent on EC2 `Describe*`) and runs small read-only paginated probes instead.
- If a collector encounters `AccessDenied` or an API failure, it records the failure rather than aborting silently; the engine marks affected checks `failed`, downgrades dependent findings to `not_verified`, and returns exit code `4`.

### Runtime Flow Log Adapters (`internal/ingest/runtime`)

- **Offline file (`--runtime-evidence`):** Validates `schema_version: "v1"`, RFC3339 windows (`end > start`), coverage resource/traffic types, actions (`ACCEPT`/`REJECT`), and port bounds (`0..65535`). Invalid payloads mark runtime checks `failed` (exit `4`).
- **CloudWatch Logs Insights (`--runtime-cw-log-group`):** Inspects `ec2:DescribeFlowLogs` to detect v5 fields (`flow-direction`, `tcp-flags`), filters queries strictly to resolved target ENIs (`filter interfaceId in [...]`), aggregates server-side with `stats sum(...)` to avoid the 10,000-row result cap, and bounds execution with `--runtime-cw-timeout`.

## Topology and Reachability Solver (`internal/graph`)

`IsPublicSubnet(subnetKey)` resolves public reachability without relying on subnet naming conventions:

1. Selects the subnet's explicit `aws_route_table_association`, falling back to the VPC's main route table (`aws_main_route_table_association` or AWS default main table).
2. Evaluates both inline `route` blocks and standalone `aws_route` resources.
3. Marks a subnet public only when an active route (`state != "blackhole"` in live data) targets `0.0.0.0/0` or `::/0` via an Internet Gateway (`igw-*`). Egress-Only IGWs (`eigw-*`), NAT Gateways (`nat-*`), and VPC Endpoints do not qualify.

Workload public addressing is evaluated per workload type:

- **EC2:** Live ENI `PublicIp` or globally routable IPv6 address; in plan/state, non-empty `public_ip`, `associate_public_ip_address = true`, an `aws_eip`/`aws_eip_association` pointing to the instance/ENI, unset `associate_public_ip_address` on a subnet with `map_public_ip_on_launch = true`, or IPv6 in an IGW-routed IPv6 subnet.
- **RDS:** `publicly_accessible = true`. Static mode treats an RDS instance as topology-exposed if any subnet in its `aws_db_subnet_group` is public. Live mode uses resolved ENI subnets when `ENIMatchConfidence == "exact"`, falling back to the DB subnet group subnets otherwise.

## Correlation Engine and Safety Guards (`internal/engine`, `internal/rules`)

### Account and Region Alignment Guard

When `--live` is combined with plan or state inputs, TerraTrack checks embedded ARNs and provider metadata against `sts:GetCallerIdentity` and the active `--region`. Any mismatch aborts immediately with exit code `2` before drift or CloudWatch evaluation runs.

### Cross-Layer Matching

Terraform and live AWS entities match via Cloud IDs from Recorded State (`id` for VPC/Subnet/SG/EC2; DB instance identifier for RDS). Security group rules compare by canonicalized rule set equality, ignoring AWS `sgr-*` identifiers so inline and standalone Terraform rules compare cleanly against live AWS.

### RDS-to-ENI Live Disambiguation

Because `rds:DescribeDBInstances` omits ENI IDs, TerraTrack correlates RDS instances with `ec2:DescribeNetworkInterfaces`:

1. Filters ENIs with `Description == "RDSNetworkInterface"` whose subnet belongs to the RDS DB subnet group and whose attached security groups match the RDS `VpcSecurityGroups`.
2. Assigns `ENIMatchConfidence = "exact"` only when ENIs map unambiguously to a single RDS instance with no competing RDS instance sharing identical `(SubnetGroup, SGSet)` or overlapping subnet/SG candidates.
3. Assigns `ENIMatchConfidence = "ambiguous"` when ownership cannot be proven without external DNS resolution, causing dependent runtime checks (`TT-NET-003`, `TT-NET-004`) to emit `not_verified` rather than misattributing Flow Log records.
4. In offline `--runtime-evidence` files, `workload_hint` (matching `cloud_id` or `terraform_address`) binds observations directly.

### Deduplication, Cross-Linking, and Check Matrix

- **`TT-NET-003` supersedes `TT-NET-001`:** When active external `ACCEPT` traffic is confirmed for `(workload, port, protocol)`, `TT-NET-001` is suppressed and recorded under `supersedes: ["TT-NET-001"]`.
- **Unapplied fix vs unmanaged drift:** When Recorded State already reflects a live public exposure that `plan.json` removes, `TT-DRIFT-001` reports the unapplied fix rather than duplicating it under `TT-DRIFT-003`.
- **Cross-linking:** Orthogonal drift and exposure findings targeting the same resource or rule reference each other via `related_findings`.
- **Rule details:** See [docs/rules.md](rules.md) for all 8 rules, sensitive port tiers, return-traffic filtering, and the command check matrix.

## Deterministic Reporting and Exit Precedence (`internal/report`)

- **Stream isolation:** Formatted reports (text or JSON) write strictly to `stdout`; warnings, denied IAM actions, and errors write strictly to `stderr`.
- **Canonical ordering:** `checks[]` sorts ascending by `id`. `findings[]` sorts by `severity` descending, `id` ascending, `resource.terraform_address` (or `cloud_id`) ascending, and `title` ascending. `supersedes` and `related_findings` sort lexicographically. With `--output json --no-timestamp`, repeated runs over identical inputs produce byte-identical JSON.
- **Exit code precedence:** `2 > 3 > 4 > 1 > 0` (invalid input/mismatch > operational error > failed required check > policy threshold exceeded > clean pass).

## Modeling Boundaries (v0.1.0)

- **Single account, single region per invocation.**
- **Network ACLs (`aws_network_acl`) are not evaluated:** `TT-NET-001` proves routing, public addressing, and security group exposure; only `TT-NET-003` backed by Flow Logs confirms end-to-end packet delivery.
- **Prefix Lists (`pl-*`) are not expanded:** Preserved in the IR for drift comparison (`TT-DRIFT-*`), while exposure checks evaluate explicit IPv4/IPv6 CIDR rules.
- **Ingress-only focus:** Security group egress rules are out of scope in v0.1.0.
- **Plan JSON required:** TerraTrack consumes resolved `terraform show -json` output rather than evaluating raw HCL expressions directly.
