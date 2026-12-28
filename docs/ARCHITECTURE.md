# TerraTrack Architecture

TerraTrack is a single-binary, agentless, read-only Go CLI (`v0.2.0`) that reconciles four independent sources of truth for AWS Terraform networking and workload exposure:

1. **Declared Intent:** Terraform plan JSON (`terraform show -json`).
2. **Recorded State:** Local `terraform.tfstate` (v4) or `prior_state` embedded in `plan.json`.
3. **Live Cloud State:** Read-only AWS SDK v2 APIs (`--live`) across EC2, RDS, ELBv2, ECS, and EKS.
4. **Runtime Evidence:** VPC Flow Logs via normalized offline JSON (`--runtime-evidence`), CloudWatch Logs Insights (`--runtime-cw-log-group`), Amazon S3 (`--runtime-s3-bucket`, text/GZIP/Parquet), or Amazon Athena (`--runtime-athena-database` and `--runtime-athena-table`).

![TerraTrack four-layer architecture pipeline](assets/terratrack-architecture.svg)

## Core Invariants

- **Zero-network static scan:** `terratrack scan` never initializes AWS clients or makes network calls. An AST import test in `test/integration/cli_test.go` enforces that `internal/cli/scan.go` and `internal/report` never import `internal/ingest/aws` or `github.com/aws/*`, and `internal/config`, `internal/model`, `internal/graph`, `internal/rules`, and `internal/engine` have zero AWS SDK imports.
- **Strictly read-only live inspection:** Live collectors invoke only `sts:GetCallerIdentity`, read-only EC2/RDS/ELBv2/ECS/EKS `Describe*`, `List*`, and `ec2:GetManagedPrefixListEntries` endpoints, and opt-in CloudWatch Logs, S3 (`s3:ListBucket`, `s3:GetObject`), or Athena query APIs. TerraTrack never mutates AWS resources or Terraform state and never deploys agents or collectors.
- **Evidence over assumptions:** Every finding carries an explicit verification grade (`confirmed`, `inferred`, or `not_verified`).
- **Fail-closed assurance:** Any failed required check (denied IAM action, Flow Log query error/timeout, or schema-invalid runtime payload) downgrades dependent findings to `not_verified` and forces exit code `4`, even when `--fail-on none` is set.

## Package Structure

| Package | Responsibility |
| :--- | :--- |
| `main.go` | Process entry point delegating to `internal/cli`. |
| `internal/cli` | Cobra commands (`scan`, `compare`, `analyze`, `doctor`, `version`, `completion`), flag validation, `.terratrack.yaml` discovery (`--config`, `--no-config`), stream routing (`stdout` vs `stderr`), and exit code mapping. |
| `internal/config` | Parses and strictly validates `.terratrack.yaml` (`version: 1`) for custom sensitive port policies, severity overrides, and time-bound suppressions. |
| `internal/model` | Canonical Intermediate Representation (IR): `LayerSnapshot`, `VPC`, `Subnet`, `RouteTable`, `NetworkACL`, `ManagedPrefixList`, `LoadBalancer`, `TargetGroup`, `SecurityGroup`, `IngressRule`, `Workload` (EC2/RDS/ECS/EKS), `PortPolicy`, `FlowObservation`, `FlowLogCoverage`, `CheckResult`, `Finding`, `SuppressedFinding`, and `Report`. |
| `internal/ingest/tfplan` | Parses `terraform show -json`, walks nested `child_modules`, preserves `count`/`for_each` addresses, tracks `before`/`after` diffs, extracts NACLs, Managed Prefix Lists, ALB/NLB listeners/rules/target groups, ECS services, and EKS clusters, and resolves `after_unknown` references in two passes. |
| `internal/ingest/tfstate` | Parses Terraform state v4 JSON and extracts the Cloud ID to Terraform address bridge across networking and workload resources. |
| `internal/ingest/aws` | Read-only AWS SDK v2 collectors for EC2 (VPCs, subnets, route tables, IGWs, NACLs, Managed Prefix Lists, EIPs, SGs, instances, ENIs, Flow Logs), RDS, ELBv2 (ALB/NLB, listeners, rules, target groups, target health), ECS (clusters, services, running task ENIs), EKS (clusters), STS identity, and minimal paginated `doctor` probes (including optional CloudWatch, S3, and Athena probes). |
| `internal/ingest/runtime` | Validates and loads offline `v1` runtime evidence JSON (`loader.go`), executes ENI-scoped CloudWatch Logs Insights queries (`cloudwatch.go`), reads and aggregates S3 Flow Logs in plain text, GZIP, and Parquet (`s3.go`), and runs validated read-only SQL aggregations via Amazon Athena (`athena.go`). |
| `internal/graph` | Evaluates effective subnet reachability, Network ACL rule ordering (ingress + stateless return egress), Managed Prefix List CIDR expansion, internet-facing ALB/NLB -> Target Group -> ENI forwarding paths, Flow Log coverage hierarchy, and EC2/RDS/ECS/EKS workload exposure. |
| `internal/rules` | Implements the 8 assurance rules: `TT-NET-001..004`, `TT-DRIFT-001..003`, and `TT-OBS-001`. |
| `internal/engine` | Orchestrates cross-layer correlation, account/region alignment checks, RDS ENI disambiguation, check matrix evaluation, deduplication, cross-linking, custom port policy wiring, severity overrides, and expiration-checked suppressions. |
| `internal/report` | Produces deterministic terminal reports (`text.go`), canonical `schema_version: "v1"` JSON (`json.go`), and deterministic SARIF 2.1.0 (`sarif.go`). |
| `test/integration` | End-to-end CLI tests, exit code precedence matrix, AST import guard, and fixture-driven scenarios. |
| `testdata/fixtures` | Deterministic JSON scenarios covering exposure, drift, runtime correlation, Flow Log gaps, and ambiguous RDS ENIs. |
| `testdata/terraform` | Standalone `.tf` configurations (including ALB forwarding and NACL mitigation scenarios) for generating fresh plans locally. |

## Ingestion and Normalization Pipeline

Each adapter translates raw input into the canonical IR under `internal/model` so graph and rule logic stay isolated from Terraform HCL syntax variants and AWS SDK response structures.

### Configuration and Suppressions (`internal/config`)

`scan`, `compare`, and `analyze` discover `.terratrack.yaml` (or `.terratrack.yml`) in the working directory unless `--no-config` is passed, or load an explicit path via `--config`. Unknown YAML keys fail fast with exit code `2`. Validated configuration feeds into `internal/engine` to build the effective `PortPolicy`, apply `severity.overrides`, and partition active findings from `suppressed_findings[]` while warning on expired suppressions. See [docs/configuration.md](configuration.md).

### Terraform Plan and `after_unknown` Resolution (`internal/ingest/tfplan`)

Unapplied plans contain unknown AWS IDs (`after_unknown: true`). The plan parser resolves them in two passes:

1. **Recursive extraction:** Traverses `planned_values.root_module` and all `child_modules`, retaining full addresses including `count` and `for_each` indices. Covers VPCs, subnets, route tables, IGWs/EIGWs, NACLs (`aws_network_acl`, `aws_default_network_acl`, `aws_network_acl_rule`, `aws_network_acl_association`), Managed Prefix Lists (`aws_ec2_managed_prefix_list`, `aws_prefix_list`, `aws_ec2_managed_prefix_list_entry`), security groups and ingress rules, ALB/NLB resources (`aws_lb`/`aws_alb`, listeners, listener rules, target groups, target group attachments), EIPs, EC2 instances, RDS instances and DB subnet groups, ECS services, and EKS clusters. Resources scheduled for deletion (`["delete"]`) are excluded from desired intent while `before` vs `after` snapshots are preserved for `TT-DRIFT-001`.
2. **Pass 1 (known IDs):** Links resources using concrete AWS IDs, ARNs, or names (`vpc-*`, `subnet-*`, `sg-*`, `pl-*`, target group ARNs, DB subnet group names).
3. **Pass 2 (unknown IDs):** When foreign keys are missing or `after_unknown`, inspects `configuration.root_module` expression references and binds synthetic logical keys (`tf:<canonical_address>`).

When `--state` is omitted and `plan.json` embeds `prior_state`, TerraTrack uses `prior_state` as the Recorded State layer (`state_source: "plan_prior_state"`).

### Security Group Flattening (`internal/model`)

All three Terraform forms (`aws_security_group.ingress`, `aws_security_group_rule`, `aws_vpc_security_group_ingress_rule`) and live AWS `DescribeSecurityGroupRules` records normalize into atomic `IngressRule` entries keyed by `(SGKey, Protocol, FromPort, ToPort, TargetType, CanonicalTarget, OriginLayer)`:

- Protocols normalize to canonical names (`"-1"` -> `"all"` covering `0..65535`, `"6"` -> `"tcp"`, `"17"` -> `"udp"`, `"1"` -> `"icmp"`, `"58"` -> `"icmpv6"`).
- Multi-CIDR lists split into one atomic rule per prefix canonicalized via Go `net/netip.ParsePrefix`.
- `self = true` normalizes to `TargetType = "source_sg"` pointing to the owning security group key.
- Prefix List references normalize to `TargetType = "prefix_list"` and are expanded via `Topology.ExpandIngressRules` during exposure and broad-CIDR evaluation.

### Live AWS Collection (`internal/ingest/aws`)

Live inspection runs only when `--live` is passed:

- All `Describe*` and `List*` calls paginate automatically (`NextToken` / `Marker`).
- `compare --live` automatically scopes live collection to VPCs referenced across plan and state resources (unless overridden by `--vpc-id`), while `analyze --live` scans all VPCs in the region (or those listed in `--vpc-id`) so unmanaged ClickOps resources are discovered.
- Managed Prefix List expansion only queries `ec2:DescribeManagedPrefixLists` and `ec2:GetManagedPrefixListEntries` for `pl-*` IDs actually referenced by collected security group rules.
- ELBv2 collection (`DescribeLoadBalancers`, `DescribeListeners`, `DescribeRules`, `DescribeTargetGroups`, `DescribeTargetHealth`) maps internet-facing ALB and NLB forwarding rules to registered targets.
- ECS collection (`ListClusters`, `ListServices`, `DescribeServices`, `ListTasks`, `DescribeTasks`) joins running task ENIs against collected `ec2:DescribeNetworkInterfaces` records, and EKS collection (`ListClusters`, `DescribeCluster`) captures control-plane public endpoint exposure (`endpoint_public_access` and `public_access_cidrs`).
- `terratrack doctor` avoids `DryRun` and runs small read-only paginated probes across core services plus any configured CloudWatch, S3, or Athena runtime backend.
- If a collector encounters `AccessDenied` or an API failure, it records the failure rather than aborting silently; the engine marks affected checks `failed`, downgrades dependent findings to `not_verified`, and returns exit code `4`.

### Runtime Flow Log Adapters (`internal/ingest/runtime`)

All four runtime adapters normalize into the same `model.RuntimeEvidence` (`schema_version: "v1"`) structure:

- **Offline file (`--runtime-evidence`):** Validates `schema_version: "v1"`, RFC3339 windows (`end > start`), coverage resource/traffic types, actions (`ACCEPT`/`REJECT`), and port bounds (`0..65535`). Invalid payloads mark runtime checks `failed` (exit `4`).
- **CloudWatch Logs Insights (`--runtime-cw-log-group`):** Inspects `ec2:DescribeFlowLogs` to detect v5 fields (`flow-direction`, `tcp-flags`), filters queries strictly to resolved target ENIs (`filter interfaceId in [...]`), aggregates server-side with `stats sum(...)`, and bounds execution with `--runtime-cw-timeout`.
- **Amazon S3 (`--runtime-s3-bucket`, `--runtime-s3-prefix`):** Lists candidate objects using Hive (`year=YYYY/month=MM/day=DD`) and slash (`YYYY/MM/DD`) partition pruning plus `LastModified` window filtering, streams plain text, `.gz` GZIP, and `.parquet` Parquet objects directly into an in-memory ENI-filtered aggregator, and enforces safety ceilings (500 objects, 256 MiB decompressed/read bytes, and query deadline).
- **Amazon Athena (`--runtime-athena-database`, `--runtime-athena-table`, `--runtime-athena-output`, `--runtime-athena-workgroup`):** Validates database, table, workgroup, and ENI identifiers against strict allowlist regexes, runs a read-only `SELECT ... GROUP BY` SQL query scoped to target ENIs and the lookback window, polls execution with bounded exponential backoff, and paginates aggregated rows safely.

## Topology and Reachability Solver (`internal/graph`)

### Subnet Reachability (`IsPublicSubnet`)

`IsPublicSubnet(subnetKey)` resolves public reachability without relying on subnet naming conventions:

1. Selects the subnet's explicit `aws_route_table_association`, falling back to the VPC's main route table (`aws_main_route_table_association` or AWS default main table).
2. Evaluates both inline `route` blocks and standalone `aws_route` resources.
3. Marks a subnet public only when an active route (`state != "blackhole"` in live data) targets `0.0.0.0/0` or `::/0` via an Internet Gateway (`igw-*`). Egress-Only IGWs (`eigw-*`), NAT Gateways (`nat-*`), and VPC Endpoints do not qualify.

### Network ACL Evaluation (`EvaluateSubnetNACL`, `EvaluateWorkloadNACL`)

Resolves each subnet's explicit Network ACL association before falling back to the VPC's default NACL:

- Evaluates ingress rules strictly in ascending `RuleNumber` order, tracking shadowed prefixes when a lower-numbered `deny` rule blocks a CIDR range.
- Because NACLs are stateless, verifies egress return rules permit ephemeral return ports (`49152`) when egress rules are modeled on the NACL.
- When no NACL is modeled for a subnet (for example, minimal plans without NACL resources), returns `HasNACL = false, Allowed = true` so default behavior stays backward compatible.

### Managed Prefix List Expansion (`ExpandIngressRules`)

Expands `TargetType == "prefix_list"` security group ingress rules into canonical `cidr_v4` and `cidr_v6` rules tagged with `ExpandedFromPrefixList` using Terraform-defined or live AWS Managed Prefix List entries. Prefix lists whose entries are unavailable remain unexpanded and are tracked as unresolved without inventing CIDR ranges.

### ALB/NLB -> Target Group -> ENI Path Tracing (`ResolveLoadBalancerExposure`)

Traces internet-facing Application and Network Load Balancers to backend workloads even when backend workloads sit in private subnets without public IPs:

1. Filters for `scheme = "internet-facing"` ALB/NLB resources placed in at least one public subnet.
2. Verifies listener ingress is allowed through the load balancer subnet NACL and (for ALBs or NLBs with security groups) a matching load balancer security group rule.
3. Resolves default listener actions and listener forwarding rules to target groups, matching targets by EC2 instance ID, private IP, resolved ENI private IP, or ECS service target group binding.
4. Verifies target security groups allow traffic from the load balancer security group (ALB) or load balancer forwarding subnet/VPC CIDRs, and confirms the target subnet NACL allows the forwarded traffic.

### Workload Public Addressing

Public reachability is evaluated per workload kind:

- **EC2:** Direct public addressing (live ENI `PublicIp`, EIP association, `associate_public_ip_address = true`, `map_public_ip_on_launch = true` when unset in static mode, or globally routable IPv6 in an IPv6 IGW-routed subnet) or an internet-facing ALB/NLB forwarding path.
- **RDS:** `publicly_accessible = true` in a public subnet (using resolved ENI subnets in live mode when `ENIMatchConfidence == "exact"`, falling back to DB subnet group subnets otherwise).
- **ECS:** `awsvpc` services with `assign_public_ip = true` or live task ENI public IPs in public subnets, or private ECS tasks exposed via an internet-facing ALB/NLB target group.
- **EKS:** Managed Kubernetes API server (`tcp/6443`) when `endpoint_public_access = true` and `public_access_cidrs` permits public internet traffic (defaulting to `0.0.0.0/0` when unrestricted).

## Correlation Engine and Safety Guards (`internal/engine`, `internal/rules`)

### Account and Region Alignment Guard

When `--live` is combined with plan or state inputs, TerraTrack checks embedded ARNs and provider metadata against `sts:GetCallerIdentity` and the active `--region`. Any mismatch aborts immediately with exit code `2` before drift or Flow Log evaluation runs.

### Cross-Layer Matching

Terraform and live AWS entities match via Cloud IDs from Recorded State (`id` for VPC/Subnet/SG/EC2/ALB/TG; DB instance identifier for RDS; service ARN/name for ECS; cluster name for EKS). Security group rules compare by canonicalized rule set equality, ignoring AWS `sgr-*` identifiers so inline and standalone Terraform rules compare cleanly against live AWS.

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
- **Rule details:** See [docs/rules.md](rules.md) for all 8 rules, custom sensitive port policies, return-traffic filtering, and the command check matrix.

## Deterministic Reporting and Exit Precedence (`internal/report`)

- **Stream isolation:** Formatted reports (`text`, `json`, or `sarif`) write strictly to `stdout`; warnings, denied IAM actions, and errors write strictly to `stderr`.
- **Canonical ordering:** `checks[]` sorts ascending by `id`. `findings[]` sorts by `severity` descending, `id` ascending, `resource.terraform_address` (or `cloud_id`) ascending, and `title` ascending. `supersedes` and `related_findings` sort lexicographically. With `--no-timestamp`, repeated JSON or SARIF runs over identical inputs produce byte-identical output.
- **SARIF 2.1.0 (`internal/report/sarif.go`):** `--format sarif` (or `-o sarif`) emits SARIF 2.1.0 JSON containing the full 8-rule catalog (`driver.rules`), `security-severity` scores (`9.5` critical down to `1.0` info), stable SHA-256 `partialFingerprints`, native `suppressions` (`kind: "inSource"`, `status: "accepted"`), and `invocations[0].toolExecutionNotifications` for failed checks and expired-suppression warnings.
- **Exit code precedence:** `2 > 3 > 4 > 1 > 0` (invalid input/config/mismatch > operational error > failed required check > policy threshold exceeded > clean pass).

## Modeling Boundaries (v0.2.0)

- **Single account, single region per invocation.**
- **Security group egress rules are out of scope:** TerraTrack focuses on inbound exposure and drift (Network ACL egress rules are evaluated solely for stateless return-traffic handling on exposed ingress paths).
- **Externally managed Prefix Lists in offline scans:** Custom `aws_ec2_managed_prefix_list` resources defined in Terraform expand offline during `terratrack scan`, whereas AWS-managed or external `pl-*` IDs without entries in the plan require `--live` (`ec2:GetManagedPrefixListEntries`) to expand.
- **End-to-end packet delivery proof:** Topology analysis evaluates route tables, NACLs, Managed Prefix Lists, ALB/NLB forwarding paths, and security groups, while only `TT-NET-003` backed by VPC Flow Logs confirms actual packet delivery.
- **Plan JSON required:** TerraTrack consumes resolved `terraform show -json` output rather than evaluating raw HCL expressions directly.
