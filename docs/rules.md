# Rule Reference (v0.2.0)

TerraTrack v0.2.0 evaluates 8 correlation-driven rules across three families: network exposure and runtime reachability (`TT-NET`), security-relevant drift (`TT-DRIFT`), and runtime observability (`TT-OBS`).

## Shared Definitions

### Sensitive Ports Registry

Built-in defaults:

- **Tier 1 (`CRITICAL` when effectively exposed):**
  - Databases and data stores: `5432` (PostgreSQL), `3306` (MySQL/MariaDB), `1433` (MSSQL), `1521` (Oracle), `6379` (Redis), `27017` (MongoDB), `9200` (Elasticsearch), `11211` (Memcached)
  - High-risk admin and cleartext protocols: `3389` (RDP), `5985` / `5986` (WinRM), `23` (Telnet), `2375` (unencrypted Docker)
  - Wildcard rules: `protocol = "all"` (`-1`) or port range `0-65535`
- **Tier 2 (`HIGH` on EC2/ECS/EKS, `CRITICAL` on RDS when effectively exposed):**
  - `22` (SSH), `21` (FTP), `445` (SMB), `2049` (NFS), `6443` (Kubernetes API)

#### Custom Sensitive Port Policies (`.terratrack.yaml`)

Projects can extend or replace the built-in registry using `.terratrack.yaml` (see [docs/configuration.md](configuration.md)):

- `sensitive_ports.mode`: `"merge"` (default) adds custom `tier1` and `tier2` ports to the built-in registry; `"replace"` evaluates only the ports configured in `.terratrack.yaml`.
- `sensitive_ports.tier1` / `tier2`: Add organization-specific sensitive ports (for example, `9092` for Kafka or `8080` for internal admin HTTP). If a port appears in both lists, `tier1` wins.
- `sensitive_ports.exclude`: Remove specific ports (`1..65535`) from evaluation across both tiers.
- `severity.overrides` and `suppressions`: Override per-rule severities or define time-bound, auditable suppressions matched by exact resource address, cloud ID, or glob pattern.

### Broad CIDRs & Public IPs

- **Broad CIDR:** IPv4 prefix length `<= 16` (`0.0.0.0/0` through `/16`) or IPv6 prefix length `<= 48` (`::/0` through `/48`).
- **Public / External IP:** Any globally routable IP excluding RFC 1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), RFC 6598 CGNAT (`100.64.0.0/10`), loopback (`127.0.0.0/8`, `::1/128`), link-local (`169.254.0.0/16`, `fe80::/10`), IPv6 ULA (`fc00::/7`), unspecified, and multicast ranges.

### Managed Prefix List Expansion (`pl-*`)

Security group ingress rules referencing Managed Prefix Lists (`pl-*`) are expanded into canonical IPv4/IPv6 CIDR entries prior to `TT-NET-001`, `TT-NET-002`, and `TT-NET-004` evaluation:

- **Static mode (`scan` / local `compare`):** Expands prefix lists declared in Terraform (`aws_ec2_managed_prefix_list`, `aws_prefix_list`, and `aws_ec2_managed_prefix_list_entry`).
- **Live mode (`--live`):** Fetches referenced prefix list metadata and entries via `ec2:DescribeManagedPrefixLists` and `ec2:GetManagedPrefixListEntries`.
- **Unresolved prefix lists:** If a `pl-*` reference has no available entries (for example, an AWS-managed prefix list during an offline-only scan), TerraTrack keeps the raw reference for drift comparison (`TT-DRIFT-*`) rather than guessing CIDR ranges.

### Effective Public Reachability

A subnet is considered **public** only when its effective route table (explicit subnet association, falling back to the VPC main route table) has an active route (`state != "blackhole"`) for `0.0.0.0/0` or `::/0` targeting an Internet Gateway (`igw-*`). Egress-Only IGWs (`eigw-*`), NAT Gateways (`nat-*`), and blackhole routes do not mark a subnet publicly reachable inbound.

#### Network ACL Evaluation (NACL Mitigation)

When a subnet has an explicit `aws_network_acl` association or the VPC has a modeled default Network ACL, TerraTrack evaluates NACL rules in ascending rule-number order (tracking shadowed prefixes on lower-numbered `deny` rules) and verifies stateless egress return traffic (ephemeral return port `49152`) when egress rules are present:

- If a workload's relevant public subnets all block the port/protocol/source via NACL rules, direct public exposure does not trigger `TT-NET-001`; instead, the permissive security group rule is reported under `TT-NET-002` as **NACL-mitigated**.
- When no NACL is modeled for a subnet, TerraTrack treats the subnet NACL as permissive (preserving backward compatibility for minimal plans).

#### Internet-Facing Load Balancer Forwarding Paths (ALB / NLB)

TerraTrack traces internet-facing Application and Network Load Balancers (`aws_lb` / `aws_alb`, listeners, listener rules, target groups, and target attachments / live target health) end-to-end:

`Internet -> internet-facing ALB/NLB (public subnet + LB NACL + LB SG) -> Listener / Rule -> Target Group -> Workload (instance ID, private/ENI IP, or ECS service binding) + Target SG + Target NACL`

When an internet-facing ALB or NLB forwards traffic to a sensitive port on a backend workload (such as a private EC2 instance or private ECS task without a public IP), that workload has effective public exposure on that port and triggers `TT-NET-001`.

#### Workload Coverage

- **EC2 (Live):** Any attached ENI has a `PublicIP` (including EIP associations), a globally routable IPv6 address in an IPv6 IGW-routed subnet, or an internet-facing ALB/NLB forwarding path.
- **EC2 (Plan/State):** `public_ip` is set, `associate_public_ip_address = true`, an `aws_eip` / `aws_eip_association` targets the instance or ENI, `associate_public_ip_address` is unset while the subnet has `map_public_ip_on_launch = true` (paired with an IPv4 IGW route on that subnet), IPv6 is assigned in an IPv6 IGW-routed subnet, or an internet-facing ALB/NLB forwards to the instance.
- **RDS:** `publicly_accessible = true`. In static mode, exposure holds if any subnet in the DB subnet group is public (and is mitigated only when all subnets in the group are private or blocked by NACLs). In live mode, resolved ENI subnets take precedence when `ENIMatchConfidence == "exact"`.
- **ECS Services:** Evaluates `aws_ecs_service` (`awsvpc` configuration with `assign_public_ip = true` or live running task ENIs carrying public IPv4/IPv6 addresses in public subnets) as well as private ECS services registered with an internet-facing ALB/NLB target group.
- **EKS Clusters:** Evaluates `aws_eks_cluster` control-plane API server exposure (`tcp/6443`) when `endpoint_public_access = true` and `public_access_cidrs` permits public internet CIDRs (including the AWS default `0.0.0.0/0`).

## Required vs Skipped Check Matrix

| Rule ID | `scan` | `compare` (local) | `compare` + runtime | `compare --live` | `compare --live` + runtime | `analyze --live` | `analyze --live` + runtime |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `TT-NET-001` | Required | Required | Required | Required | Required | Required | Required |
| `TT-NET-002` | Required | Required | Required | Required | Required | Required | Required |
| `TT-NET-003` | Skipped | Skipped | Required | Skipped | Required | Skipped | Required |
| `TT-NET-004` | Skipped | Skipped | Required | Skipped | Required | Skipped | Required |
| `TT-DRIFT-001` | Skipped | Required | Required | Required | Required | Skipped* | Skipped* |
| `TT-DRIFT-002` | Skipped | Skipped | Skipped | Required | Required | Skipped* | Skipped* |
| `TT-DRIFT-003` | Skipped | Skipped | Skipped | Required | Required | Skipped* | Skipped* |
| `TT-OBS-001` | Skipped | Skipped | Required | Required | Required | Required | Required |

- `*` In `analyze --live`, passing `--plan` enables `TT-DRIFT-001`, `TT-DRIFT-002`, and `TT-DRIFT-003`. Passing `--state` without `--plan` enables `TT-DRIFT-002`.

## Network Exposure & Runtime Rules (`TT-NET`)

### `TT-NET-001`: Effective Public Exposure on Sensitive Port

- **Severity:** `CRITICAL` (Tier 1 port, wildcard/all-ports, or any RDS); `HIGH` (Tier 2 port on EC2, ECS, or EKS `tcp/6443`)
- **Target:** `(Workload, Port/Protocol)`
- **Trigger:**
  - **Direct exposure:** Workload (EC2, RDS, or ECS) is in a public subnet, has public addressing, an attached security group permits `0.0.0.0/0` or `::/0` (directly or via an expanded Managed Prefix List) covering a sensitive port, and the effective subnet NACL allows traffic.
  - **Load balancer exposure:** An internet-facing ALB or NLB forwards traffic on a sensitive target or listener port to the workload (EC2 or ECS) with matching LB/target security groups and NACLs.
  - **EKS public API server:** An EKS cluster has `endpoint_public_access = true` with `public_access_cidrs` permitting public internet CIDRs on `tcp/6443` (unless port `6443` is excluded in `.terratrack.yaml`).
- **Verification:** `confirmed` when evaluated against live AWS; `inferred` when evaluated from Terraform plan or state only.
- **Remediation:** Disable public addressing (`publicly_accessible = false` for RDS, remove public IP/EIP on EC2/ECS), move workloads to private subnets, restrict SG ingress to trusted CIDRs or source security groups, internalize or restrict exposing ALB/NLB listeners, or set `endpoint_public_access = false` / narrow `public_access_cidrs` on EKS clusters.

### `TT-NET-002`: Topology-Mitigated Permissive Ingress Rule

- **Severity:** `LOW` (Tier 1 or wildcard); `INFO` (Tier 2)
- **Target:** `(SecurityGroup, Rule)`
- **Trigger:** An attached security group allows `0.0.0.0/0` or `::/0` (directly or via an expanded Managed Prefix List) on a sensitive port, but every attached workload is mitigated because it lacks effective public reachability (private subnet, no public addressing, and no exposing ALB/NLB path) and/or its effective subnet Network ACL denies the traffic. Finding titles distinguish topology-mitigated, NACL-mitigated, and topology- and NACL-mitigated rules.
- **Verification:** `confirmed` on live topology (downgraded to `not_verified` if topology/workload collectors failed); `inferred` on plan/state only.
- **Remediation:** Tighten the ingress rule to least-privilege CIDRs or source security groups for defense in depth.

### `TT-NET-003`: Confirmed Active External Traffic on Exposed Sensitive Port

- **Severity:** `CRITICAL`
- **Target:** `(Workload, Port/Protocol)`
- **Trigger:** An exposed sensitive port (`TT-NET-001`) has observed `ACCEPT` ingress traffic (`direction != "egress"`) from public/external source IPs within the runtime window (supplied via `--runtime-evidence`, `--runtime-cw-log-group`, `--runtime-s3-bucket`, or `--runtime-athena-database`).
- **Return-traffic filtering:** For AWS Flow Logs v2 without `flow-direction` (`direction == "unknown"`), destination ports `>= 32768` are excluded so outbound ephemeral return traffic does not cause false positives.
- **Verification:** `confirmed` when Flow Log coverage and ENI attribution are clean; `not_verified` when Flow Logs are disabled/missing, live ENI resolution yields no ENIs, or RDS ENI ownership is ambiguous (multiple RDS instances share overlapping subnets and identical security groups).
- **Deduplication:** A `confirmed` `TT-NET-003` suppresses the matching `TT-NET-001` on the same `(workload, port, protocol)` and records `"supersedes": ["TT-NET-001"]`. A `not_verified` `TT-NET-003` never suppresses `TT-NET-001`.

### `TT-NET-004`: Unused Broad-CIDR Ingress Rule

- **Severity:** `MEDIUM`
- **Target:** `(SecurityGroup, Rule)`
- **Trigger:** An attached security group rule allowing a Broad CIDR (directly or via an expanded Managed Prefix List) recorded zero qualifying `ACCEPT` ingress flows across the runtime window. Unattached security groups are skipped (returning `not-applicable` when no attached security groups exist).
- **Overlapping rule attribution:** Traffic exclusively matched by a narrower CIDR rule on the same workload (for example, `10.0.1.0/24:5432` alongside `0.0.0.0/0:5432`) does not count as exercising the broader rule.
- **Return-traffic filtering:** On rules spanning ephemeral ports (`>= 32768`) with `direction == "unknown"`, observations with `dst_port >= 32768` are ignored unless `tcp_syn_only == true`.
- **Verification:** `confirmed` only when active `ALL`/`ACCEPT` Flow Logs cover every attached workload for at least `--runtime-min-window` (default `7d`, verified against both window length and `created_at`) and live ENIs resolve unambiguously. Otherwise `not_verified`.

## Security-Relevant Drift Rules (`TT-DRIFT`)

### `TT-DRIFT-001`: Unapplied Security Fix

- **Severity:** `CRITICAL` (live-verified Tier 1 / wildcard SG fix, SG attached to a live effectively-public RDS, or live effectively-public RDS fix); `HIGH` otherwise
- **Target:** `(Resource, Rule or Attribute)`
- **Trigger:** Declared intent (`plan.json`) removes or restricts a sensitive permissive SG rule, disables public access on EC2/RDS/ECS/EKS, or deletes an exposed workload, while Recorded State or Live AWS still has the risky configuration active.
- **Verification:** `confirmed` against live AWS; `inferred` against state only.
- **Remediation:** Apply the reviewed Terraform plan to enforce the tighter configuration.

### `TT-DRIFT-002`: Shadow ClickOps Ingress Rule

- **Severity:** `HIGH`; escalated to `CRITICAL` if runtime evidence confirms matching `ACCEPT` ingress traffic on a CIDR shadow rule
- **Target:** `(SecurityGroup, Rule)`
- **Trigger:** A Terraform-managed live AWS security group contains a canonical ingress rule permitting a Broad CIDR or sensitive port that exists in neither `plan.json` nor `tfstate`. Inline multi-CIDR Terraform rules are canonicalized before diffing so they match AWS split rules without false drift.
- **Verification:** `confirmed` via live AWS APIs.
- **Remediation:** Remove the unmanaged ingress rule from AWS or codify it in Terraform after review.

### `TT-DRIFT-003`: Unmanaged Public Exposure Drift

- **Severity:** `HIGH`
- **Target:** `(Workload)`
- **Trigger:** A workload declared private (no public IP, `publicly_accessible = false`, private subnet, or restricted EKS endpoint) is effectively publicly reachable in live AWS due to an out-of-band public IP/EIP, `publicly_accessible = true`, IGW route, internet-facing load balancer attachment, or public EKS endpoint added outside Terraform. When state is provided and already reflects the public exposure (an unapplied fix PR), the finding is reported strictly under `TT-DRIFT-001` instead of duplicating under `TT-DRIFT-003`.
- **Verification:** `confirmed` via live AWS APIs.
- **Remediation:** Remove the out-of-band public exposure so live AWS matches Terraform.

## Observability Rules (`TT-OBS`)

### `TT-OBS-001`: Missing Runtime Visibility (VPC Flow Logs Disabled)

- **Severity:** `MEDIUM`
- **Target:** `(VPC or Subnet)`
- **Trigger:** A VPC (or subnet fallback) containing in-scope workloads has no `ACTIVE` Flow Log with `TrafficType` in `{ALL, ACCEPT}` at the ENI, subnet, or VPC level (`REJECT`-only logs do not satisfy coverage). Evaluable from both live AWS (`ec2:DescribeFlowLogs`) and offline `--runtime-evidence` (see [docs/runtime-evidence-schema.md](runtime-evidence-schema.md)).
- **Verification:** `confirmed` when coverage data is present and no active `ALL`/`ACCEPT` log exists. If `ec2:DescribeFlowLogs` fails with `AccessDenied`, `TT-OBS-001` marks the check `failed` (exit `4`) and does not emit a false `confirmed` gap finding.

## Deduplication & Cross-Linking

- `TT-NET-003` (`confirmed`) supersedes `TT-NET-001` on matching `(workload, port, protocol)` so `summary.findings_total` counts the exposure once.
- `TT-DRIFT-*` and `TT-NET-*` findings stay separate (governance drift vs active exposure) and cross-reference each other via `related_findings` when targeting the same resource or rule.
