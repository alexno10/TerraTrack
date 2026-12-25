# Security Model & AWS IAM Setup

TerraTrack is designed to run safely inside CI/CD pipelines and security review workstations with zero mutations to Terraform state or AWS infrastructure.

## Safety Guarantees

1. **Zero-network static scan (`terratrack scan`):**
   - `internal/cli/scan.go` and `internal/report` do not import `internal/ingest/aws` or any `github.com/aws/*` package (enforced by AST tests in CI).
   - Running `terratrack scan <plan.json>` never reads AWS credentials, initializes cloud clients, or opens network sockets.
2. **Strictly read-only live mode (`--live` and `doctor`):**
   - Live inspection calls only `sts:GetCallerIdentity`, EC2/RDS `Describe*` endpoints, and (only when `--runtime-cw-log-group` is supplied) read-only CloudWatch Logs query endpoints.
   - No agents, Lambda functions, IAM roles, or sidecars are deployed into AWS.
3. **Account and region alignment guard:**
   - Whenever `--live` is combined with a Terraform plan or state file containing AWS account or region metadata, TerraTrack verifies that both match `sts:GetCallerIdentity` and the active `--region` before evaluating drift or issuing CloudWatch Logs Insights queries.
   - Any mismatch aborts immediately with exit code `2` so cross-account misconfiguration cannot produce false drift reports.
4. **VPC scoping:**
   - `terratrack compare --live` automatically scopes live EC2/RDS queries to VPC IDs referenced in the plan and state (across managed VPCs as well as subnets, route tables, IGWs, security groups, DB subnet groups, and workloads), combined with any explicit `--vpc-id` flags.
   - `terratrack analyze --live` inspects the account/region or restricts collection to explicit `--vpc-id` flags.
   - CloudWatch Logs Insights queries are always scoped to resolved ENI IDs (`filter interfaceId in [...]`); if no unambiguous target ENIs exist, TerraTrack skips the query with a warning on `stderr` rather than scanning an entire log group unscoped.
5. **Fail-closed assurance invariant:**
   - If any AWS collector returns `AccessDenied` or an API error, TerraTrack preserves findings from healthy layers, marks affected checks `failed`, downgrades findings whose accuracy depends on the missing collector to `not_verified`, writes the denied action to `stderr`, and exits with code `4` (even with `--fail-on none`).

## Least-Privilege IAM Policy

Attach the following policy to the IAM role or user used by TerraTrack. Omit the second statement if you do not use `--runtime-cw-log-group`.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "TerraTrackReadOnlyNetworkAssurance",
      "Effect": "Allow",
      "Action": [
        "sts:GetCallerIdentity",
        "ec2:DescribeVpcs",
        "ec2:DescribeSubnets",
        "ec2:DescribeRouteTables",
        "ec2:DescribeInternetGateways",
        "ec2:DescribeAddresses",
        "ec2:DescribeSecurityGroups",
        "ec2:DescribeSecurityGroupRules",
        "ec2:DescribeInstances",
        "ec2:DescribeNetworkInterfaces",
        "ec2:DescribeFlowLogs",
        "rds:DescribeDBInstances",
        "rds:DescribeDBSubnetGroups"
      ],
      "Resource": "*"
    },
    {
      "Sid": "TerraTrackOptionalCloudWatchFlowLogs",
      "Effect": "Allow",
      "Action": [
        "logs:DescribeLogGroups",
        "logs:StartQuery",
        "logs:GetQueryResults"
      ],
      "Resource": "*"
    }
  ]
}
```

### Why Each Action Is Required

| Action(s) | Used For |
| :--- | :--- |
| `sts:GetCallerIdentity` | Account identity verification and cross-account alignment guard. |
| `ec2:DescribeVpcs`, `DescribeSubnets`, `DescribeRouteTables`, `DescribeInternetGateways` | VPC topology, main route table fallback, active IGW vs `blackhole`/`eigw-*` reachability. |
| `ec2:DescribeAddresses` | Elastic IP associations for indirect public IP exposure on EC2 instances and ENIs. |
| `ec2:DescribeSecurityGroups`, `DescribeSecurityGroupRules` | Canonicalized ingress rules across attached and managed security groups (chunked at 200 SGs per EC2 filter batch). |
| `ec2:DescribeInstances`, `ec2:DescribeNetworkInterfaces` | EC2 workload discovery, ENI public IPs, and deterministic 3-step RDS-to-ENI attribution. |
| `ec2:DescribeFlowLogs` | Active `ALL`/`ACCEPT` Flow Log coverage, `created_at` minimum-window checks, and v5 field detection (`flow-direction`, `tcp-flags`). |
| `rds:DescribeDBInstances`, `rds:DescribeDBSubnetGroups` | RDS `publicly_accessible` status, subnet group mapping, and attached security groups. |
| `logs:DescribeLogGroups`, `StartQuery`, `GetQueryResults` | Optional aggregated VPC Flow Log queries scoped to target ENIs (`--runtime-cw-log-group`). |

## Verifying Permissions with `terratrack doctor`

Run `doctor` before enabling `--live` in CI:

```bash
terratrack doctor --region us-east-1
terratrack doctor --region us-east-1 --runtime-cw-log-group /aws/vpc/flow-logs -o json
```

Because RDS actions do not support `DryRun` and EC2 `DryRun` behavior varies across actions, `doctor` runs minimal paginated read-only calls (`MaxResults=5` on supported EC2 actions, `MaxRecords=20` on RDS actions, and a 1-minute window query on CloudWatch Logs when `--runtime-cw-log-group` is passed).

`doctor` exit codes follow TerraTrack's global precedence (`2 > 3 > 4 > 1 > 0`):

- `0`: All probed permissions succeeded.
- `3`: Operational, credential, network, or non-`AccessDenied` API error (takes precedence over `4` if mixed with denied probes).
- `4`: One or more required IAM permissions returned `AccessDenied` / `UnauthorizedOperation`.
