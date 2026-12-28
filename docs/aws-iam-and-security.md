# Security Model & AWS IAM Setup

TerraTrack is designed to run safely inside CI/CD pipelines and security review workstations with zero mutations to Terraform state or AWS infrastructure.

## Safety Guarantees

1. **Zero-network static scan (`terratrack scan`):**
   - `internal/cli/scan.go` and `internal/report` do not import `internal/ingest/aws` or any `github.com/aws/*` package (enforced by AST tests in CI).
   - Running `terratrack scan <plan.json>` never reads AWS credentials, initializes cloud clients, or opens network sockets.
2. **Strictly read-only live mode (`--live` and `doctor`):**
   - Live inspection calls only `sts:GetCallerIdentity`, read-only EC2/RDS/ELBv2/ECS/EKS `Describe*`, `List*`, and `ec2:GetManagedPrefixListEntries` endpoints, and (only when explicitly configured) read-only CloudWatch Logs, S3 (`s3:ListBucket`, `s3:GetObject`), or Amazon Athena query endpoints.
   - No agents, Lambda functions, IAM roles, or sidecars are deployed into AWS.
3. **Account and region alignment guard:**
   - Whenever `--live` is combined with a Terraform plan or state file containing AWS account or region metadata, TerraTrack verifies that both match `sts:GetCallerIdentity` and the active `--region` before evaluating drift or issuing Flow Log queries.
   - Any mismatch aborts immediately with exit code `2` so cross-account misconfiguration cannot produce false drift reports.
4. **VPC and ENI scoping:**
   - `terratrack compare --live` automatically scopes live discovery to VPC IDs referenced in the plan and state (across managed VPCs as well as subnets, route tables, IGWs, security groups, DB subnet groups, and workloads), combined with any explicit `--vpc-id` flags.
   - `terratrack analyze --live` inspects the account/region or restricts collection to explicit `--vpc-id` flags.
   - Live Flow Log queries (CloudWatch Logs Insights, S3 object aggregation, and Athena SQL) are strictly scoped to resolved target ENI IDs. If no unambiguous target ENIs exist, TerraTrack skips the query with a warning on `stderr` rather than scanning an entire log store unscoped.
5. **Fail-closed assurance invariant:**
   - If any AWS collector returns `AccessDenied` or an API error, TerraTrack preserves findings from healthy layers, marks affected checks `failed`, downgrades findings whose accuracy depends on the missing collector to `not_verified`, writes the denied action to `stderr`, and exits with code `4` (even with `--fail-on none`).

## Least-Privilege IAM Policy

Attach the following policy to the IAM role or user used by TerraTrack. Keep only the optional runtime Flow Logs statement(s) that match the backend you use (`--runtime-cw-log-group`, `--runtime-s3-bucket`, or `--runtime-athena-database`).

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
        "ec2:DescribeNetworkAcls",
        "ec2:DescribeManagedPrefixLists",
        "ec2:GetManagedPrefixListEntries",
        "ec2:DescribeAddresses",
        "ec2:DescribeSecurityGroups",
        "ec2:DescribeSecurityGroupRules",
        "ec2:DescribeInstances",
        "ec2:DescribeNetworkInterfaces",
        "ec2:DescribeFlowLogs",
        "rds:DescribeDBInstances",
        "rds:DescribeDBSubnetGroups",
        "elasticloadbalancing:DescribeLoadBalancers",
        "elasticloadbalancing:DescribeListeners",
        "elasticloadbalancing:DescribeRules",
        "elasticloadbalancing:DescribeTargetGroups",
        "elasticloadbalancing:DescribeTargetHealth",
        "ecs:ListClusters",
        "ecs:ListServices",
        "ecs:DescribeServices",
        "ecs:ListTasks",
        "ecs:DescribeTasks",
        "eks:ListClusters",
        "eks:DescribeCluster"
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
    },
    {
      "Sid": "TerraTrackOptionalS3FlowLogs",
      "Effect": "Allow",
      "Action": [
        "s3:ListBucket",
        "s3:GetObject"
      ],
      "Resource": [
        "arn:aws:s3:::YOUR-FLOW-LOGS-BUCKET",
        "arn:aws:s3:::YOUR-FLOW-LOGS-BUCKET/*"
      ]
    },
    {
      "Sid": "TerraTrackOptionalAthenaFlowLogs",
      "Effect": "Allow",
      "Action": [
        "athena:StartQueryExecution",
        "athena:GetQueryExecution",
        "athena:GetQueryResults",
        "athena:GetWorkGroup"
      ],
      "Resource": "*"
    }
  ]
}
```

> [!NOTE]
> When using Amazon Athena (`--runtime-athena-database` and `--runtime-athena-table`), AWS Athena also requires read access to the Glue Data Catalog database/table (`glue:GetDatabase`, `glue:GetTable`, `glue:GetPartitions`), `s3:ListBucket` / `s3:GetObject` on the source Flow Logs bucket, and S3 write access (`s3:PutObject`, `s3:GetBucketLocation`) on the query result bucket specified in `--runtime-athena-output` (or configured on the Athena workgroup).

### Why Each Action Is Required

| Action(s) | Used For |
| :--- | :--- |
| `sts:GetCallerIdentity` | Account identity verification and cross-account alignment guard. |
| `ec2:DescribeVpcs`, `DescribeSubnets`, `DescribeRouteTables`, `DescribeInternetGateways` | VPC topology, main route table fallback, active IGW vs `blackhole`/`eigw-*` reachability. |
| `ec2:DescribeNetworkAcls` | Explicit subnet and default VPC Network ACL rules for NACL ingress/egress mitigation evaluation. |
| `ec2:DescribeManagedPrefixLists`, `GetManagedPrefixListEntries` | Expanding `pl-*` references in security group ingress rules to canonical IPv4/IPv6 CIDRs. |
| `ec2:DescribeAddresses` | Elastic IP associations for indirect public IP exposure on EC2 instances and ENIs. |
| `ec2:DescribeSecurityGroups`, `DescribeSecurityGroupRules` | Canonicalized ingress rules across attached and managed security groups (chunked at 200 SGs per EC2 filter batch). |
| `ec2:DescribeInstances`, `DescribeNetworkInterfaces` | EC2 workload discovery, ENI public IPs, ECS task ENI enrichment, and deterministic RDS-to-ENI attribution. |
| `ec2:DescribeFlowLogs` | Active `ALL`/`ACCEPT` Flow Log coverage, `created_at` minimum-window checks, and v5 field detection (`flow-direction`, `tcp-flags`). |
| `rds:DescribeDBInstances`, `rds:DescribeDBSubnetGroups` | RDS `publicly_accessible` status, subnet group mapping, and attached security groups. |
| `elasticloadbalancing:DescribeLoadBalancers`, `DescribeListeners`, `DescribeRules`, `DescribeTargetGroups`, `DescribeTargetHealth` | Tracing internet-facing ALB/NLB forwarding paths through listeners, rules, and target groups to backend EC2/ECS workloads. |
| `ecs:ListClusters`, `ListServices`, `DescribeServices`, `ListTasks`, `DescribeTasks` | Discovering ECS `awsvpc` services, target group bindings, and running task ENIs. |
| `eks:ListClusters`, `DescribeCluster` | Evaluating EKS Kubernetes API server public access (`endpoint_public_access` and `public_access_cidrs` on `tcp/6443`). |
| `logs:DescribeLogGroups`, `StartQuery`, `GetQueryResults` | Optional aggregated VPC Flow Log queries via CloudWatch Logs Insights (`--runtime-cw-log-group`). |
| `s3:ListBucket`, `s3:GetObject` | Optional direct streaming and aggregation of plain-text, GZIP, or Parquet VPC Flow Logs in S3 (`--runtime-s3-bucket`). |
| `athena:StartQueryExecution`, `GetQueryExecution`, `GetQueryResults`, `GetWorkGroup` | Optional ENI-scoped aggregated SQL queries over VPC Flow Logs in Amazon Athena (`--runtime-athena-database`, `--runtime-athena-table`). |

## Verifying Permissions with `terratrack doctor`

Run `doctor` before enabling `--live` in CI:

```bash
# Core read-only permissions
terratrack doctor --region us-east-1

# Include CloudWatch Logs Insights probes
terratrack doctor --region us-east-1 --runtime-cw-log-group /aws/vpc/flow-logs -o json

# Include S3 Flow Logs bucket probe
terratrack doctor --region us-east-1 \
  --runtime-s3-bucket my-vpc-flow-logs-bucket \
  --runtime-s3-prefix AWSLogs/123456789012/vpcflowlogs/us-east-1/

# Include Athena workgroup probe
terratrack doctor --region us-east-1 \
  --runtime-athena-database flow_logs_db \
  --runtime-athena-workgroup primary
```

Because RDS actions do not support `DryRun` and EC2 `DryRun` behavior varies across actions, `doctor` executes minimal paginated read-only calls:

- **Identity & EC2:** `sts:GetCallerIdentity`, `ec2:DescribeVpcs`, `ec2:DescribeSubnets`, `ec2:DescribeRouteTables`, `ec2:DescribeInternetGateways`, `ec2:DescribeAddresses`, `ec2:DescribeSecurityGroups`, `ec2:DescribeSecurityGroupRules`, `ec2:DescribeInstances`, `ec2:DescribeNetworkInterfaces`, `ec2:DescribeFlowLogs`, `ec2:DescribeNetworkAcls`, and `ec2:DescribeManagedPrefixLists` (`MaxResults=5` where supported).
- **RDS:** `rds:DescribeDBInstances` and `rds:DescribeDBSubnetGroups` (`MaxRecords=20`).
- **ELBv2, ECS, & EKS:** `elasticloadbalancing:DescribeLoadBalancers` (`PageSize=5`), `elasticloadbalancing:DescribeTargetGroups` (`PageSize=5`), `ecs:ListClusters` (`MaxResults=5`), and `eks:ListClusters` (`MaxResults=5`).
- **Optional CloudWatch (`--runtime-cw-log-group`):** `logs:DescribeLogGroups` (`Limit=5`), `logs:StartQuery` (1-minute window, `limit 1`), and `logs:GetQueryResults`.
- **Optional S3 (`--runtime-s3-bucket`, optional `--runtime-s3-prefix`):** `s3:ListObjectsV2` (`MaxKeys=1`, requires `s3:ListBucket`).
- **Optional Athena (`--runtime-athena-database`, optional `--runtime-athena-workgroup`):** `athena:GetWorkGroup` (defaults to workgroup `primary`).

`doctor` exit codes follow TerraTrack's global precedence (`2 > 3 > 4 > 1 > 0`):

- `0`: All probed permissions succeeded.
- `3`: Operational, credential, network, or non-`AccessDenied` API error (takes precedence over `4` if mixed with denied probes).
- `4`: One or more required IAM permissions returned `AccessDenied` / `UnauthorizedOperation`.
