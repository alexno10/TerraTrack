# Sample Terraform Configurations (`testdata/terraform/`)

These standalone `.tf` examples demonstrate common AWS network and workload exposure patterns evaluated by TerraTrack. They are intentionally small and self-contained so you can inspect the HCL, generate a Terraform plan JSON, and run `terratrack scan` locally.

| Directory | Scenario | Expected Static Rule (`terratrack scan`) |
| :--- | :--- | :--- |
| `exposed-rds/` | Public subnet with IGW route, `publicly_accessible = true` RDS PostgreSQL instance, and SG allowing `0.0.0.0/0:5432` | `TT-NET-001` (`CRITICAL`, `inferred`), exit `1` |
| `mitigated-sg/` | Private subnet (no IGW route), EC2 with `associate_public_ip_address = false`, and SG allowing `0.0.0.0/0:22` | `TT-NET-002` (`INFO`, `inferred`), exit `0` under default `--fail-on medium` |
| `public-ec2-eip/` | Public subnet with IGW route, EC2 with `associate_public_ip_address = false` exposed indirectly via `aws_eip_association`, plus standalone `aws_vpc_security_group_ingress_rule` (`22`, `5432`) | `TT-NET-001` (`CRITICAL` on `5432`, `HIGH` on `22`, `inferred`), exit `1` |
| `private-secure/` | Private subnet, private RDS (`publicly_accessible = false`), and SG permitting `5432` only from the application SG | Zero findings, exit `0` |
| `alb-private-ec2/` | Private EC2 without public IP exposed via internet-facing ALB on sensitive port `9200` (`Internet -> ALB -> TargetGroup -> EC2`) | `TT-NET-001` (`CRITICAL`, `inferred`), exit `1` |
| `nacl-mitigated/` | Public EC2 with SG allowing `0.0.0.0/0:5432`, blocked by subnet NACL deny rule `#50` | `TT-NET-002` (`LOW`, `inferred`, NACL-mitigated), exit `0` under default `--fail-on medium` |

## Running Against a Sample Configuration

Each directory requires only `terraform init` and `terraform plan` (no `terraform apply`):

```bash
cd testdata/terraform/exposed-rds
terraform init -backend=false
terraform plan -out=tfplan
terraform show -json tfplan > plan.json

terratrack scan plan.json
```

To test TerraTrack immediately without installing Terraform or configuring AWS credentials, use the pre-generated JSON fixtures under `testdata/fixtures/` (for example, `terratrack scan testdata/fixtures/fresh-plan-unknowns/plan.json`).
