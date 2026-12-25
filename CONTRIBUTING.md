# Contributing to TerraTrack

Thanks for taking an interest in TerraTrack.

TerraTrack focuses on evidence-graded AWS Terraform network exposure, drift, and runtime verification. Bug reports, Terraform plan edge cases, AWS networking expertise, documentation improvements, and fixture tests are all welcome.

## Local setup

You need Go `1.24` or later and Git.

```bash
git clone https://github.com/alexno10/TerraTrack.git
cd TerraTrack
go build -mod=readonly -o terratrack .
./terratrack version
```

Try an offline scan against one of the bundled fixtures (no AWS credentials or Terraform binary required):

```bash
./terratrack scan ./testdata/fixtures/fresh-plan-unknowns/plan.json --no-color
```

Sample `.tf` configurations are also under `testdata/terraform/` for generating fresh Terraform plans locally.

## Design principles to preserve

- **Zero-network static scan:** `internal/cli/scan.go` and `internal/report` must never import `internal/ingest/aws` or any `github.com/aws/*` package (enforced in `test/integration/cli_test.go`).
- **Strictly read-only live checks:** AWS collection must never mutate Terraform state or AWS resources, deploy agents, or rely on `DryRun` probes.
- **Evidence over assumptions:** Every finding carries `confirmed`, `inferred`, or `not_verified`. Never treat missing data, disabled Flow Logs, or ambiguous RDS ENIs as a clean pass.
- **Fail-closed exit codes:** Preserve `2 > 3 > 4 > 1 > 0` precedence. Failed required checks must exit `4`, even when `--fail-on none` is passed.
- **Deterministic output:** `-o json --no-timestamp` must produce byte-identical JSON on `stdout`, with all warnings and diagnostics written strictly to `stderr`.

## Running checks

Before opening a pull request, run:

```bash
gofmt -l .
go mod verify
go vet ./...
go test -mod=readonly -race ./...
```

When adding or modifying a rule or parser, include deterministic unit tests and cover missing/partial evidence cases so incomplete data cannot produce false `confirmed` findings.

## Pull requests

Keep pull requests focused on one change. In your description, explain:

- What changed and why.
- How you tested it (including commands run).
- Any edge cases or limitations.

Update `README.md` or `docs/` if CLI commands, flags, rules, or schemas changed. Never commit real AWS credentials, account secrets, or production `.tfstate` files.

## License

TerraTrack is licensed under the [Apache License 2.0](LICENSE). Contributions are accepted under the same license.
