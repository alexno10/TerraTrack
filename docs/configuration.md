# Configuration & Suppressions (`.terratrack.yaml`)

TerraTrack supports a project-level configuration file for scoped, time-bound suppressions, custom sensitive port policies, and severity thresholds.

## Discovery and CLI Flags

By default, `terratrack scan`, `compare`, and `analyze` look for `.terratrack.yaml` (or `.terratrack.yml`) in the current working directory.

- `--config <path>`: Load configuration from an explicit file path (exits `2` if missing or invalid).
- `--no-config`: Disable automatic `.terratrack.yaml` discovery.
- An explicit CLI `--fail-on <severity>` flag always overrides `severity.fail_on` from `.terratrack.yaml`.

Unknown YAML keys fail fast with exit code `2` so typos in suppressions or port definitions are never silently ignored.

## Schema (`version: 1`)

```yaml
version: 1

severity:
  fail_on: high
  overrides:
    TT-NET-002: info

sensitive_ports:
  mode: merge       # "merge" (default) extends built-in ports; "replace" uses only lists below
  tier1:
    - 9092          # Kafka broker
  tier2:
    - 8080          # Internal admin HTTP
  exclude:
    - 21            # Optional ports removed from both built-in and custom lists

suppressions:
  - rule_id: TT-NET-001
    resource: aws_db_instance.legacy_reporting
    reason: "Temporary migration window tracked in SEC-412"
    expires: "2027-06-01"

  - rule_id: TT-NET-002
    resource: "module.batch.aws_security_group.worker*"
    reason: "Private batch security group scheduled for Q3 cleanup"
    expires: "2027-09-30T23:59:59Z"
```

## Field Reference

### `severity`

- `fail_on`: Default failure threshold (`critical`, `high`, `medium`, `low`, `info`, or `none`). Overridden when `--fail-on` is passed on the CLI.
- `overrides`: Map of valid TerraTrack rule IDs (`TT-NET-001..004`, `TT-DRIFT-001..003`, `TT-OBS-001`) to a non-`none` severity (`critical`, `high`, `medium`, `low`, or `info`). Applied before sorting, summary tallying, SARIF severity mapping, and exit-code evaluation.

### `sensitive_ports`

- `mode`: `"merge"` (default) adds `tier1` and `tier2` to TerraTrack's built-in sensitive ports; `"replace"` evaluates only the ports listed in the config.
- `tier1`: Ports treated as Tier 1 (`CRITICAL` when exposed in `TT-NET-001`, `LOW` in `TT-NET-002`). If a port appears in both `tier1` and `tier2`, `tier1` wins.
- `tier2`: Ports treated as Tier 2 (`HIGH` when exposed in `TT-NET-001`, `INFO` in `TT-NET-002`).
- `exclude`: Ports removed from both tiers (`1..65535`).

### `suppressions`

Every suppression entry requires all four fields so exceptions remain auditable:

- `rule_id`: Exact TerraTrack rule ID (for example `TT-NET-001`).
- `resource`: Exact `terraform_address`, exact `cloud_id`, or a glob pattern matched with Go `path.Match` (supporting `*`, `?`, `[...]`).
- `reason`: Non-empty justification explaining why the exception is accepted.
- `expires`: Expiration date (`YYYY-MM-DD`, evaluated as `23:59:59Z` UTC) or full RFC3339 timestamp.

### Expiration and Reporting Behavior

- **Active suppression (`now <= expires`):** Matching findings are excluded from active `findings[]` and exit-code evaluation, recorded under `suppressed_findings[]` in JSON output, shown under `Suppressed Findings:` in text output, and emitted with native SARIF `suppressions` metadata (`kind: "inSource"`, `status: "accepted"`) when running `--format sarif`.
- **Expired suppression (`now > expires`):** Never suppresses any finding. TerraTrack emits a deterministic warning to `stderr`, `report.warnings[]`, and SARIF `invocations[0].toolExecutionNotifications` so stale exceptions are caught immediately in CI.
