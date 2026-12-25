# Runtime Evidence Input Schema (`v1`)

TerraTrack accepts normalized VPC Flow Log evidence offline via `--runtime-evidence <path>`. This supports air-gapped workflows, deterministic fixtures, and custom collectors without direct CloudWatch access.

## Example

```json
{
  "schema_version": "v1",
  "source": "aws_vpc_flow_logs",
  "account_id": "123456789012",
  "region": "us-east-1",
  "window": {
    "start": "2026-12-10T00:00:00Z",
    "end": "2026-12-24T00:00:00Z"
  },
  "flow_log_coverage": [
    {
      "resource_id": "vpc-0a1b2c3d4e5f",
      "resource_type": "vpc",
      "active": true,
      "traffic_type": "ALL",
      "created_at": "2026-11-01T00:00:00Z",
      "has_flow_direction": true,
      "has_tcp_flags": true
    }
  ],
  "observations": [
    {
      "interface_id": "eni-0123456789abcdef0",
      "workload_hint": "orders-db-prod",
      "dst_addr": "10.0.1.25",
      "dst_port": 5432,
      "protocol": "tcp",
      "direction": "ingress",
      "tcp_syn_only": true,
      "src_is_public": true,
      "observed_src_cidrs": ["198.51.100.0/24"],
      "action": "ACCEPT",
      "packet_count": 142,
      "byte_count": 28400
    }
  ]
}
```

## Fields

### Top-Level Object

| Field | Type | Required | Description |
| :--- | :--- | :---: | :--- |
| `schema_version` | `string` | Yes | Must equal `"v1"`. |
| `source` | `string` | No | Evidence origin identifier (e.g., `"aws_vpc_flow_logs"`). |
| `account_id` | `string` | No | AWS account ID for correlation metadata. |
| `region` | `string` | No | AWS region for correlation metadata. |
| `window` | `object` | Yes | Observation time range (`start` and `end`). |
| `flow_log_coverage` | `array` | No | Coverage entries describing active/inactive Flow Logs. |
| `observations` | `array` | No | Aggregated Flow Log observations. |

### `window`

| Field | Type | Required | Validation |
| :--- | :--- | :---: | :--- |
| `start` | `string` | Yes | Valid RFC3339 timestamp. |
| `end` | `string` | Yes | Valid RFC3339 timestamp strictly after `start` (`end > start`). |

### `flow_log_coverage[]`

| Field | Type | Required | Validation / Default |
| :--- | :--- | :---: | :--- |
| `resource_id` | `string` | No | VPC, Subnet, or ENI identifier. |
| `resource_type` | `string` | Yes | One of `"vpc"`, `"subnet"`, `"eni"`. |
| `active` | `bool` | No | Whether the Flow Log is active (defaults to `false`). |
| `traffic_type` | `string` | Yes | One of `"ALL"`, `"ACCEPT"`, `"REJECT"`. |
| `created_at` | `string \| null` | No | If present (non-null), must be a valid RFC3339 timestamp. |
| `has_flow_direction` | `bool` | No | Whether v5 `flow-direction` is captured (defaults to `false`). |
| `has_tcp_flags` | `bool` | No | Whether v5 `tcp-flags` is captured (defaults to `false`). |

### `observations[]`

| Field | Type | Required | Validation / Normalization |
| :--- | :--- | :---: | :--- |
| `interface_id` | `string` | No | Target ENI ID (e.g., `"eni-..."`). |
| `workload_hint` | `string` | No | Optional workload identifier (`cloud_id` or `terraform_address`) for offline matching. |
| `dst_addr` | `string` | No | Destination IP address. |
| `dst_port` | `int` | No | Integer in `0..65535` (defaults to `0`). |
| `protocol` | `string` | No | Normalized via canonical mapping (`"-1"`/`"all"` -> `"all"`, `"6"` -> `"tcp"`, `"17"` -> `"udp"`, `"1"` -> `"icmp"`, `"58"` -> `"icmpv6"`, lowercase otherwise). |
| `direction` | `string` | No | Defaults to `"unknown"` when omitted or empty; otherwise must be `"ingress"`, `"egress"`, or `"unknown"`. |
| `tcp_syn_only` | `bool \| null` | No | Optional indicator that TCP SYN was set without ACK (`(flags & 2) != 0 && (flags & 16) == 0`). |
| `src_is_public` | `bool` | No | Whether the source address is publicly routable. |
| `observed_src_cidrs` | `string[]` | No | Each entry must be a valid IPv4/IPv6 CIDR prefix; canonicalized to masked form. |
| `action` | `string` | Yes | Must be `"ACCEPT"` or `"REJECT"`. |
| `packet_count` | `int64` | No | Must be `>= 0` (defaults to `0`). |
| `byte_count` | `int64` | No | Must be `>= 0` (defaults to `0`). |

## Validation & Error Behavior

- Root payload must be a single JSON object with no empty input and no trailing data.
- Missing or unreadable files return `*runtime.IOError`, mapped by the CLI to exit code **`2`**.
- Invalid JSON syntax or any schema violation returns `*runtime.ValidationError`, which marks dependent runtime checks (`TT-NET-003`, `TT-NET-004`, and offline `TT-OBS-001`) as `failed` and exits with code **`4`** (fail-closed).
