package runtime_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs"
	cwtypes "github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs/types"

	"github.com/alexno10/TerraTrack/internal/ingest/runtime"
	"github.com/alexno10/TerraTrack/internal/model"
)

const specV1Sample = `{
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
}`

func TestLoadValidRuntimeEvidenceV1(t *testing.T) {
	ev, err := runtime.Load(strings.NewReader(specV1Sample))
	if err != nil {
		t.Fatalf("Load returned unexpected error: %v", err)
	}
	if ev.SchemaVersion != "v1" {
		t.Fatalf("SchemaVersion = %q, want v1", ev.SchemaVersion)
	}
	if ev.Source != "aws_vpc_flow_logs" || ev.AccountID != "123456789012" || ev.Region != "us-east-1" {
		t.Fatalf("unexpected header metadata: %+v", ev)
	}
	wantStart := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	wantEnd := time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC)
	if !ev.Window.Start.Equal(wantStart) || !ev.Window.End.Equal(wantEnd) {
		t.Fatalf("Window = %+v, want [%v, %v]", ev.Window, wantStart, wantEnd)
	}
	if len(ev.FlowLogCoverage) != 1 {
		t.Fatalf("len(FlowLogCoverage) = %d, want 1", len(ev.FlowLogCoverage))
	}
	cov := ev.FlowLogCoverage[0]
	if cov.ResourceID != "vpc-0a1b2c3d4e5f" || cov.ResourceType != "vpc" || !cov.Active || cov.TrafficType != "ALL" {
		t.Fatalf("unexpected coverage: %+v", cov)
	}
	if cov.CreatedAt == nil || !cov.CreatedAt.Equal(time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("unexpected coverage CreatedAt: %v", cov.CreatedAt)
	}
	if !cov.HasFlowDirection || !cov.HasTCPFlags {
		t.Fatalf("expected HasFlowDirection and HasTCPFlags true: %+v", cov)
	}
	if len(ev.Observations) != 1 {
		t.Fatalf("len(Observations) = %d, want 1", len(ev.Observations))
	}
	obs := ev.Observations[0]
	if obs.WorkloadHint != "orders-db-prod" {
		t.Fatalf("WorkloadHint = %q, want orders-db-prod", obs.WorkloadHint)
	}
	if obs.Direction != "ingress" || obs.Protocol != "tcp" || obs.Action != "ACCEPT" || obs.DstPort != 5432 {
		t.Fatalf("unexpected observation fields: %+v", obs)
	}
	if obs.TCPSynOnly == nil || !*obs.TCPSynOnly {
		t.Fatalf("TCPSynOnly = %v, want true", obs.TCPSynOnly)
	}
	if !obs.SrcIsPublic || len(obs.ObservedSrcCIDRs) != 1 || obs.ObservedSrcCIDRs[0] != "198.51.100.0/24" {
		t.Fatalf("unexpected source fields: %+v", obs)
	}
	if obs.PacketCount != 142 || obs.ByteCount != 28400 {
		t.Fatalf("unexpected counts: packets=%d bytes=%d", obs.PacketCount, obs.ByteCount)
	}

	t.Run("defaults direction and normalizes protocol and cidr", func(t *testing.T) {
		raw := `{
			"schema_version": "v1",
			"source": "aws_vpc_flow_logs",
			"account_id": "123456789012",
			"region": "us-east-1",
			"window": {
				"start": "2026-12-10T00:00:00Z",
				"end": "2026-12-11T00:00:00Z"
			},
			"flow_log_coverage": [
				{
					"resource_id": "subnet-1",
					"resource_type": "subnet",
					"active": true,
					"traffic_type": "ACCEPT"
				}
			],
			"observations": [
				{
					"interface_id": "eni-1",
					"dst_addr": "10.0.1.5",
					"dst_port": 443,
					"protocol": "6",
					"observed_src_cidrs": ["198.51.100.42/24"],
					"action": "ACCEPT",
					"packet_count": 1,
					"byte_count": 64
				}
			]
		}`
		got, err := runtime.Load(strings.NewReader(raw))
		if err != nil {
			t.Fatalf("Load failed: %v", err)
		}
		if got.FlowLogCoverage[0].CreatedAt != nil {
			t.Fatalf("expected nil CreatedAt, got %v", got.FlowLogCoverage[0].CreatedAt)
		}
		o := got.Observations[0]
		if o.Direction != "unknown" {
			t.Fatalf("Direction = %q, want unknown", o.Direction)
		}
		if o.Protocol != "tcp" {
			t.Fatalf("Protocol = %q, want tcp", o.Protocol)
		}
		if o.ObservedSrcCIDRs[0] != "198.51.100.0/24" {
			t.Fatalf("ObservedSrcCIDRs[0] = %q, want 198.51.100.0/24", o.ObservedSrcCIDRs[0])
		}
	})

	t.Run("LoadFile valid reads and validates", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "evidence.json")
		if err := os.WriteFile(p, []byte(specV1Sample), 0o600); err != nil {
			t.Fatalf("write temp file: %v", err)
		}
		got, err := runtime.LoadFile(p)
		if err != nil {
			t.Fatalf("LoadFile failed: %v", err)
		}
		if got.SchemaVersion != "v1" || len(got.Observations) != 1 {
			t.Fatalf("unexpected LoadFile result: %+v", got)
		}
	})

	t.Run("LoadFile missing returns IOError", func(t *testing.T) {
		missing := filepath.Join(t.TempDir(), "does-not-exist.json")
		_, err := runtime.LoadFile(missing)
		var ioErr *runtime.IOError
		if !errors.As(err, &ioErr) {
			t.Fatalf("expected *runtime.IOError, got %T (%v)", err, err)
		}
		if ioErr.Path != missing || errors.Unwrap(ioErr) == nil {
			t.Fatalf("unexpected IOError fields: %+v", ioErr)
		}
	})
}

func TestLoadInvalidRuntimeEvidenceReturnsValidationError(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{
			name: "wrong schema_version",
			body: strings.Replace(specV1Sample, `"schema_version": "v1"`, `"schema_version": "v2"`, 1),
		},
		{
			name: "window end equal start",
			body: strings.Replace(specV1Sample, `"2026-12-24T00:00:00Z"`, `"2026-12-10T00:00:00Z"`, 1),
		},
		{
			name: "window end before start",
			body: strings.Replace(specV1Sample, `"2026-12-24T00:00:00Z"`, `"2026-12-09T00:00:00Z"`, 1),
		},
		{
			name: "invalid window start",
			body: strings.Replace(specV1Sample, `"2026-12-10T00:00:00Z"`, `"2026-12-10"`, 1),
		},
		{
			name: "invalid resource_type",
			body: strings.Replace(specV1Sample, `"resource_type": "vpc"`, `"resource_type": "nat"`, 1),
		},
		{
			name: "invalid traffic_type",
			body: strings.Replace(specV1Sample, `"traffic_type": "ALL"`, `"traffic_type": "BOTH"`, 1),
		},
		{
			name: "invalid created_at",
			body: strings.Replace(specV1Sample, `"created_at": "2026-11-01T00:00:00Z"`, `"created_at": "not-a-time"`, 1),
		},
		{
			name: "empty created_at",
			body: strings.Replace(specV1Sample, `"created_at": "2026-11-01T00:00:00Z"`, `"created_at": ""`, 1),
		},
		{
			name: "invalid direction",
			body: strings.Replace(specV1Sample, `"direction": "ingress"`, `"direction": "inbound"`, 1),
		},
		{
			name: "invalid action",
			body: strings.Replace(specV1Sample, `"action": "ACCEPT"`, `"action": "ALLOW"`, 1),
		},
		{
			name: "dst_port too high",
			body: strings.Replace(specV1Sample, `"dst_port": 5432`, `"dst_port": 70000`, 1),
		},
		{
			name: "dst_port negative",
			body: strings.Replace(specV1Sample, `"dst_port": 5432`, `"dst_port": -1`, 1),
		},
		{
			name: "negative packet_count",
			body: strings.Replace(specV1Sample, `"packet_count": 142`, `"packet_count": -1`, 1),
		},
		{
			name: "negative byte_count",
			body: strings.Replace(specV1Sample, `"byte_count": 28400`, `"byte_count": -10`, 1),
		},
		{
			name: "malformed observed_src_cidrs",
			body: strings.Replace(specV1Sample, `"198.51.100.0/24"`, `"not-a-cidr"`, 1),
		},
		{
			name: "empty input",
			body: "   ",
		},
		{
			name: "malformed json syntax",
			body: `{"schema_version": "v1",`,
		},
		{
			name: "trailing json data",
			body: specV1Sample + ` {"extra": true}`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := runtime.Load(strings.NewReader(tc.body))
			var valErr *runtime.ValidationError
			if !errors.As(err, &valErr) {
				t.Fatalf("expected *runtime.ValidationError, got %T (%v)", err, err)
			}
		})
	}
}

func TestBuildInsightsQueryScopedAndAggregated(t *testing.T) {
	q := runtime.BuildInsightsQuery([]string{"eni-1", "eni-2"}, false, false)
	if !strings.Contains(q, `filter interfaceId in ["eni-1","eni-2"]`) {
		t.Fatalf("query missing scoped ENI filter: %s", q)
	}
	if !strings.Contains(q, `filter action in ["ACCEPT","REJECT"]`) {
		t.Fatalf("query missing ACCEPT/REJECT action filter: %s", q)
	}
	if !strings.Contains(q, "stats sum(packets) as packet_count, sum(bytes) as byte_count by ") {
		t.Fatalf("query missing stats aggregation: %s", q)
	}
	if strings.Contains(q, "flowDirection") || strings.Contains(q, "tcpFlags") {
		t.Fatalf("query unexpectedly included optional v5 fields: %s", q)
	}

	qDir := runtime.BuildInsightsQuery([]string{"eni-1"}, true, false)
	if !strings.Contains(qDir, "flowDirection") || strings.Contains(qDir, "tcpFlags") {
		t.Fatalf("unexpected optional fields for hasFlowDirection=true: %s", qDir)
	}

	qFlags := runtime.BuildInsightsQuery([]string{"eni-1"}, false, true)
	if strings.Contains(qFlags, "flowDirection") || !strings.Contains(qFlags, "tcpFlags") {
		t.Fatalf("unexpected optional fields for hasTCPFlags=true: %s", qFlags)
	}

	qBoth := runtime.BuildInsightsQuery(nil, true, true)
	if strings.Contains(qBoth, "filter interfaceId in") {
		t.Fatalf("expected unscoped query when eniIDs is empty: %s", qBoth)
	}
	if !strings.Contains(qBoth, `filter action in ["ACCEPT","REJECT"]`) {
		t.Fatalf("unscoped query missing ACCEPT/REJECT action filter: %s", qBoth)
	}
	if !strings.Contains(qBoth, "flowDirection") || !strings.Contains(qBoth, "tcpFlags") {
		t.Fatalf("expected both optional v5 fields: %s", qBoth)
	}

	qEscaped := runtime.BuildInsightsQuery([]string{`eni-"1\a`}, false, false)
	if !strings.Contains(qEscaped, `"eni-\"1\\a"`) {
		t.Fatalf("expected escaped ENI ID in query: %s", qEscaped)
	}
}

type mockCWLogsClient struct {
	startFn func(ctx context.Context, in *cloudwatchlogs.StartQueryInput) (*cloudwatchlogs.StartQueryOutput, error)
	getFn   func(ctx context.Context, in *cloudwatchlogs.GetQueryResultsInput) (*cloudwatchlogs.GetQueryResultsOutput, error)
}

func (m *mockCWLogsClient) StartQuery(ctx context.Context, in *cloudwatchlogs.StartQueryInput, _ ...func(*cloudwatchlogs.Options)) (*cloudwatchlogs.StartQueryOutput, error) {
	return m.startFn(ctx, in)
}

func (m *mockCWLogsClient) GetQueryResults(ctx context.Context, in *cloudwatchlogs.GetQueryResultsInput, _ ...func(*cloudwatchlogs.Options)) (*cloudwatchlogs.GetQueryResultsOutput, error) {
	return m.getFn(ctx, in)
}

func cwField(k, v string) cwtypes.ResultField {
	return cwtypes.ResultField{Field: aws.String(k), Value: aws.String(v)}
}

func TestQueryFlowLogsPollingSuccessAndTimeout(t *testing.T) {
	fixedNow := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	coverages := []model.FlowLogCoverage{
		{
			ResourceID:       "vpc-1",
			ResourceType:     "vpc",
			Active:           true,
			TrafficType:      "ALL",
			HasFlowDirection: true,
			HasTCPFlags:      true,
		},
	}

	t.Run("polls running then complete and normalizes rows", func(t *testing.T) {
		var calls atomic.Int32
		var capturedStart *cloudwatchlogs.StartQueryInput
		client := &mockCWLogsClient{
			startFn: func(_ context.Context, in *cloudwatchlogs.StartQueryInput) (*cloudwatchlogs.StartQueryOutput, error) {
				capturedStart = in
				return &cloudwatchlogs.StartQueryOutput{QueryId: aws.String("q-123")}, nil
			},
			getFn: func(_ context.Context, in *cloudwatchlogs.GetQueryResultsInput) (*cloudwatchlogs.GetQueryResultsOutput, error) {
				if aws.ToString(in.QueryId) != "q-123" {
					t.Fatalf("QueryId = %q, want q-123", aws.ToString(in.QueryId))
				}
				if calls.Add(1) == 1 {
					return &cloudwatchlogs.GetQueryResultsOutput{Status: cwtypes.QueryStatusRunning}, nil
				}
				return &cloudwatchlogs.GetQueryResultsOutput{
					Status: cwtypes.QueryStatusComplete,
					Results: [][]cwtypes.ResultField{
						{
							cwField("interfaceId", "eni-pub"),
							cwField("srcAddr", "198.51.100.42"),
							cwField("dstAddr", "10.0.1.25"),
							cwField("dstPort", "5432"),
							cwField("protocol", "6"),
							cwField("action", "accept"),
							cwField("flowDirection", "ingress"),
							cwField("tcpFlags", "2"),
							cwField("packet_count", "142"),
							cwField("byte_count", "28400"),
						},
						{
							cwField("interfaceId", "eni-priv"),
							cwField("srcAddr", "10.0.1.5"),
							cwField("dstAddr", "10.0.1.25"),
							cwField("dstPort", "53"),
							cwField("protocol", "17"),
							cwField("action", "REJECT"),
							cwField("flowDirection", ""),
							cwField("tcpFlags", "18"),
							cwField("packet_count", "10"),
							cwField("byte_count", "800"),
						},
						{
							cwField("interfaceId", "eni-v6"),
							cwField("srcAddr", "2001:4860:4860::8888"),
							cwField("dstAddr", "2001:db8::1"),
							cwField("dstPort", "443"),
							cwField("protocol", "6"),
							cwField("action", "ACCEPT"),
							cwField("flowDirection", "egress"),
							cwField("tcpFlags", "-"),
							cwField("packet_count", "5"),
							cwField("byte_count", "500"),
						},
					},
				}, nil
			},
		}

		ev, err := runtime.QueryFlowLogs(context.Background(), client, runtime.CWQueryOptions{
			LogGroup:         "/aws/vpc/flow-logs",
			AccountID:        "123456789012",
			Region:           "us-east-1",
			ENIIDs:           []string{"eni-pub", "eni-priv"},
			Window:           7 * 24 * time.Hour,
			Timeout:          5 * time.Second,
			HasFlowDirection: true,
			HasTCPFlags:      true,
			Coverages:        coverages,
			Now:              func() time.Time { return fixedNow },
		})
		if err != nil {
			t.Fatalf("QueryFlowLogs returned error: %v", err)
		}
		if capturedStart == nil || aws.ToString(capturedStart.LogGroupName) != "/aws/vpc/flow-logs" {
			t.Fatalf("unexpected StartQueryInput: %+v", capturedStart)
		}
		if aws.ToInt64(capturedStart.EndTime) != fixedNow.Unix() || aws.ToInt64(capturedStart.StartTime) != fixedNow.Add(-7*24*time.Hour).Unix() {
			t.Fatalf("unexpected query window: start=%d end=%d", aws.ToInt64(capturedStart.StartTime), aws.ToInt64(capturedStart.EndTime))
		}
		if ev.SchemaVersion != "v1" || ev.Source != "aws_vpc_flow_logs" || ev.AccountID != "123456789012" || ev.Region != "us-east-1" {
			t.Fatalf("unexpected evidence header: %+v", ev)
		}
		if len(ev.Observations) != 3 {
			t.Fatalf("len(Observations) = %d, want 3", len(ev.Observations))
		}

		o0 := ev.Observations[0]
		if o0.Protocol != "tcp" || o0.Action != "ACCEPT" || o0.Direction != "ingress" || !o0.SrcIsPublic {
			t.Fatalf("unexpected obs[0]: %+v", o0)
		}
		if o0.TCPSynOnly == nil || !*o0.TCPSynOnly {
			t.Fatalf("obs[0].TCPSynOnly = %v, want true", o0.TCPSynOnly)
		}
		if len(o0.ObservedSrcCIDRs) != 1 || o0.ObservedSrcCIDRs[0] != "198.51.100.42/32" {
			t.Fatalf("obs[0].ObservedSrcCIDRs = %v, want [198.51.100.42/32]", o0.ObservedSrcCIDRs)
		}

		o1 := ev.Observations[1]
		if o1.Protocol != "udp" || o1.Action != "REJECT" || o1.Direction != "unknown" || o1.SrcIsPublic {
			t.Fatalf("unexpected obs[1]: %+v", o1)
		}
		if o1.TCPSynOnly == nil || *o1.TCPSynOnly {
			t.Fatalf("obs[1].TCPSynOnly = %v, want false (SYN+ACK)", o1.TCPSynOnly)
		}

		o2 := ev.Observations[2]
		if !o2.SrcIsPublic || o2.Direction != "egress" || o2.TCPSynOnly != nil {
			t.Fatalf("unexpected obs[2]: %+v", o2)
		}
		if len(o2.ObservedSrcCIDRs) != 1 || o2.ObservedSrcCIDRs[0] != "2001:4860:4860::8888/128" {
			t.Fatalf("obs[2].ObservedSrcCIDRs = %v, want [2001:4860:4860::8888/128]", o2.ObservedSrcCIDRs)
		}
	})

	t.Run("timeout returns error cleanly", func(t *testing.T) {
		client := &mockCWLogsClient{
			startFn: func(_ context.Context, _ *cloudwatchlogs.StartQueryInput) (*cloudwatchlogs.StartQueryOutput, error) {
				return &cloudwatchlogs.StartQueryOutput{QueryId: aws.String("q-timeout")}, nil
			},
			getFn: func(_ context.Context, _ *cloudwatchlogs.GetQueryResultsInput) (*cloudwatchlogs.GetQueryResultsOutput, error) {
				return &cloudwatchlogs.GetQueryResultsOutput{Status: cwtypes.QueryStatusRunning}, nil
			},
		}

		_, err := runtime.QueryFlowLogs(context.Background(), client, runtime.CWQueryOptions{
			LogGroup: "/aws/vpc/flow-logs",
			Window:   time.Hour,
			Timeout:  40 * time.Millisecond,
		})
		if err == nil {
			t.Fatal("expected timeout error, got nil")
		}
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expected context.DeadlineExceeded, got %v", err)
		}
	})

	t.Run("terminal failure statuses return error", func(t *testing.T) {
		for _, status := range []cwtypes.QueryStatus{
			cwtypes.QueryStatusFailed,
			cwtypes.QueryStatusCancelled,
			cwtypes.QueryStatusTimeout,
		} {
			t.Run(string(status), func(t *testing.T) {
				client := &mockCWLogsClient{
					startFn: func(_ context.Context, _ *cloudwatchlogs.StartQueryInput) (*cloudwatchlogs.StartQueryOutput, error) {
						return &cloudwatchlogs.StartQueryOutput{QueryId: aws.String("q-fail")}, nil
					},
					getFn: func(_ context.Context, _ *cloudwatchlogs.GetQueryResultsInput) (*cloudwatchlogs.GetQueryResultsOutput, error) {
						return &cloudwatchlogs.GetQueryResultsOutput{Status: status}, nil
					},
				}
				_, err := runtime.QueryFlowLogs(context.Background(), client, runtime.CWQueryOptions{
					LogGroup: "/aws/vpc/flow-logs",
					Window:   time.Hour,
				})
				if err == nil {
					t.Fatalf("expected error for status %s, got nil", status)
				}
			})
		}
	})

	t.Run("skips NODATA and non-ACCEPT/REJECT rows and round-trips through Load", func(t *testing.T) {
		client := &mockCWLogsClient{
			startFn: func(_ context.Context, _ *cloudwatchlogs.StartQueryInput) (*cloudwatchlogs.StartQueryOutput, error) {
				return &cloudwatchlogs.StartQueryOutput{QueryId: aws.String("q-nodata")}, nil
			},
			getFn: func(_ context.Context, _ *cloudwatchlogs.GetQueryResultsInput) (*cloudwatchlogs.GetQueryResultsOutput, error) {
				return &cloudwatchlogs.GetQueryResultsOutput{
					Status: cwtypes.QueryStatusComplete,
					Results: [][]cwtypes.ResultField{
						{
							cwField("interfaceId", "eni-nodata"),
							cwField("srcAddr", "-"),
							cwField("dstAddr", "-"),
							cwField("dstPort", "-"),
							cwField("protocol", "-"),
							cwField("action", "-"),
							cwField("logStatus", "NODATA"),
							cwField("packet_count", "0"),
							cwField("byte_count", "0"),
						},
						{
							cwField("interfaceId", "eni-skip"),
							cwField("srcAddr", "-"),
							cwField("dstAddr", "-"),
							cwField("dstPort", "not-a-port"),
							cwField("protocol", "-"),
							cwField("action", "SKIPDATA"),
							cwField("packet_count", "-"),
							cwField("byte_count", "-"),
						},
						{
							cwField("interfaceId", "eni-valid"),
							cwField("srcAddr", "198.51.100.10"),
							cwField("dstAddr", "10.0.1.25"),
							cwField("dstPort", "5432"),
							cwField("protocol", "6"),
							cwField("action", "ACCEPT"),
							cwField("packet_count", "12"),
							cwField("byte_count", "1200"),
						},
					},
				}, nil
			},
		}

		ev, err := runtime.QueryFlowLogs(context.Background(), client, runtime.CWQueryOptions{
			LogGroup: "/aws/vpc/flow-logs",
			Window:   time.Hour,
			Now:      func() time.Time { return fixedNow },
		})
		if err != nil {
			t.Fatalf("QueryFlowLogs returned unexpected error: %v", err)
		}
		if len(ev.Observations) != 1 {
			t.Fatalf("len(Observations) = %d, want 1 (got %+v)", len(ev.Observations), ev.Observations)
		}
		if ev.Observations[0].InterfaceID != "eni-valid" || ev.Observations[0].Action != "ACCEPT" {
			t.Fatalf("unexpected observation: %+v", ev.Observations[0])
		}
		encoded, err := json.Marshal(ev)
		if err != nil {
			t.Fatalf("json.Marshal failed: %v", err)
		}
		reloaded, err := runtime.Load(bytes.NewReader(encoded))
		if err != nil {
			t.Fatalf("runtime.Load failed on QueryFlowLogs output: %v", err)
		}
		if len(reloaded.Observations) != 1 || reloaded.Observations[0].Action != "ACCEPT" {
			t.Fatalf("unexpected reloaded evidence: %+v", reloaded)
		}
	})

	t.Run("invalid options return error", func(t *testing.T) {
		client := &mockCWLogsClient{}
		if _, err := runtime.QueryFlowLogs(context.Background(), client, runtime.CWQueryOptions{Window: time.Hour}); err == nil {
			t.Fatal("expected error for empty LogGroup")
		}
		if _, err := runtime.QueryFlowLogs(context.Background(), client, runtime.CWQueryOptions{LogGroup: "/g"}); err == nil {
			t.Fatal("expected error for zero Window")
		}
		nilStartClient := &mockCWLogsClient{
			startFn: func(_ context.Context, _ *cloudwatchlogs.StartQueryInput) (*cloudwatchlogs.StartQueryOutput, error) {
				return nil, nil
			},
		}
		if _, err := runtime.QueryFlowLogs(context.Background(), nilStartClient, runtime.CWQueryOptions{LogGroup: "/g", Window: time.Hour}); err == nil {
			t.Fatal("expected error for nil StartQuery output")
		}
	})
}
