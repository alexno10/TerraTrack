package runtime_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/athena"
	athenatypes "github.com/aws/aws-sdk-go-v2/service/athena/types"

	"github.com/alexno10/TerraTrack/internal/ingest/runtime"
	"github.com/alexno10/TerraTrack/internal/model"
)

type mockAthenaClient struct {
	startFn func(ctx context.Context, in *athena.StartQueryExecutionInput) (*athena.StartQueryExecutionOutput, error)
	execFn  func(ctx context.Context, in *athena.GetQueryExecutionInput) (*athena.GetQueryExecutionOutput, error)
	resFn   func(ctx context.Context, in *athena.GetQueryResultsInput) (*athena.GetQueryResultsOutput, error)
}

func (m *mockAthenaClient) StartQueryExecution(ctx context.Context, in *athena.StartQueryExecutionInput, _ ...func(*athena.Options)) (*athena.StartQueryExecutionOutput, error) {
	return m.startFn(ctx, in)
}

func (m *mockAthenaClient) GetQueryExecution(ctx context.Context, in *athena.GetQueryExecutionInput, _ ...func(*athena.Options)) (*athena.GetQueryExecutionOutput, error) {
	return m.execFn(ctx, in)
}

func (m *mockAthenaClient) GetQueryResults(ctx context.Context, in *athena.GetQueryResultsInput, _ ...func(*athena.Options)) (*athena.GetQueryResultsOutput, error) {
	return m.resFn(ctx, in)
}

func athenaRow(vals ...*string) athenatypes.Row {
	data := make([]athenatypes.Datum, len(vals))
	for i, v := range vals {
		data[i] = athenatypes.Datum{VarCharValue: v}
	}
	return athenatypes.Row{Data: data}
}

func strPtr(s string) *string {
	return aws.String(s)
}

func TestBuildAthenaFlowQueryValid(t *testing.T) {
	start := time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC)
	end := time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC)

	t.Run("base v2 query without optional fields or ENIs", func(t *testing.T) {
		q, err := runtime.BuildAthenaFlowQuery(runtime.AthenaQueryOptions{
			Database: "flow_logs_db",
			Table:    "vpc_flow_logs",
		}, start, end)
		if err != nil {
			t.Fatalf("BuildAthenaFlowQuery unexpected error: %v", err)
		}
		want := `SELECT interface_id, srcaddr, dstaddr, dstport, protocol, action, SUM(packets) AS packet_count, SUM(bytes) AS byte_count FROM "flow_logs_db"."vpc_flow_logs" WHERE action IN ('ACCEPT', 'REJECT') AND start >= 1797465600 AND start <= 1798070400 GROUP BY interface_id, srcaddr, dstaddr, dstport, protocol, action`
		if q != want {
			t.Fatalf("query mismatch:\n got: %s\nwant: %s", q, want)
		}
	})

	t.Run("v5 query with flow_direction, tcp_flags, and ENI filter", func(t *testing.T) {
		q, err := runtime.BuildAthenaFlowQuery(runtime.AthenaQueryOptions{
			Database:         "NetOps_01",
			Table:            "flow_logs_v5",
			ENIIDs:           []string{"eni-0123456789abcdef0", "eni-ABCDEF9876543210"},
			HasFlowDirection: true,
			HasTCPFlags:      true,
		}, start, end)
		if err != nil {
			t.Fatalf("BuildAthenaFlowQuery unexpected error: %v", err)
		}
		if !strings.Contains(q, `FROM "NetOps_01"."flow_logs_v5"`) {
			t.Fatalf("missing quoted table reference: %s", q)
		}
		if !strings.Contains(q, "flow_direction, tcp_flags, SUM(packets) AS packet_count, SUM(bytes) AS byte_count") {
			t.Fatalf("missing optional select columns: %s", q)
		}
		if !strings.Contains(q, "interface_id IN ('eni-0123456789abcdef0', 'eni-ABCDEF9876543210')") {
			t.Fatalf("missing ENI IN clause: %s", q)
		}
		if !strings.HasSuffix(q, "GROUP BY interface_id, srcaddr, dstaddr, dstport, protocol, action, flow_direction, tcp_flags") {
			t.Fatalf("unexpected GROUP BY clause: %s", q)
		}
	})

	t.Run("flow_direction only", func(t *testing.T) {
		q, err := runtime.BuildAthenaFlowQuery(runtime.AthenaQueryOptions{
			Database:         "db1",
			Table:            "tbl1",
			HasFlowDirection: true,
		}, start, end)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !strings.Contains(q, "flow_direction") || strings.Contains(q, "tcp_flags") {
			t.Fatalf("unexpected optional fields: %s", q)
		}
	})
}

func TestBuildAthenaFlowQuerySQLInjectionRejected(t *testing.T) {
	start := time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC)
	end := time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC)

	badDBs := []string{
		"",
		"db; DROP TABLE users",
		`db" UNION SELECT 1--`,
		"db-hyphen",
		"db.tbl",
		"db name",
		"db\n",
	}
	for _, db := range badDBs {
		_, err := runtime.BuildAthenaFlowQuery(runtime.AthenaQueryOptions{
			Database: db,
			Table:    "valid_table",
		}, start, end)
		if err == nil {
			t.Fatalf("expected error for invalid database %q, got nil", db)
		}
	}

	badTables := []string{
		"",
		"tbl; DELETE FROM logs",
		`tbl" OR "1"="1`,
		"tbl-dash",
		"tbl.sub",
		"tbl --",
		"tbl\n",
	}
	for _, tbl := range badTables {
		_, err := runtime.BuildAthenaFlowQuery(runtime.AthenaQueryOptions{
			Database: "valid_db",
			Table:    tbl,
		}, start, end)
		if err == nil {
			t.Fatalf("expected error for invalid table %q, got nil", tbl)
		}
	}

	badENIs := []string{
		"",
		"eni-1234' OR '1'='1",
		"eni-1234); DROP TABLE flow_logs; --",
		"eni-zzzz1234",
		"eni-",
		"vpc-0123456789abcdef0",
		"eni-0123456789abcdef0\n",
		" eni-0123456789abcdef0",
	}
	for _, eni := range badENIs {
		_, err := runtime.BuildAthenaFlowQuery(runtime.AthenaQueryOptions{
			Database: "valid_db",
			Table:    "valid_table",
			ENIIDs:   []string{"eni-0123456789abcdef0", eni},
		}, start, end)
		if err == nil {
			t.Fatalf("expected error for invalid ENI %q, got nil", eni)
		}
	}

	// Inverted time range must also fail.
	if _, err := runtime.BuildAthenaFlowQuery(runtime.AthenaQueryOptions{
		Database: "valid_db",
		Table:    "valid_table",
	}, end, start); err == nil {
		t.Fatal("expected error when end is before start")
	}
}

func TestQueryAthenaFlowLogsPollingPaginationAndNormalization(t *testing.T) {
	fixedNow := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	coverages := []model.FlowLogCoverage{
		{
			ResourceID:       "vpc-abc",
			ResourceType:     "vpc",
			Active:           true,
			TrafficType:      "ALL",
			HasFlowDirection: true,
			HasTCPFlags:      true,
		},
	}

	var startInput *athena.StartQueryExecutionInput
	var pollCount atomic.Int32
	var pageCount atomic.Int32

	client := &mockAthenaClient{
		startFn: func(_ context.Context, in *athena.StartQueryExecutionInput) (*athena.StartQueryExecutionOutput, error) {
			startInput = in
			return &athena.StartQueryExecutionOutput{
				QueryExecutionId: aws.String("exec-123"),
			}, nil
		},
		execFn: func(_ context.Context, in *athena.GetQueryExecutionInput) (*athena.GetQueryExecutionOutput, error) {
			if aws.ToString(in.QueryExecutionId) != "exec-123" {
				t.Fatalf("QueryExecutionId = %q, want exec-123", aws.ToString(in.QueryExecutionId))
			}
			var state athenatypes.QueryExecutionState
			switch pollCount.Add(1) {
			case 1:
				state = athenatypes.QueryExecutionStateQueued
			case 2:
				state = athenatypes.QueryExecutionStateRunning
			default:
				state = athenatypes.QueryExecutionStateSucceeded
			}
			return &athena.GetQueryExecutionOutput{
				QueryExecution: &athenatypes.QueryExecution{
					Status: &athenatypes.QueryExecutionStatus{State: state},
				},
			}, nil
		},
		resFn: func(_ context.Context, in *athena.GetQueryResultsInput) (*athena.GetQueryResultsOutput, error) {
			if aws.ToString(in.QueryExecutionId) != "exec-123" {
				t.Fatalf("QueryExecutionId = %q, want exec-123", aws.ToString(in.QueryExecutionId))
			}
			switch pageCount.Add(1) {
			case 1:
				if in.NextToken != nil {
					t.Fatalf("page 1 expected nil NextToken, got %q", aws.ToString(in.NextToken))
				}
				return &athena.GetQueryResultsOutput{
					NextToken: aws.String("tok-page-2"),
					ResultSet: &athenatypes.ResultSet{
						Rows: []athenatypes.Row{
							// Row 0 is the Athena column header row and must be skipped.
							athenaRow(
								strPtr("interface_id"), strPtr("srcaddr"), strPtr("dstaddr"),
								strPtr("dstport"), strPtr("protocol"), strPtr("action"),
								strPtr("flow_direction"), strPtr("tcp_flags"),
								strPtr("packet_count"), strPtr("byte_count"),
							),
							athenaRow(
								strPtr("eni-0123456789abcdef0"), strPtr("198.51.100.42"), strPtr("10.0.1.25"),
								strPtr("5432"), strPtr("6"), strPtr("accept"),
								strPtr("ingress"), strPtr("2"),
								strPtr("142"), strPtr("28400"),
							),
						},
					},
				}, nil
			case 2:
				if aws.ToString(in.NextToken) != "tok-page-2" {
					t.Fatalf("page 2 NextToken = %q, want tok-page-2", aws.ToString(in.NextToken))
				}
				return &athena.GetQueryResultsOutput{
					NextToken: aws.String("tok-page-3"),
					ResultSet: &athenatypes.ResultSet{
						Rows: []athenatypes.Row{
							// Subsequent pages have NO header row; row 0 must be parsed.
							athenaRow(
								strPtr("eni-0123456789abcdef0"), strPtr("10.0.1.5"), strPtr("10.0.1.25"),
								strPtr("53"), strPtr("17"), strPtr("REJECT"),
								strPtr(""), strPtr("18"),
								strPtr("10"), strPtr("800"),
							),
						},
					},
				}, nil
			case 3:
				if aws.ToString(in.NextToken) != "tok-page-3" {
					t.Fatalf("page 3 NextToken = %q, want tok-page-3", aws.ToString(in.NextToken))
				}
				return &athena.GetQueryResultsOutput{
					ResultSet: &athenatypes.ResultSet{
						Rows: []athenatypes.Row{
							athenaRow(
								strPtr("eni-0fedcba9876543210"), strPtr("2001:4860:4860::8888"), strPtr("2001:db8::1"),
								strPtr("443"), strPtr("6"), strPtr("ACCEPT"),
								strPtr("egress"), nil,
								strPtr("5"), strPtr("500"),
							),
							// Non-ACCEPT/REJECT row is skipped cleanly.
							athenaRow(
								strPtr("eni-0fedcba9876543210"), strPtr("-"), strPtr("-"),
								strPtr("-"), strPtr("-"), strPtr("-"),
								nil, nil,
								strPtr("0"), strPtr("0"),
							),
						},
					},
				}, nil
			default:
				t.Fatal("unexpected extra GetQueryResults page call")
				return nil, nil
			}
		},
	}

	ev, err := runtime.QueryAthenaFlowLogs(context.Background(), client, runtime.AthenaQueryOptions{
		Database:         "flow_logs_db",
		Table:            "vpc_flow_logs",
		OutputLocation:   "s3://athena-results-bucket/terratrack/",
		Workgroup:        "secops-workgroup.v1",
		AccountID:        "123456789012",
		Region:           "us-east-1",
		ENIIDs:           []string{"eni-0123456789abcdef0", "eni-0fedcba9876543210"},
		Window:           7 * 24 * time.Hour,
		Timeout:          5 * time.Second,
		HasFlowDirection: true,
		HasTCPFlags:      true,
		Coverages:        coverages,
		Now:              func() time.Time { return fixedNow },
	})
	if err != nil {
		t.Fatalf("QueryAthenaFlowLogs failed: %v", err)
	}

	if startInput == nil {
		t.Fatal("StartQueryExecution was not called")
	}
	if aws.ToString(startInput.WorkGroup) != "secops-workgroup.v1" {
		t.Fatalf("WorkGroup = %q, want secops-workgroup.v1", aws.ToString(startInput.WorkGroup))
	}
	if startInput.QueryExecutionContext == nil || aws.ToString(startInput.QueryExecutionContext.Database) != "flow_logs_db" {
		t.Fatalf("unexpected QueryExecutionContext: %+v", startInput.QueryExecutionContext)
	}
	if startInput.ResultConfiguration == nil || aws.ToString(startInput.ResultConfiguration.OutputLocation) != "s3://athena-results-bucket/terratrack/" {
		t.Fatalf("unexpected ResultConfiguration: %+v", startInput.ResultConfiguration)
	}
	if pollCount.Load() != 3 || pageCount.Load() != 3 {
		t.Fatalf("pollCount=%d pageCount=%d, want 3 and 3", pollCount.Load(), pageCount.Load())
	}

	if ev.SchemaVersion != "v1" || ev.Source != "aws_vpc_flow_logs_athena" {
		t.Fatalf("unexpected header: schema=%q source=%q", ev.SchemaVersion, ev.Source)
	}
	if ev.AccountID != "123456789012" || ev.Region != "us-east-1" {
		t.Fatalf("unexpected account/region: %+v", ev)
	}
	if len(ev.Observations) != 3 {
		t.Fatalf("len(Observations) = %d, want 3: %+v", len(ev.Observations), ev.Observations)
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
		t.Fatalf("obs[1].TCPSynOnly = %v, want false", o1.TCPSynOnly)
	}

	o2 := ev.Observations[2]
	if o2.Direction != "egress" || !o2.SrcIsPublic || o2.TCPSynOnly != nil {
		t.Fatalf("unexpected obs[2]: %+v", o2)
	}
	if len(o2.ObservedSrcCIDRs) != 1 || o2.ObservedSrcCIDRs[0] != "2001:4860:4860::8888/128" {
		t.Fatalf("obs[2].ObservedSrcCIDRs = %v, want [2001:4860:4860::8888/128]", o2.ObservedSrcCIDRs)
	}

	// Verify schema round-trip via runtime.Load.
	encoded, err := json.Marshal(ev)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	reloaded, err := runtime.Load(bytes.NewReader(encoded))
	if err != nil {
		t.Fatalf("runtime.Load failed on Athena evidence: %v", err)
	}
	if len(reloaded.Observations) != 3 {
		t.Fatalf("reloaded Observations = %d, want 3", len(reloaded.Observations))
	}
}

func TestQueryAthenaFlowLogsDefaultWorkgroupAndManagedResults(t *testing.T) {
	fixedNow := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	var capturedStart *athena.StartQueryExecutionInput

	client := &mockAthenaClient{
		startFn: func(_ context.Context, in *athena.StartQueryExecutionInput) (*athena.StartQueryExecutionOutput, error) {
			capturedStart = in
			return &athena.StartQueryExecutionOutput{QueryExecutionId: aws.String("exec-empty")}, nil
		},
		execFn: func(_ context.Context, _ *athena.GetQueryExecutionInput) (*athena.GetQueryExecutionOutput, error) {
			return &athena.GetQueryExecutionOutput{
				QueryExecution: &athenatypes.QueryExecution{
					Status: &athenatypes.QueryExecutionStatus{State: athenatypes.QueryExecutionStateSucceeded},
				},
			}, nil
		},
		resFn: func(_ context.Context, _ *athena.GetQueryResultsInput) (*athena.GetQueryResultsOutput, error) {
			return &athena.GetQueryResultsOutput{
				ResultSet: &athenatypes.ResultSet{
					Rows: []athenatypes.Row{
						athenaRow(strPtr("interface_id"), strPtr("srcaddr"), strPtr("dstaddr"), strPtr("dstport"), strPtr("protocol"), strPtr("action"), strPtr("packet_count"), strPtr("byte_count")),
					},
				},
			}, nil
		},
	}

	ev, err := runtime.QueryAthenaFlowLogs(context.Background(), client, runtime.AthenaQueryOptions{
		Database: "flow_db",
		Table:    "flow_tbl",
		Window:   time.Hour,
		Now:      func() time.Time { return fixedNow },
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if aws.ToString(capturedStart.WorkGroup) != "primary" {
		t.Fatalf("WorkGroup = %q, want primary", aws.ToString(capturedStart.WorkGroup))
	}
	if capturedStart.ResultConfiguration != nil {
		t.Fatalf("expected nil ResultConfiguration when OutputLocation is empty, got %+v", capturedStart.ResultConfiguration)
	}
	if len(ev.Observations) != 0 {
		t.Fatalf("expected 0 observations, got %d", len(ev.Observations))
	}
}

func TestQueryAthenaFlowLogsFailuresTimeoutAndValidation(t *testing.T) {
	t.Run("timeout during polling returns DeadlineExceeded", func(t *testing.T) {
		client := &mockAthenaClient{
			startFn: func(_ context.Context, _ *athena.StartQueryExecutionInput) (*athena.StartQueryExecutionOutput, error) {
				return &athena.StartQueryExecutionOutput{QueryExecutionId: aws.String("exec-slow")}, nil
			},
			execFn: func(_ context.Context, _ *athena.GetQueryExecutionInput) (*athena.GetQueryExecutionOutput, error) {
				return &athena.GetQueryExecutionOutput{
					QueryExecution: &athenatypes.QueryExecution{
						Status: &athenatypes.QueryExecutionStatus{State: athenatypes.QueryExecutionStateRunning},
					},
				}, nil
			},
		}
		_, err := runtime.QueryAthenaFlowLogs(context.Background(), client, runtime.AthenaQueryOptions{
			Database: "flow_db",
			Table:    "flow_tbl",
			Window:   time.Hour,
			Timeout:  45 * time.Millisecond,
		})
		if err == nil || !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expected context.DeadlineExceeded, got %v", err)
		}
	})

	t.Run("FAILED and CANCELLED states return descriptive errors", func(t *testing.T) {
		for _, tc := range []struct {
			state  athenatypes.QueryExecutionState
			reason string
		}{
			{state: athenatypes.QueryExecutionStateFailed, reason: "SYNTAX_ERROR: column missing"},
			{state: athenatypes.QueryExecutionStateCancelled, reason: ""},
		} {
			t.Run(string(tc.state), func(t *testing.T) {
				client := &mockAthenaClient{
					startFn: func(_ context.Context, _ *athena.StartQueryExecutionInput) (*athena.StartQueryExecutionOutput, error) {
						return &athena.StartQueryExecutionOutput{QueryExecutionId: aws.String("exec-term")}, nil
					},
					execFn: func(_ context.Context, _ *athena.GetQueryExecutionInput) (*athena.GetQueryExecutionOutput, error) {
						status := &athenatypes.QueryExecutionStatus{State: tc.state}
						if tc.reason != "" {
							status.StateChangeReason = aws.String(tc.reason)
						}
						return &athena.GetQueryExecutionOutput{
							QueryExecution: &athenatypes.QueryExecution{Status: status},
						}, nil
					},
				}
				_, err := runtime.QueryAthenaFlowLogs(context.Background(), client, runtime.AthenaQueryOptions{
					Database: "flow_db",
					Table:    "flow_tbl",
					Window:   time.Hour,
				})
				if err == nil {
					t.Fatalf("expected error for state %s", tc.state)
				}
				if tc.reason != "" && !strings.Contains(err.Error(), tc.reason) {
					t.Fatalf("expected reason %q in error %q", tc.reason, err.Error())
				}
			})
		}
	})

	t.Run("option validation errors", func(t *testing.T) {
		client := &mockAthenaClient{}
		if _, err := runtime.QueryAthenaFlowLogs(context.Background(), nil, runtime.AthenaQueryOptions{
			Database: "db", Table: "tbl", Window: time.Hour,
		}); err == nil {
			t.Fatal("expected error for nil client")
		}
		if _, err := runtime.QueryAthenaFlowLogs(context.Background(), client, runtime.AthenaQueryOptions{
			Database: "db", Table: "tbl", Window: 0,
		}); err == nil {
			t.Fatal("expected error for zero window")
		}
		if _, err := runtime.QueryAthenaFlowLogs(context.Background(), client, runtime.AthenaQueryOptions{
			Database: "db", Table: "tbl", Workgroup: "bad workgroup;", Window: time.Hour,
		}); err == nil {
			t.Fatal("expected error for invalid workgroup")
		}
		if _, err := runtime.QueryAthenaFlowLogs(context.Background(), client, runtime.AthenaQueryOptions{
			Database: "db", Table: "tbl", OutputLocation: "https://bucket/path", Window: time.Hour,
		}); err == nil {
			t.Fatal("expected error for non-s3 OutputLocation")
		}
		if _, err := runtime.QueryAthenaFlowLogs(context.Background(), client, runtime.AthenaQueryOptions{
			Database: "db", Table: "tbl", OutputLocation: "s3://bucket/path with space", Window: time.Hour,
		}); err == nil {
			t.Fatal("expected error for OutputLocation with whitespace")
		}
		if _, err := runtime.QueryAthenaFlowLogs(context.Background(), client, runtime.AthenaQueryOptions{
			Database: "db", Table: "tbl", OutputLocation: "s3://", Window: time.Hour,
		}); err == nil {
			t.Fatal("expected error for s3:// OutputLocation with empty bucket")
		}
	})

	t.Run("nil StartQueryExecution output returns error", func(t *testing.T) {
		client := &mockAthenaClient{
			startFn: func(_ context.Context, _ *athena.StartQueryExecutionInput) (*athena.StartQueryExecutionOutput, error) {
				return nil, nil
			},
		}
		if _, err := runtime.QueryAthenaFlowLogs(context.Background(), client, runtime.AthenaQueryOptions{
			Database: "db", Table: "tbl", Window: time.Hour,
		}); err == nil {
			t.Fatal("expected error for nil StartQueryExecution output")
		}
	})
}
