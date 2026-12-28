package runtime_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/parquet-go/parquet-go"

	"github.com/alexno10/TerraTrack/internal/ingest/runtime"
	"github.com/alexno10/TerraTrack/internal/model"
)

type mockS3Client struct {
	listFn func(ctx context.Context, in *s3.ListObjectsV2Input) (*s3.ListObjectsV2Output, error)
	getFn  func(ctx context.Context, in *s3.GetObjectInput) (*s3.GetObjectOutput, error)
}

func (m *mockS3Client) ListObjectsV2(ctx context.Context, in *s3.ListObjectsV2Input, _ ...func(*s3.Options)) (*s3.ListObjectsV2Output, error) {
	return m.listFn(ctx, in)
}

func (m *mockS3Client) GetObject(ctx context.Context, in *s3.GetObjectInput, _ ...func(*s3.Options)) (*s3.GetObjectOutput, error) {
	return m.getFn(ctx, in)
}

func gzipBytes(t *testing.T, plain string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	if _, err := gw.Write([]byte(plain)); err != nil {
		t.Fatalf("gzip write: %v", err)
	}
	if err := gw.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}
	return buf.Bytes()
}

func writeParquetBytes[T any](t *testing.T, rows []T) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := parquet.NewGenericWriter[T](&buf)
	if _, err := w.Write(rows); err != nil {
		t.Fatalf("parquet write: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("parquet close: %v", err)
	}
	return buf.Bytes()
}

func int32Ptr(v int32) *int32 {
	return &v
}

func TestParseS3Location(t *testing.T) {
	validCases := []struct {
		name       string
		bucketOrUI string
		prefix     string
		wantBucket string
		wantPrefix string
	}{
		{
			name:       "plain bucket no prefix",
			bucketOrUI: "flow-logs-bucket",
			prefix:     "",
			wantBucket: "flow-logs-bucket",
			wantPrefix: "",
		},
		{
			name:       "plain bucket with leading slash prefix",
			bucketOrUI: "flow-logs-bucket",
			prefix:     "/AWSLogs/123456789012/vpcflowlogs/us-east-1/",
			wantBucket: "flow-logs-bucket",
			wantPrefix: "AWSLogs/123456789012/vpcflowlogs/us-east-1/",
		},
		{
			name:       "s3 uri without prefix",
			bucketOrUI: "s3://flow-logs-bucket",
			prefix:     "",
			wantBucket: "flow-logs-bucket",
			wantPrefix: "",
		},
		{
			name:       "s3 uri with trailing slash only",
			bucketOrUI: "s3://flow-logs-bucket/",
			prefix:     "",
			wantBucket: "flow-logs-bucket",
			wantPrefix: "",
		},
		{
			name:       "s3 uri with prefix",
			bucketOrUI: "s3://flow-logs-bucket/AWSLogs/123456789012/vpcflowlogs/",
			prefix:     "",
			wantBucket: "flow-logs-bucket",
			wantPrefix: "AWSLogs/123456789012/vpcflowlogs/",
		},
		{
			name:       "s3 uri merged with extra prefix",
			bucketOrUI: "s3://flow-logs-bucket/AWSLogs/123456789012",
			prefix:     "/vpcflowlogs/us-east-1/",
			wantBucket: "flow-logs-bucket",
			wantPrefix: "AWSLogs/123456789012/vpcflowlogs/us-east-1/",
		},
		{
			name:       "uppercase S3 scheme",
			bucketOrUI: "S3://my-bucket/logs/",
			prefix:     "",
			wantBucket: "my-bucket",
			wantPrefix: "logs/",
		},
	}

	for _, tc := range validCases {
		t.Run(tc.name, func(t *testing.T) {
			b, p, err := runtime.ParseS3Location(tc.bucketOrUI, tc.prefix)
			if err != nil {
				t.Fatalf("ParseS3Location(%q, %q) unexpected error: %v", tc.bucketOrUI, tc.prefix, err)
			}
			if b != tc.wantBucket || p != tc.wantPrefix {
				t.Fatalf("ParseS3Location(%q, %q) = (%q, %q), want (%q, %q)", tc.bucketOrUI, tc.prefix, b, p, tc.wantBucket, tc.wantPrefix)
			}
		})
	}

	invalidCases := []struct {
		name       string
		bucketOrUI string
	}{
		{name: "empty", bucketOrUI: "   "},
		{name: "s3 scheme only", bucketOrUI: "s3://"},
		{name: "s3 missing bucket", bucketOrUI: "s3:///prefix/only"},
		{name: "http scheme", bucketOrUI: "http://my-bucket/logs"},
		{name: "plain bucket with slash", bucketOrUI: "my-bucket/prefix"},
		{name: "bucket with space", bucketOrUI: "my bucket"},
		{name: "bucket with query", bucketOrUI: "s3://my-bucket?foo=bar/logs"},
	}

	for _, tc := range invalidCases {
		t.Run("invalid_"+tc.name, func(t *testing.T) {
			if _, _, err := runtime.ParseS3Location(tc.bucketOrUI, ""); err == nil {
				t.Fatalf("ParseS3Location(%q) expected error, got nil", tc.bucketOrUI)
			}
		})
	}
}

func TestQueryS3FlowLogsGzipV2V5AndPlainAggregation(t *testing.T) {
	fixedNow := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	inWinStart := fixedNow.Add(-2 * time.Hour).Unix()
	inWinEnd := fixedNow.Add(-1 * time.Hour).Unix()
	tooOldStart := fixedNow.Add(-48 * time.Hour).Unix()
	tooOldEnd := fixedNow.Add(-47 * time.Hour).Unix()
	tooNewStart := fixedNow.Add(1 * time.Hour).Unix()
	tooNewEnd := fixedNow.Add(2 * time.Hour).Unix()

	// File 1: gzipped AWS default v2 format WITH header row, NODATA/SKIPDATA, out-of-window rows, and duplicate rows to aggregate.
	v2Text := strings.Join([]string{
		"version account-id interface-id srcaddr dstaddr srcport dstport protocol packets bytes start end action log-status",
		fmt.Sprintf("2 123456789012 eni-0aaa1111 198.51.100.42 10.0.1.25 51234 5432 6 10 1000 %d %d ACCEPT OK", inWinStart, inWinEnd),
		fmt.Sprintf("2 123456789012 eni-0aaa1111 198.51.100.42 10.0.1.25 51235 5432 6 20 2500 %d %d ACCEPT OK", inWinStart, inWinEnd),
		fmt.Sprintf("2 123456789012 eni-0aaa1111 - - - - - - - %d %d - NODATA", inWinStart, inWinEnd),
		fmt.Sprintf("2 123456789012 eni-0aaa1111 - - - - - - - %d %d - SKIPDATA", inWinStart, inWinEnd),
		fmt.Sprintf("2 123456789012 eni-0aaa1111 198.51.100.99 10.0.1.25 40000 5432 6 5 500 %d %d ACCEPT OK", tooOldStart, tooOldEnd),
		fmt.Sprintf("2 123456789012 eni-0aaa1111 198.51.100.98 10.0.1.25 40001 5432 6 5 500 %d %d ACCEPT OK", tooNewStart, tooNewEnd),
	}, "\n")

	// File 2: gzipped custom v5 format WITH flow-direction and tcp-flags.
	v5Text := strings.Join([]string{
		"interface-id srcaddr dstaddr dstport protocol packets bytes start end action log-status flow-direction tcp-flags",
		fmt.Sprintf("eni-0bbb2222 203.0.113.10 10.0.2.10 22 6 3 180 %d %d ACCEPT OK ingress 2", inWinStart, inWinEnd),
		fmt.Sprintf("eni-0bbb2222 203.0.113.10 10.0.2.10 22 6 4 240 %d %d ACCEPT OK ingress 2", inWinStart, inWinEnd),
		fmt.Sprintf("eni-0bbb2222 10.0.2.5 10.0.2.10 53 17 8 640 %d %d REJECT OK egress 18", inWinStart, inWinEnd),
		fmt.Sprintf("eni-0bbb2222 2001:4860:4860::8888 2001:db8::1 443 6 5 500 %d %d ACCEPT OK ingress -", inWinStart, inWinEnd),
	}, "\n")

	// File 3: plain text headerless v2 file contributing another row to eni-0aaa1111 aggregate.
	plainText := fmt.Sprintf("2 123456789012 eni-0aaa1111 198.51.100.42 10.0.1.25 51236 5432 6 5 500 %d %d accept OK\n", inWinStart, inWinEnd)

	keyV2 := "AWSLogs/123456789012/vpcflowlogs/us-east-1/2026/12/24/file1.log.gz"
	keyV5 := "AWSLogs/123456789012/vpcflowlogs/us-east-1/2026/12/24/file2.txt.gz"
	keyPlain := "AWSLogs/123456789012/vpcflowlogs/us-east-1/2026/12/24/file3.log"

	objects := map[string][]byte{
		keyV2:    gzipBytes(t, v2Text),
		keyV5:    gzipBytes(t, v5Text),
		keyPlain: []byte(plainText),
	}

	client := &mockS3Client{
		listFn: func(_ context.Context, in *s3.ListObjectsV2Input) (*s3.ListObjectsV2Output, error) {
			if aws.ToString(in.Bucket) != "my-flow-bucket" {
				t.Fatalf("Bucket = %q, want my-flow-bucket", aws.ToString(in.Bucket))
			}
			if aws.ToString(in.Prefix) != "AWSLogs/123456789012/vpcflowlogs/us-east-1/" {
				t.Fatalf("Prefix = %q, want AWSLogs/123456789012/vpcflowlogs/us-east-1/", aws.ToString(in.Prefix))
			}
			return &s3.ListObjectsV2Output{
				Contents: []s3types.Object{
					{Key: aws.String(keyV2), Size: aws.Int64(int64(len(objects[keyV2])))},
					{Key: aws.String(keyV5), Size: aws.Int64(int64(len(objects[keyV5])))},
					{Key: aws.String(keyPlain), Size: aws.Int64(int64(len(objects[keyPlain])))},
				},
			}, nil
		},
		getFn: func(_ context.Context, in *s3.GetObjectInput) (*s3.GetObjectOutput, error) {
			data, ok := objects[aws.ToString(in.Key)]
			if !ok {
				return nil, fmt.Errorf("unexpected key %q", aws.ToString(in.Key))
			}
			return &s3.GetObjectOutput{Body: io.NopCloser(bytes.NewReader(data))}, nil
		},
	}

	covs := []model.FlowLogCoverage{
		{
			ResourceID:       "vpc-1",
			ResourceType:     "vpc",
			Active:           true,
			TrafficType:      "ALL",
			HasFlowDirection: true,
			HasTCPFlags:      true,
		},
	}

	ev, err := runtime.QueryS3FlowLogs(context.Background(), client, runtime.S3QueryOptions{
		Bucket:    "s3://my-flow-bucket/AWSLogs/123456789012/",
		Prefix:    "vpcflowlogs/us-east-1/",
		AccountID: "123456789012",
		Region:    "us-east-1",
		Window:    24 * time.Hour,
		Coverages: covs,
		Now:       func() time.Time { return fixedNow },
	})
	if err != nil {
		t.Fatalf("QueryS3FlowLogs failed: %v", err)
	}

	if ev.SchemaVersion != "v1" || ev.Source != "aws_vpc_flow_logs_s3" {
		t.Fatalf("unexpected header: schema=%q source=%q", ev.SchemaVersion, ev.Source)
	}
	if ev.AccountID != "123456789012" || ev.Region != "us-east-1" {
		t.Fatalf("unexpected account/region: %+v", ev)
	}
	if len(ev.Observations) != 4 {
		t.Fatalf("len(Observations) = %d, want 4: %+v", len(ev.Observations), ev.Observations)
	}

	// Deterministic sort order:
	// 0: eni-0aaa1111, dst 10.0.1.25:5432 tcp ACCEPT unknown, src 198.51.100.42/32, packets=35 (10+20+5), bytes=4000 (1000+2500+500)
	// 1: eni-0bbb2222, dst 10.0.2.10:22 tcp ACCEPT ingress, synOnly=true, src 203.0.113.10/32, packets=7, bytes=420
	// 2: eni-0bbb2222, dst 10.0.2.10:53 udp REJECT egress, synOnly=false, src 10.0.2.5/32, packets=8, bytes=640
	// 3: eni-0bbb2222, dst 2001:db8::1:443 tcp ACCEPT ingress, synOnly=nil, src 2001:4860:4860::8888/128, packets=5, bytes=500
	o0 := ev.Observations[0]
	if o0.InterfaceID != "eni-0aaa1111" || o0.DstPort != 5432 || o0.Protocol != "tcp" || o0.Action != "ACCEPT" || o0.Direction != "unknown" {
		t.Fatalf("unexpected obs[0]: %+v", o0)
	}
	if o0.TCPSynOnly != nil || !o0.SrcIsPublic || o0.PacketCount != 35 || o0.ByteCount != 4000 {
		t.Fatalf("unexpected obs[0] counts/flags: %+v", o0)
	}
	if len(o0.ObservedSrcCIDRs) != 1 || o0.ObservedSrcCIDRs[0] != "198.51.100.42/32" {
		t.Fatalf("unexpected obs[0] CIDRs: %v", o0.ObservedSrcCIDRs)
	}

	o1 := ev.Observations[1]
	if o1.InterfaceID != "eni-0bbb2222" || o1.DstPort != 22 || o1.Direction != "ingress" || o1.PacketCount != 7 || o1.ByteCount != 420 {
		t.Fatalf("unexpected obs[1]: %+v", o1)
	}
	if o1.TCPSynOnly == nil || !*o1.TCPSynOnly || !o1.SrcIsPublic {
		t.Fatalf("unexpected obs[1] flags: %+v", o1)
	}

	o2 := ev.Observations[2]
	if o2.InterfaceID != "eni-0bbb2222" || o2.DstPort != 53 || o2.Protocol != "udp" || o2.Action != "REJECT" || o2.Direction != "egress" {
		t.Fatalf("unexpected obs[2]: %+v", o2)
	}
	if o2.TCPSynOnly == nil || *o2.TCPSynOnly || o2.SrcIsPublic {
		t.Fatalf("unexpected obs[2] flags: %+v", o2)
	}

	o3 := ev.Observations[3]
	if o3.InterfaceID != "eni-0bbb2222" || o3.DstPort != 443 || o3.TCPSynOnly != nil || !o3.SrcIsPublic {
		t.Fatalf("unexpected obs[3]: %+v", o3)
	}
	if len(o3.ObservedSrcCIDRs) != 1 || o3.ObservedSrcCIDRs[0] != "2001:4860:4860::8888/128" {
		t.Fatalf("unexpected obs[3] CIDRs: %v", o3.ObservedSrcCIDRs)
	}

	// Verify schema round-trip via runtime.Load.
	encoded, err := json.Marshal(ev)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	reloaded, err := runtime.Load(bytes.NewReader(encoded))
	if err != nil {
		t.Fatalf("runtime.Load failed on S3 evidence: %v", err)
	}
	if len(reloaded.Observations) != 4 {
		t.Fatalf("reloaded Observations = %d, want 4", len(reloaded.Observations))
	}
}

func TestQueryS3FlowLogsParquet(t *testing.T) {
	fixedNow := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	inWinStart := fixedNow.Add(-3 * time.Hour).Unix()
	inWinEnd := fixedNow.Add(-2 * time.Hour).Unix()
	oldStart := fixedNow.Add(-72 * time.Hour).Unix()
	oldEnd := fixedNow.Add(-71 * time.Hour).Unix()

	type awsSnakeParquetRow struct {
		InterfaceID   string `parquet:"interface_id"`
		SrcAddr       string `parquet:"srcaddr"`
		DstAddr       string `parquet:"dstaddr"`
		DstPort       int32  `parquet:"dstport"`
		Protocol      int32  `parquet:"protocol"`
		Packets       int64  `parquet:"packets"`
		Bytes         int64  `parquet:"bytes"`
		Start         int64  `parquet:"start"`
		End           int64  `parquet:"end"`
		Action        string `parquet:"action"`
		LogStatus     string `parquet:"log_status"`
		FlowDirection string `parquet:"flow_direction"`
		TCPFlags      *int32 `parquet:"tcp_flags,optional"`
	}

	type hyphenParquetRow struct {
		InterfaceID   string `parquet:"interface-id"`
		SrcAddr       string `parquet:"srcaddr"`
		DstAddr       string `parquet:"dstaddr"`
		DstPort       int32  `parquet:"dstport"`
		Protocol      string `parquet:"protocol"`
		Packets       int64  `parquet:"packets"`
		Bytes         int64  `parquet:"bytes"`
		Start         int64  `parquet:"start"`
		End           int64  `parquet:"end"`
		Action        string `parquet:"action"`
		FlowDirection string `parquet:"flow-direction"`
		TCPFlags      string `parquet:"tcp-flags"`
	}

	pqSnake := writeParquetBytes(t, []awsSnakeParquetRow{
		{
			InterfaceID: "eni-0pq1", SrcAddr: "198.51.100.7", DstAddr: "10.0.1.10",
			DstPort: 5432, Protocol: 6, Packets: 100, Bytes: 12000,
			Start: inWinStart, End: inWinEnd, Action: "ACCEPT", LogStatus: "OK",
			FlowDirection: "ingress", TCPFlags: int32Ptr(2),
		},
		{
			// Duplicate tuple to aggregate with first row.
			InterfaceID: "eni-0pq1", SrcAddr: "198.51.100.7", DstAddr: "10.0.1.10",
			DstPort: 5432, Protocol: 6, Packets: 50, Bytes: 6000,
			Start: inWinStart, End: inWinEnd, Action: "ACCEPT", LogStatus: "OK",
			FlowDirection: "ingress", TCPFlags: int32Ptr(2),
		},
		{
			// Null tcp_flags and private IPv4.
			InterfaceID: "eni-0pq1", SrcAddr: "10.0.1.50", DstAddr: "10.0.1.10",
			DstPort: 53, Protocol: 17, Packets: 4, Bytes: 320,
			Start: inWinStart, End: inWinEnd, Action: "REJECT", LogStatus: "OK",
			FlowDirection: "", TCPFlags: nil,
		},
		{
			// NODATA row must be skipped.
			InterfaceID: "eni-0pq1", SrcAddr: "-", DstAddr: "-",
			DstPort: 0, Protocol: 0, Packets: 0, Bytes: 0,
			Start: inWinStart, End: inWinEnd, Action: "-", LogStatus: "NODATA",
			FlowDirection: "", TCPFlags: nil,
		},
		{
			// Out-of-window row must be skipped.
			InterfaceID: "eni-0pq1", SrcAddr: "203.0.113.55", DstAddr: "10.0.1.10",
			DstPort: 3306, Protocol: 6, Packets: 9, Bytes: 900,
			Start: oldStart, End: oldEnd, Action: "ACCEPT", LogStatus: "OK",
			FlowDirection: "ingress", TCPFlags: int32Ptr(2),
		},
	})

	pqHyphen := writeParquetBytes(t, []hyphenParquetRow{
		{
			InterfaceID: "eni-0pq2", SrcAddr: "2001:4860:4860::8844", DstAddr: "2001:db8::2",
			DstPort: 443, Protocol: "6", Packets: 12, Bytes: 4800,
			Start: inWinStart, End: inWinEnd, Action: "ACCEPT",
			FlowDirection: "egress", TCPFlags: "18",
		},
	})

	keySnake := "AWSLogs/aws-account-id=123456789012/aws-service=vpcflowlogs/aws-region=us-east-1/year=2026/month=12/day=24/part-000.parquet"
	keyHyphen := "AWSLogs/aws-account-id=123456789012/aws-service=vpcflowlogs/aws-region=us-east-1/year=2026/month=12/day=24/part-001.PARQUET"

	client := &mockS3Client{
		listFn: func(_ context.Context, _ *s3.ListObjectsV2Input) (*s3.ListObjectsV2Output, error) {
			return &s3.ListObjectsV2Output{
				Contents: []s3types.Object{
					{Key: aws.String(keySnake), Size: aws.Int64(int64(len(pqSnake)))},
					{Key: aws.String(keyHyphen), Size: aws.Int64(int64(len(pqHyphen)))},
				},
			}, nil
		},
		getFn: func(_ context.Context, in *s3.GetObjectInput) (*s3.GetObjectOutput, error) {
			switch aws.ToString(in.Key) {
			case keySnake:
				return &s3.GetObjectOutput{Body: io.NopCloser(bytes.NewReader(pqSnake))}, nil
			case keyHyphen:
				return &s3.GetObjectOutput{Body: io.NopCloser(bytes.NewReader(pqHyphen))}, nil
			default:
				return nil, fmt.Errorf("unexpected key %q", aws.ToString(in.Key))
			}
		},
	}

	ev, err := runtime.QueryS3FlowLogs(context.Background(), client, runtime.S3QueryOptions{
		Bucket:    "pq-bucket",
		AccountID: "123456789012",
		Region:    "us-east-1",
		Window:    24 * time.Hour,
		Now:       func() time.Time { return fixedNow },
	})
	if err != nil {
		t.Fatalf("QueryS3FlowLogs parquet failed: %v", err)
	}
	if len(ev.Observations) != 3 {
		t.Fatalf("len(Observations) = %d, want 3: %+v", len(ev.Observations), ev.Observations)
	}

	// Sorted order: eni-0pq1 port 53, eni-0pq1 port 5432, eni-0pq2 port 443.
	o0 := ev.Observations[0]
	if o0.InterfaceID != "eni-0pq1" || o0.DstPort != 53 || o0.Protocol != "udp" || o0.Action != "REJECT" || o0.Direction != "unknown" || o0.TCPSynOnly != nil || o0.SrcIsPublic {
		t.Fatalf("unexpected parquet obs[0]: %+v", o0)
	}

	o1 := ev.Observations[1]
	if o1.InterfaceID != "eni-0pq1" || o1.DstPort != 5432 || o1.Protocol != "tcp" || o1.Action != "ACCEPT" || o1.Direction != "ingress" {
		t.Fatalf("unexpected parquet obs[1]: %+v", o1)
	}
	if o1.PacketCount != 150 || o1.ByteCount != 18000 || !o1.SrcIsPublic || o1.TCPSynOnly == nil || !*o1.TCPSynOnly {
		t.Fatalf("unexpected parquet obs[1] aggregates/flags: %+v", o1)
	}
	if len(o1.ObservedSrcCIDRs) != 1 || o1.ObservedSrcCIDRs[0] != "198.51.100.7/32" {
		t.Fatalf("unexpected parquet obs[1] CIDRs: %v", o1.ObservedSrcCIDRs)
	}

	o2 := ev.Observations[2]
	if o2.InterfaceID != "eni-0pq2" || o2.DstPort != 443 || o2.Protocol != "tcp" || o2.Direction != "egress" || !o2.SrcIsPublic {
		t.Fatalf("unexpected parquet obs[2]: %+v", o2)
	}
	if o2.TCPSynOnly == nil || *o2.TCPSynOnly {
		t.Fatalf("expected obs[2] TCPSynOnly=false for SYN+ACK (18), got %v", o2.TCPSynOnly)
	}
	if len(o2.ObservedSrcCIDRs) != 1 || o2.ObservedSrcCIDRs[0] != "2001:4860:4860::8844/128" {
		t.Fatalf("unexpected parquet obs[2] CIDRs: %v", o2.ObservedSrcCIDRs)
	}

	encoded, err := json.Marshal(ev)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	if _, err := runtime.Load(bytes.NewReader(encoded)); err != nil {
		t.Fatalf("runtime.Load failed on parquet evidence: %v", err)
	}
}

func TestQueryS3FlowLogsDatePartitionPruningAndPagination(t *testing.T) {
	// Window: [2026-12-22T12:00:00Z, 2026-12-24T12:00:00Z] -> UTC dates 2026-12-22..2026-12-24.
	fixedNow := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	ts := fixedNow.Add(-1 * time.Hour).Unix()
	sampleLine := fmt.Sprintf("2 123456789012 eni-0111 198.51.100.1 10.0.0.1 40000 443 6 1 100 %d %d ACCEPT OK\n", ts, ts)

	oldLM := fixedNow.Add(-100 * time.Hour)
	futureLM := fixedNow.Add(48 * time.Hour)
	inWinLM := fixedNow.Add(-10 * time.Hour)

	inAWSKey := "AWSLogs/123/vpcflowlogs/us-east-1/2026/12/23/in.log"
	outAWSOldKey := "AWSLogs/123/vpcflowlogs/us-east-1/2026/12/21/old.log"
	outAWSNewKey := "AWSLogs/123/vpcflowlogs/us-east-1/2026/12/25/future.log"
	inHiveKey := "logs/year=2026/month=12/day=22/in-hive.log"
	outHiveOldKey := "logs/year=2026/month=12/day=20/old-hive.log"
	outHiveNewKey := "logs/year=2026/month=12/day=26/new-hive.log"
	noDateInLMKey := "custom/flat-in.log"
	noDateOldLMKey := "custom/flat-old.log"
	noDateFutureLMKey := "custom/flat-future.log"
	noDateNilLMKey := "custom/flat-nil-lm.log"
	dirMarkerKey := "AWSLogs/123/vpcflowlogs/us-east-1/2026/12/24/"

	var mu sync.Mutex
	fetched := make(map[string]int)

	client := &mockS3Client{
		listFn: func(_ context.Context, in *s3.ListObjectsV2Input) (*s3.ListObjectsV2Output, error) {
			if in.ContinuationToken == nil {
				return &s3.ListObjectsV2Output{
					IsTruncated:           aws.Bool(true),
					NextContinuationToken: aws.String("page-2"),
					Contents: []s3types.Object{
						{Key: aws.String(dirMarkerKey)},
						{Key: aws.String(outAWSOldKey)},
						{Key: aws.String(inAWSKey)},
						{Key: aws.String(outAWSNewKey)},
						{Key: aws.String(outHiveOldKey)},
					},
				}, nil
			}
			if aws.ToString(in.ContinuationToken) != "page-2" {
				t.Fatalf("unexpected ContinuationToken %q", aws.ToString(in.ContinuationToken))
			}
			return &s3.ListObjectsV2Output{
				IsTruncated: aws.Bool(false),
				Contents: []s3types.Object{
					{Key: aws.String(inHiveKey)},
					{Key: aws.String(outHiveNewKey)},
					{Key: aws.String(noDateInLMKey), LastModified: &inWinLM},
					{Key: aws.String(noDateOldLMKey), LastModified: &oldLM},
					{Key: aws.String(noDateFutureLMKey), LastModified: &futureLM},
					{Key: aws.String(noDateNilLMKey), LastModified: nil},
				},
			}, nil
		},
		getFn: func(_ context.Context, in *s3.GetObjectInput) (*s3.GetObjectOutput, error) {
			k := aws.ToString(in.Key)
			mu.Lock()
			fetched[k]++
			mu.Unlock()
			return &s3.GetObjectOutput{Body: io.NopCloser(strings.NewReader(sampleLine))}, nil
		},
	}

	ev, err := runtime.QueryS3FlowLogs(context.Background(), client, runtime.S3QueryOptions{
		Bucket:     "prune-bucket",
		Window:     48 * time.Hour,
		MaxObjects: 4, // Exactly 4 objects survive pruning; pruned keys must NOT count against MaxObjects.
		Now:        func() time.Time { return fixedNow },
	})
	if err != nil {
		t.Fatalf("QueryS3FlowLogs failed: %v", err)
	}

	wantFetched := []string{inAWSKey, inHiveKey, noDateInLMKey, noDateNilLMKey}
	if len(fetched) != len(wantFetched) {
		t.Fatalf("fetched keys = %v, want %v", fetched, wantFetched)
	}
	for _, k := range wantFetched {
		if fetched[k] != 1 {
			t.Fatalf("expected key %q to be fetched once, got %d", k, fetched[k])
		}
	}
	if len(ev.Observations) != 1 || ev.Observations[0].PacketCount != 4 || ev.Observations[0].ByteCount != 400 {
		t.Fatalf("unexpected aggregated observations from 4 kept objects: %+v", ev.Observations)
	}
}

func TestQueryS3FlowLogsENIFilter(t *testing.T) {
	fixedNow := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	ts := fixedNow.Add(-30 * time.Minute).Unix()

	logData := strings.Join([]string{
		fmt.Sprintf("2 123456789012 eni-target1 198.51.100.1 10.0.0.1 40000 5432 6 10 1000 %d %d ACCEPT OK", ts, ts),
		fmt.Sprintf("2 123456789012 eni-other 198.51.100.2 10.0.0.2 40000 5432 6 20 2000 %d %d ACCEPT OK", ts, ts),
		fmt.Sprintf("2 123456789012 eni-target2 198.51.100.3 10.0.0.3 40000 443 6 30 3000 %d %d ACCEPT OK", ts, ts),
	}, "\n")

	client := &mockS3Client{
		listFn: func(_ context.Context, _ *s3.ListObjectsV2Input) (*s3.ListObjectsV2Output, error) {
			return &s3.ListObjectsV2Output{
				Contents: []s3types.Object{{Key: aws.String("2026/12/24/flows.log")}},
			}, nil
		},
		getFn: func(_ context.Context, _ *s3.GetObjectInput) (*s3.GetObjectOutput, error) {
			return &s3.GetObjectOutput{Body: io.NopCloser(strings.NewReader(logData))}, nil
		},
	}

	ev, err := runtime.QueryS3FlowLogs(context.Background(), client, runtime.S3QueryOptions{
		Bucket: "eni-bucket",
		ENIIDs: []string{"eni-target1", "eni-target2"},
		Window: time.Hour,
		Now:    func() time.Time { return fixedNow },
	})
	if err != nil {
		t.Fatalf("QueryS3FlowLogs failed: %v", err)
	}
	if len(ev.Observations) != 2 {
		t.Fatalf("len(Observations) = %d, want 2: %+v", len(ev.Observations), ev.Observations)
	}
	if ev.Observations[0].InterfaceID != "eni-target1" || ev.Observations[1].InterfaceID != "eni-target2" {
		t.Fatalf("unexpected filtered ENIs: %+v", ev.Observations)
	}
}

func TestQueryS3FlowLogsSafetyCapsAndErrors(t *testing.T) {
	fixedNow := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	ts := fixedNow.Add(-10 * time.Minute).Unix()
	line := fmt.Sprintf("2 123456789012 eni-0111 198.51.100.1 10.0.0.1 40000 443 6 1 100 %d %d ACCEPT OK\n", ts, ts)

	t.Run("max_objects exceeded", func(t *testing.T) {
		client := &mockS3Client{
			listFn: func(_ context.Context, _ *s3.ListObjectsV2Input) (*s3.ListObjectsV2Output, error) {
				return &s3.ListObjectsV2Output{
					Contents: []s3types.Object{
						{Key: aws.String("2026/12/24/a.log")},
						{Key: aws.String("2026/12/24/b.log")},
						{Key: aws.String("2026/12/24/c.log")},
					},
				}, nil
			},
			getFn: func(_ context.Context, _ *s3.GetObjectInput) (*s3.GetObjectOutput, error) {
				t.Fatal("GetObject should not be called when MaxObjects is exceeded during listing")
				return nil, nil
			},
		}
		_, err := runtime.QueryS3FlowLogs(context.Background(), client, runtime.S3QueryOptions{
			Bucket:     "cap-bucket",
			Window:     time.Hour,
			MaxObjects: 2,
			Now:        func() time.Time { return fixedNow },
		})
		if err == nil || !strings.Contains(err.Error(), "max_objects") {
			t.Fatalf("expected max_objects error, got %v", err)
		}
	})

	t.Run("max_bytes exceeded on decompressed gzip bomb", func(t *testing.T) {
		bigPlain := strings.Repeat(line, 200) // ~17 KB decompressed, tiny when gzipped
		gz := gzipBytes(t, bigPlain)
		if len(gz) >= 500 {
			t.Fatalf("expected small compressed payload, got %d bytes", len(gz))
		}
		client := &mockS3Client{
			listFn: func(_ context.Context, _ *s3.ListObjectsV2Input) (*s3.ListObjectsV2Output, error) {
				return &s3.ListObjectsV2Output{
					Contents: []s3types.Object{
						{Key: aws.String("2026/12/24/bomb.log.gz"), Size: aws.Int64(int64(len(gz)))},
					},
				}, nil
			},
			getFn: func(_ context.Context, _ *s3.GetObjectInput) (*s3.GetObjectOutput, error) {
				return &s3.GetObjectOutput{Body: io.NopCloser(bytes.NewReader(gz))}, nil
			},
		}
		_, err := runtime.QueryS3FlowLogs(context.Background(), client, runtime.S3QueryOptions{
			Bucket:   "cap-bucket",
			Window:   time.Hour,
			MaxBytes: 512,
			Now:      func() time.Time { return fixedNow },
		})
		if err == nil || !strings.Contains(err.Error(), "max_bytes") {
			t.Fatalf("expected max_bytes error on decompressed gzip, got %v", err)
		}
	})

	t.Run("max_bytes exceeded on plain text without Size metadata", func(t *testing.T) {
		client := &mockS3Client{
			listFn: func(_ context.Context, _ *s3.ListObjectsV2Input) (*s3.ListObjectsV2Output, error) {
				return &s3.ListObjectsV2Output{
					Contents: []s3types.Object{
						{Key: aws.String("2026/12/24/a.log")},
						{Key: aws.String("2026/12/24/b.log")},
					},
				}, nil
			},
			getFn: func(_ context.Context, _ *s3.GetObjectInput) (*s3.GetObjectOutput, error) {
				return &s3.GetObjectOutput{Body: io.NopCloser(strings.NewReader(line))}, nil
			},
		}
		_, err := runtime.QueryS3FlowLogs(context.Background(), client, runtime.S3QueryOptions{
			Bucket:   "cap-bucket",
			Window:   time.Hour,
			MaxBytes: int64(len(line) + 10),
			Now:      func() time.Time { return fixedNow },
		})
		if err == nil || !strings.Contains(err.Error(), "max_bytes") {
			t.Fatalf("expected max_bytes error across objects, got %v", err)
		}
	})

	t.Run("max_bytes exceeded on parquet object", func(t *testing.T) {
		type pqRow struct {
			InterfaceID string `parquet:"interface_id"`
			Action      string `parquet:"action"`
		}
		pqData := writeParquetBytes(t, []pqRow{{InterfaceID: "eni-1", Action: "ACCEPT"}})
		client := &mockS3Client{
			listFn: func(_ context.Context, _ *s3.ListObjectsV2Input) (*s3.ListObjectsV2Output, error) {
				return &s3.ListObjectsV2Output{
					Contents: []s3types.Object{{Key: aws.String("2026/12/24/file.parquet")}},
				}, nil
			},
			getFn: func(_ context.Context, _ *s3.GetObjectInput) (*s3.GetObjectOutput, error) {
				return &s3.GetObjectOutput{Body: io.NopCloser(bytes.NewReader(pqData))}, nil
			},
		}
		_, err := runtime.QueryS3FlowLogs(context.Background(), client, runtime.S3QueryOptions{
			Bucket:   "cap-bucket",
			Window:   time.Hour,
			MaxBytes: 32,
			Now:      func() time.Time { return fixedNow },
		})
		if err == nil || !strings.Contains(err.Error(), "max_bytes") {
			t.Fatalf("expected max_bytes error on parquet, got %v", err)
		}
	})

	t.Run("invalid options and corrupted files", func(t *testing.T) {
		client := &mockS3Client{}
		if _, err := runtime.QueryS3FlowLogs(context.Background(), nil, runtime.S3QueryOptions{Bucket: "b", Window: time.Hour}); err == nil {
			t.Fatal("expected error for nil client")
		}
		if _, err := runtime.QueryS3FlowLogs(context.Background(), client, runtime.S3QueryOptions{Bucket: "", Window: time.Hour}); err == nil {
			t.Fatal("expected error for empty bucket")
		}
		if _, err := runtime.QueryS3FlowLogs(context.Background(), client, runtime.S3QueryOptions{Bucket: "b", Window: 0}); err == nil {
			t.Fatal("expected error for zero window")
		}

		badPQClient := &mockS3Client{
			listFn: func(_ context.Context, _ *s3.ListObjectsV2Input) (*s3.ListObjectsV2Output, error) {
				return &s3.ListObjectsV2Output{
					Contents: []s3types.Object{{Key: aws.String("2026/12/24/corrupt.parquet")}},
				}, nil
			},
			getFn: func(_ context.Context, _ *s3.GetObjectInput) (*s3.GetObjectOutput, error) {
				return &s3.GetObjectOutput{Body: io.NopCloser(strings.NewReader("not-a-parquet-file"))}, nil
			},
		}
		if _, err := runtime.QueryS3FlowLogs(context.Background(), badPQClient, runtime.S3QueryOptions{
			Bucket: "b", Window: time.Hour, Now: func() time.Time { return fixedNow },
		}); err == nil {
			t.Fatal("expected error for corrupt parquet file")
		}

		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_, err := runtime.QueryS3FlowLogs(ctx, badPQClient, runtime.S3QueryOptions{
			Bucket: "b", Window: time.Hour, Now: func() time.Time { return fixedNow },
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %v", err)
		}
	})
}
