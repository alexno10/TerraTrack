package runtime

import (
	"context"
	"fmt"
	"math"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs"
	cwtypes "github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs/types"

	"github.com/alexno10/TerraTrack/internal/model"
)

const (
	defaultCWTimeout = 60 * time.Second
	initialCWBackoff = 10 * time.Millisecond
	maxCWBackoff     = time.Second
	tcpFlagSYN       = 2
	tcpFlagACK       = 16
	maxValidPort     = 65535
)

// CWLogsClient defines the CloudWatch Logs Insights operations needed by QueryFlowLogs.
type CWLogsClient interface {
	StartQuery(ctx context.Context, in *cloudwatchlogs.StartQueryInput, optFns ...func(*cloudwatchlogs.Options)) (*cloudwatchlogs.StartQueryOutput, error)
	GetQueryResults(ctx context.Context, in *cloudwatchlogs.GetQueryResultsInput, optFns ...func(*cloudwatchlogs.Options)) (*cloudwatchlogs.GetQueryResultsOutput, error)
}

// CWQueryOptions configures a CloudWatch Logs Insights VPC Flow Logs query.
type CWQueryOptions struct {
	LogGroup         string
	AccountID        string
	Region           string
	ENIIDs           []string
	Window           time.Duration
	Timeout          time.Duration
	HasFlowDirection bool
	HasTCPFlags      bool
	Coverages        []model.FlowLogCoverage
	Now              func() time.Time
}

// BuildInsightsQuery builds an aggregated CloudWatch Logs Insights query for VPC Flow Logs.
func BuildInsightsQuery(eniIDs []string, hasFlowDirection, hasTCPFlags bool) string {
	groupBy := []string{"interfaceId", "srcAddr", "dstAddr", "dstPort", "protocol", "action"}
	if hasFlowDirection {
		groupBy = append(groupBy, "flowDirection")
	}
	if hasTCPFlags {
		groupBy = append(groupBy, "tcpFlags")
	}
	stats := "stats sum(packets) as packet_count, sum(bytes) as byte_count by " + strings.Join(groupBy, ", ")

	quoted := make([]string, 0, len(eniIDs))
	for _, raw := range eniIDs {
		id := strings.TrimSpace(raw)
		if id == "" {
			continue
		}
		quoted = append(quoted, strconv.Quote(id))
	}
	filters := []string{`filter action in ["ACCEPT","REJECT"]`}
	if len(quoted) > 0 {
		filters = append([]string{"filter interfaceId in [" + strings.Join(quoted, ",") + "]"}, filters...)
	}
	return strings.Join(filters, " | ") + " | " + stats
}

// QueryFlowLogs runs an aggregated CloudWatch Logs Insights query and normalizes the results.
func QueryFlowLogs(ctx context.Context, client CWLogsClient, opts CWQueryOptions) (*model.RuntimeEvidence, error) {
	if client == nil {
		return nil, fmt.Errorf("cloudwatch logs client is required")
	}
	logGroup := strings.TrimSpace(opts.LogGroup)
	if logGroup == "" {
		return nil, fmt.Errorf("cloudwatch log group is required")
	}
	if opts.Window <= 0 {
		return nil, fmt.Errorf("runtime query window must be positive")
	}

	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = defaultCWTimeout
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	end := nowFn().UTC()
	start := end.Add(-opts.Window)
	query := BuildInsightsQuery(opts.ENIIDs, opts.HasFlowDirection, opts.HasTCPFlags)

	queryCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	startOut, err := client.StartQuery(queryCtx, &cloudwatchlogs.StartQueryInput{
		LogGroupName: aws.String(logGroup),
		StartTime:    aws.Int64(start.Unix()),
		EndTime:      aws.Int64(end.Unix()),
		QueryString:  aws.String(query),
	})
	if err != nil {
		return nil, fmt.Errorf("start cloudwatch logs insights query: %w", err)
	}
	if startOut == nil || aws.ToString(startOut.QueryId) == "" {
		return nil, fmt.Errorf("start cloudwatch logs insights query returned empty query id")
	}
	queryID := aws.ToString(startOut.QueryId)

	var results [][]cwtypes.ResultField
	backoff := initialCWBackoff
	for {
		out, err := client.GetQueryResults(queryCtx, &cloudwatchlogs.GetQueryResultsInput{
			QueryId: aws.String(queryID),
		})
		if err != nil {
			return nil, fmt.Errorf("get cloudwatch query %s results: %w", queryID, err)
		}
		if out == nil {
			return nil, fmt.Errorf("get cloudwatch query %s returned nil response", queryID)
		}

		switch out.Status {
		case cwtypes.QueryStatusComplete:
			results = out.Results
		case cwtypes.QueryStatusScheduled, cwtypes.QueryStatusRunning:
			if err := sleepWithContext(queryCtx, backoff); err != nil {
				return nil, fmt.Errorf("cloudwatch query %s incomplete before deadline: %w", queryID, err)
			}
			backoff *= 2
			if backoff > maxCWBackoff {
				backoff = maxCWBackoff
			}
			continue
		case cwtypes.QueryStatusFailed, cwtypes.QueryStatusCancelled, cwtypes.QueryStatusTimeout, cwtypes.QueryStatusUnknown:
			return nil, fmt.Errorf("cloudwatch query %s ended with status %s", queryID, out.Status)
		default:
			return nil, fmt.Errorf("cloudwatch query %s returned unexpected status %s", queryID, out.Status)
		}
		break
	}

	observations := make([]model.FlowObservation, 0, len(results))
	for i, row := range results {
		obs, keep, err := convertInsightsRow(row, opts.HasFlowDirection, opts.HasTCPFlags)
		if err != nil {
			return nil, fmt.Errorf("parse cloudwatch query %s row %d: %w", queryID, i, err)
		}
		if !keep {
			continue
		}
		observations = append(observations, obs)
	}

	coverages := append([]model.FlowLogCoverage(nil), opts.Coverages...)

	return &model.RuntimeEvidence{
		SchemaVersion:   "v1",
		Source:          "aws_vpc_flow_logs",
		AccountID:       opts.AccountID,
		Region:          opts.Region,
		Window:          model.TimeWindow{Start: start, End: end},
		FlowLogCoverage: coverages,
		Observations:    observations,
	}, nil
}

func convertInsightsRow(fields []cwtypes.ResultField, hasFlowDirection, hasTCPFlags bool) (model.FlowObservation, bool, error) {
	row := make(map[string]string, len(fields))
	for _, f := range fields {
		row[aws.ToString(f.Field)] = aws.ToString(f.Value)
	}

	action := strings.ToUpper(strings.TrimSpace(row["action"]))
	if action != "ACCEPT" && action != "REJECT" {
		return model.FlowObservation{}, false, nil
	}

	dstPort, err := parseCWInt64(row["dstPort"])
	if err != nil {
		return model.FlowObservation{}, false, fmt.Errorf("invalid dstPort %q: %w", row["dstPort"], err)
	}
	if dstPort < 0 || dstPort > maxValidPort {
		return model.FlowObservation{}, false, fmt.Errorf("dstPort %d out of range 0..%d", dstPort, maxValidPort)
	}

	packetCount, err := parseCWInt64(row["packet_count"])
	if err != nil {
		return model.FlowObservation{}, false, fmt.Errorf("invalid packet_count %q: %w", row["packet_count"], err)
	}
	if packetCount < 0 {
		return model.FlowObservation{}, false, fmt.Errorf("packet_count %d must be >= 0", packetCount)
	}

	byteCount, err := parseCWInt64(row["byte_count"])
	if err != nil {
		return model.FlowObservation{}, false, fmt.Errorf("invalid byte_count %q: %w", row["byte_count"], err)
	}
	if byteCount < 0 {
		return model.FlowObservation{}, false, fmt.Errorf("byte_count %d must be >= 0", byteCount)
	}

	direction := "unknown"
	if hasFlowDirection {
		switch strings.ToLower(strings.TrimSpace(row["flowDirection"])) {
		case "ingress":
			direction = "ingress"
		case "egress":
			direction = "egress"
		}
	}

	var tcpSynOnly *bool
	if hasTCPFlags {
		rawFlags := strings.TrimSpace(row["tcpFlags"])
		if rawFlags != "" && rawFlags != "-" {
			if flags, err := parseCWInt64(rawFlags); err == nil {
				synOnly := (flags&tcpFlagSYN) != 0 && (flags&tcpFlagACK) == 0
				tcpSynOnly = &synOnly
			}
		}
	}

	srcAddr := strings.TrimSpace(row["srcAddr"])
	var observedSrcCIDRs []string
	if addr, err := netip.ParseAddr(srcAddr); err == nil {
		addr = addr.Unmap()
		observedSrcCIDRs = []string{netip.PrefixFrom(addr, addr.BitLen()).String()}
	}

	return model.FlowObservation{
		InterfaceID:      strings.TrimSpace(row["interfaceId"]),
		DstAddr:          strings.TrimSpace(row["dstAddr"]),
		DstPort:          int(dstPort),
		Protocol:         model.NormalizeProtocol(row["protocol"]),
		Direction:        direction,
		TCPSynOnly:       tcpSynOnly,
		SrcIsPublic:      model.IsPublicIP(srcAddr),
		ObservedSrcCIDRs: observedSrcCIDRs,
		Action:           action,
		PacketCount:      packetCount,
		ByteCount:        byteCount,
	}, true, nil
}

func parseCWInt64(raw string) (int64, error) {
	s := strings.TrimSpace(raw)
	if s == "" || s == "-" {
		return 0, nil
	}
	if v, err := strconv.ParseInt(s, 10, 64); err == nil {
		return v, nil
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) || math.Trunc(f) != f {
		return 0, fmt.Errorf("expected integer, got %q", raw)
	}
	if f < math.MinInt64 || f >= float64(math.MaxInt64) {
		return 0, fmt.Errorf("integer out of range: %q", raw)
	}
	return int64(f), nil
}

func sleepWithContext(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
