package runtime

import (
	"context"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/athena"
	athenatypes "github.com/aws/aws-sdk-go-v2/service/athena/types"

	"github.com/alexno10/TerraTrack/internal/model"
)

const (
	defaultAthenaTimeout   = 60 * time.Second
	defaultAthenaWorkgroup = "primary"
	initialAthenaBackoff   = 10 * time.Millisecond
	maxAthenaBackoff       = time.Second
	maxAthenaResultRows    = 1_000_000
)

var (
	athenaIdentPattern     = regexp.MustCompile(`\A[A-Za-z0-9_]+\z`)
	athenaWorkgroupPattern = regexp.MustCompile(`\A[A-Za-z0-9_.-]+\z`)
	athenaENIPattern       = regexp.MustCompile(`\Aeni-[0-9a-fA-F]+\z`)
)

// AthenaClient defines the read-only Athena query operations needed by QueryAthenaFlowLogs.
type AthenaClient interface {
	StartQueryExecution(ctx context.Context, params *athena.StartQueryExecutionInput, optFns ...func(*athena.Options)) (*athena.StartQueryExecutionOutput, error)
	GetQueryExecution(ctx context.Context, params *athena.GetQueryExecutionInput, optFns ...func(*athena.Options)) (*athena.GetQueryExecutionOutput, error)
	GetQueryResults(ctx context.Context, params *athena.GetQueryResultsInput, optFns ...func(*athena.Options)) (*athena.GetQueryResultsOutput, error)
}

var _ AthenaClient = (*athena.Client)(nil)

// AthenaQueryOptions configures an Amazon Athena VPC Flow Logs query.
type AthenaQueryOptions struct {
	Database         string
	Table            string
	OutputLocation   string
	Workgroup        string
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

// BuildAthenaFlowQuery builds a strictly validated, read-only aggregated SQL query for Athena VPC Flow Logs.
func BuildAthenaFlowQuery(opts AthenaQueryOptions, start, end time.Time) (string, error) {
	if !athenaIdentPattern.MatchString(opts.Database) {
		return "", fmt.Errorf("invalid athena database %q (must match ^[A-Za-z0-9_]+$)", opts.Database)
	}
	if !athenaIdentPattern.MatchString(opts.Table) {
		return "", fmt.Errorf("invalid athena table %q (must match ^[A-Za-z0-9_]+$)", opts.Table)
	}
	if end.Before(start) {
		return "", fmt.Errorf("athena query end time (%s) must not be before start time (%s)", end.UTC().Format(time.RFC3339), start.UTC().Format(time.RFC3339))
	}

	quotedENIs := make([]string, 0, len(opts.ENIIDs))
	for _, eni := range opts.ENIIDs {
		if !athenaENIPattern.MatchString(eni) {
			return "", fmt.Errorf("invalid ENI ID %q (must match ^eni-[0-9a-fA-F]+$)", eni)
		}
		quotedENIs = append(quotedENIs, "'"+eni+"'")
	}

	groupCols := []string{"interface_id", "srcaddr", "dstaddr", "dstport", "protocol", "action"}
	if opts.HasFlowDirection {
		groupCols = append(groupCols, "flow_direction")
	}
	if opts.HasTCPFlags {
		groupCols = append(groupCols, "tcp_flags")
	}

	selectCols := append(append([]string(nil), groupCols...),
		"SUM(packets) AS packet_count",
		"SUM(bytes) AS byte_count",
	)

	whereClauses := []string{
		"action IN ('ACCEPT', 'REJECT')",
		"start >= " + strconv.FormatInt(start.UTC().Unix(), 10) + " AND start <= " + strconv.FormatInt(end.UTC().Unix(), 10),
	}
	if len(quotedENIs) > 0 {
		whereClauses = append(whereClauses, "interface_id IN ("+strings.Join(quotedENIs, ", ")+")")
	}

	var b strings.Builder
	b.WriteString("SELECT ")
	b.WriteString(strings.Join(selectCols, ", "))
	b.WriteString(` FROM "`)
	b.WriteString(opts.Database)
	b.WriteString(`"."`)
	b.WriteString(opts.Table)
	b.WriteString(`" WHERE `)
	b.WriteString(strings.Join(whereClauses, " AND "))
	b.WriteString(" GROUP BY ")
	b.WriteString(strings.Join(groupCols, ", "))
	return b.String(), nil
}

// QueryAthenaFlowLogs executes an aggregated Athena query against VPC Flow Logs and normalizes results.
func QueryAthenaFlowLogs(ctx context.Context, client AthenaClient, opts AthenaQueryOptions) (*model.RuntimeEvidence, error) {
	if client == nil {
		return nil, fmt.Errorf("athena client is required")
	}
	if opts.Window <= 0 {
		return nil, fmt.Errorf("runtime query window must be positive")
	}

	workgroup := opts.Workgroup
	if workgroup == "" {
		workgroup = defaultAthenaWorkgroup
	}
	if !athenaWorkgroupPattern.MatchString(workgroup) {
		return nil, fmt.Errorf("invalid athena workgroup %q (must match ^[A-Za-z0-9_.-]+$)", workgroup)
	}

	outputLocation := opts.OutputLocation
	if outputLocation != "" {
		if !strings.HasPrefix(outputLocation, "s3://") || strings.ContainsAny(outputLocation, " \t\r\n") {
			return nil, fmt.Errorf("invalid athena output location %q (must start with s3:// and contain no whitespace)", outputLocation)
		}
		if _, _, err := ParseS3Location(outputLocation, ""); err != nil {
			return nil, fmt.Errorf("invalid athena output location %q: %w", outputLocation, err)
		}
	}

	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = defaultAthenaTimeout
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	end := nowFn().UTC()
	start := end.Add(-opts.Window)

	query, err := BuildAthenaFlowQuery(opts, start, end)
	if err != nil {
		return nil, err
	}

	queryCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	startIn := &athena.StartQueryExecutionInput{
		QueryString: aws.String(query),
		QueryExecutionContext: &athenatypes.QueryExecutionContext{
			Database: aws.String(opts.Database),
		},
		WorkGroup: aws.String(workgroup),
	}
	if outputLocation != "" {
		startIn.ResultConfiguration = &athenatypes.ResultConfiguration{
			OutputLocation: aws.String(outputLocation),
		}
	}

	startOut, err := client.StartQueryExecution(queryCtx, startIn)
	if err != nil {
		return nil, fmt.Errorf("start athena query execution: %w", err)
	}
	if startOut == nil || aws.ToString(startOut.QueryExecutionId) == "" {
		return nil, fmt.Errorf("start athena query execution returned empty query execution id")
	}
	execID := aws.ToString(startOut.QueryExecutionId)

	backoff := initialAthenaBackoff
	for {
		execOut, err := client.GetQueryExecution(queryCtx, &athena.GetQueryExecutionInput{
			QueryExecutionId: aws.String(execID),
		})
		if err != nil {
			return nil, fmt.Errorf("get athena query execution %s: %w", execID, err)
		}
		if execOut == nil || execOut.QueryExecution == nil || execOut.QueryExecution.Status == nil {
			return nil, fmt.Errorf("get athena query execution %s returned nil status", execID)
		}

		status := execOut.QueryExecution.Status
		switch status.State {
		case athenatypes.QueryExecutionStateSucceeded:
			// Ready to fetch results.
		case athenatypes.QueryExecutionStateQueued, athenatypes.QueryExecutionStateRunning:
			if err := sleepWithContext(queryCtx, backoff); err != nil {
				return nil, fmt.Errorf("athena query %s incomplete before deadline: %w", execID, err)
			}
			backoff *= 2
			if backoff > maxAthenaBackoff {
				backoff = maxAthenaBackoff
			}
			continue
		case athenatypes.QueryExecutionStateFailed, athenatypes.QueryExecutionStateCancelled:
			reason := strings.TrimSpace(aws.ToString(status.StateChangeReason))
			if reason != "" {
				return nil, fmt.Errorf("athena query %s ended with state %s: %s", execID, status.State, reason)
			}
			return nil, fmt.Errorf("athena query %s ended with state %s", execID, status.State)
		default:
			return nil, fmt.Errorf("athena query %s returned unexpected state %s", execID, status.State)
		}
		break
	}

	colIdx := defaultAthenaColumnIndices(opts.HasFlowDirection, opts.HasTCPFlags)
	var observations []model.FlowObservation
	var nextToken *string
	firstPage := true
	totalRows := 0

	for {
		if err := queryCtx.Err(); err != nil {
			return nil, fmt.Errorf("athena query %s result pagination incomplete before deadline: %w", execID, err)
		}
		resOut, err := client.GetQueryResults(queryCtx, &athena.GetQueryResultsInput{
			QueryExecutionId: aws.String(execID),
			NextToken:        nextToken,
		})
		if err != nil {
			return nil, fmt.Errorf("get athena query %s results: %w", execID, err)
		}
		if resOut == nil {
			return nil, fmt.Errorf("get athena query %s returned nil result output", execID)
		}

		if resOut.ResultSet != nil && len(resOut.ResultSet.Rows) > 0 {
			rows := resOut.ResultSet.Rows
			startIdx := 0
			if firstPage {
				if parsedCols, ok := parseAthenaHeaderRow(rows[0]); ok {
					colIdx = parsedCols
				}
				startIdx = 1
			}
			for i := startIdx; i < len(rows); i++ {
				totalRows++
				if totalRows > maxAthenaResultRows {
					return nil, fmt.Errorf("athena query %s exceeded maximum result row limit (%d)", execID, maxAthenaResultRows)
				}
				obs, keep, err := convertAthenaRow(rows[i], colIdx, opts.HasFlowDirection, opts.HasTCPFlags)
				if err != nil {
					return nil, fmt.Errorf("parse athena query %s row %d: %w", execID, totalRows, err)
				}
				if !keep {
					continue
				}
				observations = append(observations, obs)
			}
		}

		firstPage = false
		if resOut.NextToken == nil || aws.ToString(resOut.NextToken) == "" {
			break
		}
		nextToken = resOut.NextToken
	}

	if observations == nil {
		observations = []model.FlowObservation{}
	}
	coverages := append([]model.FlowLogCoverage(nil), opts.Coverages...)

	return &model.RuntimeEvidence{
		SchemaVersion:   "v1",
		Source:          "aws_vpc_flow_logs_athena",
		AccountID:       opts.AccountID,
		Region:          opts.Region,
		Window:          model.TimeWindow{Start: start, End: end},
		FlowLogCoverage: coverages,
		Observations:    observations,
	}, nil
}

func defaultAthenaColumnIndices(hasFlowDirection, hasTCPFlags bool) map[string]int {
	cols := []string{"interface_id", "srcaddr", "dstaddr", "dstport", "protocol", "action"}
	if hasFlowDirection {
		cols = append(cols, "flow_direction")
	}
	if hasTCPFlags {
		cols = append(cols, "tcp_flags")
	}
	cols = append(cols, "packet_count", "byte_count")

	idx := make(map[string]int, len(cols))
	for i, c := range cols {
		idx[c] = i
	}
	return idx
}

func parseAthenaHeaderRow(row athenatypes.Row) (map[string]int, bool) {
	if len(row.Data) == 0 {
		return nil, false
	}
	cols := make(map[string]int, len(row.Data))
	known := 0
	for i, d := range row.Data {
		name := strings.ToLower(strings.TrimSpace(aws.ToString(d.VarCharValue)))
		if name == "" {
			continue
		}
		cols[name] = i
		switch name {
		case "interface_id", "srcaddr", "dstaddr", "dstport", "protocol", "action",
			"flow_direction", "tcp_flags", "packet_count", "byte_count":
			known++
		}
	}
	if known < 4 {
		return nil, false
	}
	return cols, true
}

func convertAthenaRow(row athenatypes.Row, colIdx map[string]int, hasFlowDirection, hasTCPFlags bool) (model.FlowObservation, bool, error) {
	get := func(name string) string {
		i, ok := colIdx[name]
		if !ok || i < 0 || i >= len(row.Data) {
			return ""
		}
		return aws.ToString(row.Data[i].VarCharValue)
	}

	action := strings.ToUpper(strings.TrimSpace(get("action")))
	if action != "ACCEPT" && action != "REJECT" {
		return model.FlowObservation{}, false, nil
	}

	rawPort := get("dstport")
	dstPort, err := parseCWInt64(rawPort)
	if err != nil {
		return model.FlowObservation{}, false, fmt.Errorf("invalid dstport %q: %w", rawPort, err)
	}
	if dstPort < 0 || dstPort > maxValidPort {
		return model.FlowObservation{}, false, fmt.Errorf("dstport %d out of range 0..%d", dstPort, maxValidPort)
	}

	rawPackets := get("packet_count")
	packetCount, err := parseCWInt64(rawPackets)
	if err != nil {
		return model.FlowObservation{}, false, fmt.Errorf("invalid packet_count %q: %w", rawPackets, err)
	}
	if packetCount < 0 {
		return model.FlowObservation{}, false, fmt.Errorf("packet_count %d must be >= 0", packetCount)
	}

	rawBytes := get("byte_count")
	byteCount, err := parseCWInt64(rawBytes)
	if err != nil {
		return model.FlowObservation{}, false, fmt.Errorf("invalid byte_count %q: %w", rawBytes, err)
	}
	if byteCount < 0 {
		return model.FlowObservation{}, false, fmt.Errorf("byte_count %d must be >= 0", byteCount)
	}

	direction := "unknown"
	if hasFlowDirection {
		switch strings.ToLower(strings.TrimSpace(get("flow_direction"))) {
		case "ingress":
			direction = "ingress"
		case "egress":
			direction = "egress"
		}
	}

	var tcpSynOnly *bool
	if hasTCPFlags {
		rawFlags := strings.TrimSpace(get("tcp_flags"))
		if rawFlags != "" && rawFlags != "-" {
			if flags, err := parseCWInt64(rawFlags); err == nil {
				synOnly := (flags&tcpFlagSYN) != 0 && (flags&tcpFlagACK) == 0
				tcpSynOnly = &synOnly
			}
		}
	}

	srcAddr := strings.TrimSpace(get("srcaddr"))
	var observedSrcCIDRs []string
	if addr, err := netip.ParseAddr(srcAddr); err == nil {
		addr = addr.Unmap()
		observedSrcCIDRs = []string{netip.PrefixFrom(addr, addr.BitLen()).String()}
	}

	return model.FlowObservation{
		InterfaceID:      strings.TrimSpace(get("interface_id")),
		DstAddr:          strings.TrimSpace(get("dstaddr")),
		DstPort:          int(dstPort),
		Protocol:         model.NormalizeProtocol(get("protocol")),
		Direction:        direction,
		TCPSynOnly:       tcpSynOnly,
		SrcIsPublic:      model.IsPublicIP(srcAddr),
		ObservedSrcCIDRs: observedSrcCIDRs,
		Action:           action,
		PacketCount:      packetCount,
		ByteCount:        byteCount,
	}, true, nil
}
