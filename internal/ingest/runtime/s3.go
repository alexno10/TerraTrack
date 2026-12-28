package runtime

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"math"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/parquet-go/parquet-go"

	"github.com/alexno10/TerraTrack/internal/model"
)

const (
	defaultS3Timeout    = 60 * time.Second
	defaultS3MaxObjects = 500
	defaultS3MaxBytes   = int64(256 << 20) // 256 MiB
	maxFlowLogLineBytes = 1 << 20          // 1 MiB per text line
	gzipSizeHeadroom    = 4096
)

var (
	hiveDatePattern  = regexp.MustCompile(`(?:^|/)year=(\d{4})/month=(\d{1,2})/day=(\d{1,2})(?:/|$)`)
	slashDatePattern = regexp.MustCompile(`(?:^|/)(\d{4})/(\d{2})/(\d{2})(?:/|$)`)
)

// S3Client defines the read-only S3 operations needed by QueryS3FlowLogs.
type S3Client interface {
	ListObjectsV2(ctx context.Context, params *s3.ListObjectsV2Input, optFns ...func(*s3.Options)) (*s3.ListObjectsV2Output, error)
	GetObject(ctx context.Context, params *s3.GetObjectInput, optFns ...func(*s3.Options)) (*s3.GetObjectOutput, error)
}

var _ S3Client = (*s3.Client)(nil)

// S3QueryOptions configures direct reading of VPC Flow Logs from Amazon S3.
type S3QueryOptions struct {
	Bucket     string
	Prefix     string
	AccountID  string
	Region     string
	ENIIDs     []string
	Window     time.Duration
	Timeout    time.Duration
	MaxObjects int
	MaxBytes   int64
	Coverages  []model.FlowLogCoverage
	Now        func() time.Time
}

// ParseS3Location parses a bucket name or s3://bucket/prefix URI and merges an optional prefix.
func ParseS3Location(bucketOrURI, prefix string) (bucket, normPrefix string, err error) {
	raw := strings.TrimSpace(bucketOrURI)
	if raw == "" {
		return "", "", fmt.Errorf("s3 bucket is required")
	}

	var uriPrefix string
	if len(raw) >= 5 && strings.EqualFold(raw[:5], "s3://") {
		rest := raw[5:]
		if slash := strings.IndexByte(rest, '/'); slash >= 0 {
			bucket = strings.TrimSpace(rest[:slash])
			uriPrefix = strings.TrimLeft(rest[slash+1:], "/")
		} else {
			bucket = strings.TrimSpace(rest)
		}
		if bucket == "" {
			return "", "", fmt.Errorf("invalid S3 URI %q: missing bucket name", bucketOrURI)
		}
	} else {
		if strings.Contains(raw, "://") {
			return "", "", fmt.Errorf("invalid S3 location %q: unsupported URI scheme (expected s3://)", bucketOrURI)
		}
		if strings.Contains(raw, "/") {
			return "", "", fmt.Errorf("invalid S3 bucket name %q: use s3://bucket/prefix URI or separate Prefix", bucketOrURI)
		}
		bucket = raw
	}

	if strings.ContainsAny(bucket, " \t\r\n?#") {
		return "", "", fmt.Errorf("invalid S3 bucket name %q", bucket)
	}

	extraPrefix := strings.TrimLeft(strings.TrimSpace(prefix), "/")
	switch {
	case uriPrefix != "" && extraPrefix != "":
		normPrefix = strings.TrimSuffix(uriPrefix, "/") + "/" + extraPrefix
	case uriPrefix != "":
		normPrefix = uriPrefix
	default:
		normPrefix = extraPrefix
	}
	return bucket, normPrefix, nil
}

// QueryS3FlowLogs reads, filters, and aggregates VPC Flow Logs directly from S3 objects.
func QueryS3FlowLogs(ctx context.Context, client S3Client, opts S3QueryOptions) (*model.RuntimeEvidence, error) {
	if client == nil {
		return nil, fmt.Errorf("s3 client is required")
	}
	bucket, prefix, err := ParseS3Location(opts.Bucket, opts.Prefix)
	if err != nil {
		return nil, err
	}
	if opts.Window <= 0 {
		return nil, fmt.Errorf("runtime query window must be positive")
	}

	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = defaultS3Timeout
	}
	maxObjects := opts.MaxObjects
	if maxObjects <= 0 {
		maxObjects = defaultS3MaxObjects
	}
	maxBytes := opts.MaxBytes
	if maxBytes <= 0 {
		maxBytes = defaultS3MaxBytes
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	end := nowFn().UTC()
	start := end.Add(-opts.Window)

	eniSet := make(map[string]struct{}, len(opts.ENIIDs))
	for _, raw := range opts.ENIIDs {
		id := strings.TrimSpace(raw)
		if id != "" {
			eniSet[id] = struct{}{}
		}
	}

	queryCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	objects, err := listCandidateS3Objects(queryCtx, client, bucket, prefix, start, end, maxObjects)
	if err != nil {
		return nil, err
	}

	agg := newFlowAggregator(start.Unix(), end.Unix(), eniSet)
	var totalBytes int64

	for _, obj := range objects {
		if err := queryCtx.Err(); err != nil {
			return nil, fmt.Errorf("s3 flow log scan incomplete before deadline: %w", err)
		}
		key := aws.ToString(obj.Key)
		remaining := maxBytes - totalBytes
		if remaining <= 0 {
			return nil, fmt.Errorf("s3 flow log scan exceeded max_bytes limit (%d bytes)", maxBytes)
		}

		lowerKey := strings.ToLower(key)
		isParquet := strings.HasSuffix(lowerKey, ".parquet")
		isGzip := !isParquet && strings.HasSuffix(lowerKey, ".gz")

		if obj.Size != nil {
			size := *obj.Size
			if isGzip {
				if size > remaining+gzipSizeHeadroom {
					return nil, fmt.Errorf("s3 flow log scan exceeded max_bytes limit (%d bytes) at object %q", maxBytes, key)
				}
			} else if size > remaining {
				return nil, fmt.Errorf("s3 flow log scan exceeded max_bytes limit (%d bytes) at object %q", maxBytes, key)
			}
		}

		getOut, err := client.GetObject(queryCtx, &s3.GetObjectInput{
			Bucket: aws.String(bucket),
			Key:    aws.String(key),
		})
		if err != nil {
			return nil, fmt.Errorf("get s3 object %q from bucket %q: %w", key, bucket, err)
		}
		if getOut == nil || getOut.Body == nil {
			return nil, fmt.Errorf("get s3 object %q from bucket %q returned nil body", key, bucket)
		}

		var consumed int64
		switch {
		case isParquet:
			consumed, err = ingestS3ParquetObject(queryCtx, key, getOut.Body, remaining, maxBytes, agg)
		case isGzip:
			consumed, err = ingestS3GzipObject(queryCtx, key, getOut.Body, remaining, maxBytes, agg)
		default:
			consumed, err = ingestS3TextObject(queryCtx, key, getOut.Body, remaining, maxBytes, agg)
		}
		_ = getOut.Body.Close()
		if err != nil {
			return nil, err
		}
		totalBytes += consumed
	}

	coverages := append([]model.FlowLogCoverage(nil), opts.Coverages...)

	return &model.RuntimeEvidence{
		SchemaVersion:   "v1",
		Source:          "aws_vpc_flow_logs_s3",
		AccountID:       opts.AccountID,
		Region:          opts.Region,
		Window:          model.TimeWindow{Start: start, End: end},
		FlowLogCoverage: coverages,
		Observations:    agg.observations(),
	}, nil
}

func listCandidateS3Objects(
	ctx context.Context,
	client S3Client,
	bucket, prefix string,
	start, end time.Time,
	maxObjects int,
) ([]s3types.Object, error) {
	var candidates []s3types.Object
	var continuationToken *string

	for {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("list s3 objects in %q incomplete before deadline: %w", bucket, err)
		}
		in := &s3.ListObjectsV2Input{
			Bucket:            aws.String(bucket),
			ContinuationToken: continuationToken,
		}
		if prefix != "" {
			in.Prefix = aws.String(prefix)
		}
		out, err := client.ListObjectsV2(ctx, in)
		if err != nil {
			return nil, fmt.Errorf("list s3 objects in %q (prefix %q): %w", bucket, prefix, err)
		}
		if out == nil {
			return nil, fmt.Errorf("list s3 objects in %q returned nil response", bucket)
		}

		for _, obj := range out.Contents {
			key := aws.ToString(obj.Key)
			if key == "" || strings.HasSuffix(key, "/") {
				continue
			}
			if !s3ObjectInWindow(key, obj.LastModified, start, end) {
				continue
			}
			if len(candidates) >= maxObjects {
				return nil, fmt.Errorf("s3 flow log scan exceeded max_objects limit (%d) in bucket %q", maxObjects, bucket)
			}
			candidates = append(candidates, obj)
		}

		if !aws.ToBool(out.IsTruncated) || aws.ToString(out.NextContinuationToken) == "" {
			break
		}
		continuationToken = out.NextContinuationToken
	}

	return candidates, nil
}

func s3ObjectInWindow(key string, lastModified *time.Time, start, end time.Time) bool {
	startUTC := start.UTC()
	endUTC := end.UTC()

	if keyDate, ok := extractS3KeyDate(key); ok {
		startDate := time.Date(startUTC.Year(), startUTC.Month(), startUTC.Day(), 0, 0, 0, 0, time.UTC)
		endDate := time.Date(endUTC.Year(), endUTC.Month(), endUTC.Day(), 0, 0, 0, 0, time.UTC)
		return !keyDate.Before(startDate) && !keyDate.After(endDate)
	}

	if lastModified != nil {
		lm := lastModified.UTC()
		if lm.Before(startUTC.Add(-24*time.Hour)) || lm.After(endUTC.Add(24*time.Hour)) {
			return false
		}
	}
	return true
}

func extractS3KeyDate(key string) (time.Time, bool) {
	if matches := hiveDatePattern.FindAllStringSubmatch(key, -1); len(matches) > 0 {
		for _, m := range matches {
			if t, ok := parseCalendarDate(m[1], m[2], m[3]); ok {
				return t, true
			}
		}
	}
	if matches := slashDatePattern.FindAllStringSubmatch(key, -1); len(matches) > 0 {
		for _, m := range matches {
			if t, ok := parseCalendarDate(m[1], m[2], m[3]); ok {
				return t, true
			}
		}
	}
	return time.Time{}, false
}

func parseCalendarDate(yStr, mStr, dStr string) (time.Time, bool) {
	y, err1 := strconv.Atoi(yStr)
	m, err2 := strconv.Atoi(mStr)
	d, err3 := strconv.Atoi(dStr)
	if err1 != nil || err2 != nil || err3 != nil {
		return time.Time{}, false
	}
	if y < 1970 || y > 9999 || m < 1 || m > 12 || d < 1 || d > 31 {
		return time.Time{}, false
	}
	t := time.Date(y, time.Month(m), d, 0, 0, 0, 0, time.UTC)
	if t.Year() != y || int(t.Month()) != m || t.Day() != d {
		return time.Time{}, false
	}
	return t, true
}

type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

func ingestS3GzipObject(ctx context.Context, key string, body io.Reader, remaining, maxBytes int64, agg *flowAggregator) (int64, error) {
	compressedCap := remaining + gzipSizeHeadroom
	if compressedCap < remaining {
		compressedCap = math.MaxInt64
	}
	gz, err := gzip.NewReader(io.LimitReader(body, compressedCap))
	if err != nil {
		return 0, fmt.Errorf("open gzip s3 object %q: %w", key, err)
	}
	defer func() { _ = gz.Close() }()

	return ingestS3TextObject(ctx, key, gz, remaining, maxBytes, agg)
}

func ingestS3TextObject(ctx context.Context, key string, r io.Reader, remaining, maxBytes int64, agg *flowAggregator) (int64, error) {
	limit := remaining + 1
	if limit < remaining {
		limit = math.MaxInt64
	}
	cr := &countingReader{r: io.LimitReader(r, limit)}
	scanner := bufio.NewScanner(cr)
	scanner.Buffer(make([]byte, 0, 64*1024), maxFlowLogLineBytes)

	var colMap map[string]int
	var expectedCols int
	headerResolved := false
	lineNum := 0

	for scanner.Scan() {
		lineNum++
		if lineNum%1024 == 0 {
			if err := ctx.Err(); err != nil {
				return 0, fmt.Errorf("parse s3 object %q incomplete before deadline: %w", key, err)
			}
		}
		if cr.n > remaining {
			return 0, fmt.Errorf("s3 flow log scan exceeded max_bytes limit (%d bytes) while reading %q", maxBytes, key)
		}

		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if !headerResolved {
			headerResolved = true
			if parsedMap, ok := parseFlowLogHeader(fields); ok {
				colMap = parsedMap
				expectedCols = len(fields)
				continue
			}
			colMap = defaultV2FlowLogColumns()
			expectedCols = 13
		} else if isFlowLogHeaderLine(fields) {
			continue
		}

		if len(fields) < expectedCols {
			return 0, fmt.Errorf("parse s3 object %q line %d: expected at least %d fields, got %d", key, lineNum, expectedCols, len(fields))
		}

		row, err := extractTextFlowRow(fields, colMap)
		if err != nil {
			return 0, fmt.Errorf("parse s3 object %q line %d: %w", key, lineNum, err)
		}
		if err := agg.add(row); err != nil {
			return 0, fmt.Errorf("aggregate s3 object %q line %d: %w", key, lineNum, err)
		}
	}

	if err := scanner.Err(); err != nil {
		return 0, fmt.Errorf("read s3 object %q: %w", key, err)
	}
	if cr.n > remaining {
		return 0, fmt.Errorf("s3 flow log scan exceeded max_bytes limit (%d bytes) while reading %q", maxBytes, key)
	}
	return cr.n, nil
}

func ingestS3ParquetObject(ctx context.Context, key string, body io.Reader, remaining, maxBytes int64, agg *flowAggregator) (int64, error) {
	limit := remaining + 1
	if limit < remaining {
		limit = math.MaxInt64
	}
	raw, err := io.ReadAll(io.LimitReader(body, limit))
	if err != nil {
		return 0, fmt.Errorf("read parquet s3 object %q: %w", key, err)
	}
	if int64(len(raw)) > remaining {
		return 0, fmt.Errorf("s3 flow log scan exceeded max_bytes limit (%d bytes) while reading %q", maxBytes, key)
	}

	pf, err := parquet.OpenFile(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		return 0, fmt.Errorf("open parquet s3 object %q: %w", key, err)
	}

	schema := pf.Schema()
	colNames := make(map[int]string)
	for _, path := range schema.Columns() {
		if len(path) == 0 {
			continue
		}
		lc, ok := schema.Lookup(path...)
		if !ok {
			continue
		}
		colNames[lc.ColumnIndex] = normalizeFlowColumnName(path[len(path)-1])
	}

	buf := make([]parquet.Row, 256)
	rowIndex := int64(0)
	for _, rg := range pf.RowGroups() {
		if err := ctx.Err(); err != nil {
			return 0, fmt.Errorf("read parquet s3 object %q incomplete before deadline: %w", key, err)
		}
		rows := rg.Rows()
		for {
			if err := ctx.Err(); err != nil {
				_ = rows.Close()
				return 0, fmt.Errorf("read parquet s3 object %q incomplete before deadline: %w", key, err)
			}
			n, readErr := rows.ReadRows(buf)
			for i := 0; i < n; i++ {
				rowIndex++
				parsed, err := extractParquetFlowRow(buf[i], colNames)
				if err != nil {
					_ = rows.Close()
					return 0, fmt.Errorf("parse parquet s3 object %q row %d: %w", key, rowIndex, err)
				}
				if err := agg.add(parsed); err != nil {
					_ = rows.Close()
					return 0, fmt.Errorf("aggregate parquet s3 object %q row %d: %w", key, rowIndex, err)
				}
			}
			if readErr == io.EOF {
				break
			}
			if readErr != nil {
				_ = rows.Close()
				return 0, fmt.Errorf("read parquet rows from %q: %w", key, readErr)
			}
		}
		if err := rows.Close(); err != nil {
			return 0, fmt.Errorf("close parquet row reader for %q: %w", key, err)
		}
	}

	return int64(len(raw)), nil
}

type parsedFlowRow struct {
	interfaceID   string
	srcAddr       string
	dstAddr       string
	dstPort       int
	protocol      string
	action        string
	logStatus     string
	packets       int64
	bytes         int64
	startUnix     int64
	hasStart      bool
	endUnix       int64
	hasEnd        bool
	flowDirection string
	hasDirection  bool
	tcpFlags      int64
	hasTCPFlags   bool
}

func normalizeFlowColumnName(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.ReplaceAll(s, "_", "-")
	switch s {
	case "interfaceid":
		return "interface-id"
	case "accountid":
		return "account-id"
	case "logstatus":
		return "log-status"
	case "flowdirection":
		return "flow-direction"
	case "tcpflags":
		return "tcp-flags"
	default:
		return s
	}
}

func defaultV2FlowLogColumns() map[string]int {
	return map[string]int{
		"version":      0,
		"account-id":   1,
		"interface-id": 2,
		"srcaddr":      3,
		"dstaddr":      4,
		"srcport":      5,
		"dstport":      6,
		"protocol":     7,
		"packets":      8,
		"bytes":        9,
		"start":        10,
		"end":          11,
		"action":       12,
		"log-status":   13,
	}
}

func parseFlowLogHeader(fields []string) (map[string]int, bool) {
	if !isFlowLogHeaderLine(fields) {
		return nil, false
	}
	colMap := make(map[string]int, len(fields))
	for i, f := range fields {
		colMap[normalizeFlowColumnName(f)] = i
	}
	return colMap, true
}

func isFlowLogHeaderLine(fields []string) bool {
	if len(fields) < 4 {
		return false
	}
	known := 0
	for _, f := range fields {
		switch normalizeFlowColumnName(f) {
		case "version", "account-id", "interface-id", "srcaddr", "dstaddr",
			"srcport", "dstport", "protocol", "packets", "bytes",
			"start", "end", "action", "log-status", "flow-direction", "tcp-flags":
			known++
		}
	}
	return known >= 3
}

func extractTextFlowRow(fields []string, colMap map[string]int) (parsedFlowRow, error) {
	get := func(name string) (string, bool) {
		idx, ok := colMap[name]
		if !ok || idx < 0 || idx >= len(fields) {
			return "", false
		}
		return strings.TrimSpace(fields[idx]), true
	}

	var row parsedFlowRow
	if v, ok := get("log-status"); ok {
		row.logStatus = strings.ToUpper(v)
	}
	if v, ok := get("action"); ok {
		row.action = strings.ToUpper(v)
	}
	// Skip non-traffic rows before strict numeric validation.
	if row.logStatus == "NODATA" || row.logStatus == "SKIPDATA" || (row.action != "ACCEPT" && row.action != "REJECT") {
		return row, nil
	}

	if v, ok := get("interface-id"); ok && v != "-" {
		row.interfaceID = v
	}
	if v, ok := get("srcaddr"); ok && v != "-" {
		row.srcAddr = v
	}
	if v, ok := get("dstaddr"); ok && v != "-" {
		row.dstAddr = v
	}
	if v, ok := get("protocol"); ok && v != "-" {
		row.protocol = v
	}

	if v, ok := get("dstport"); ok {
		port, err := parseCWInt64(v)
		if err != nil {
			return parsedFlowRow{}, fmt.Errorf("invalid dstport %q: %w", v, err)
		}
		if port < 0 || port > maxValidPort {
			return parsedFlowRow{}, fmt.Errorf("dstport %d out of range 0..%d", port, maxValidPort)
		}
		row.dstPort = int(port)
	}

	if v, ok := get("packets"); ok {
		packets, err := parseCWInt64(v)
		if err != nil {
			return parsedFlowRow{}, fmt.Errorf("invalid packets %q: %w", v, err)
		}
		if packets < 0 {
			return parsedFlowRow{}, fmt.Errorf("packets %d must be >= 0", packets)
		}
		row.packets = packets
	}

	if v, ok := get("bytes"); ok {
		byteCount, err := parseCWInt64(v)
		if err != nil {
			return parsedFlowRow{}, fmt.Errorf("invalid bytes %q: %w", v, err)
		}
		if byteCount < 0 {
			return parsedFlowRow{}, fmt.Errorf("bytes %d must be >= 0", byteCount)
		}
		row.bytes = byteCount
	}

	if v, ok := get("start"); ok && v != "" && v != "-" {
		ts, err := parseCWInt64(v)
		if err != nil {
			return parsedFlowRow{}, fmt.Errorf("invalid start timestamp %q: %w", v, err)
		}
		row.startUnix = ts
		row.hasStart = true
	}

	if v, ok := get("end"); ok && v != "" && v != "-" {
		ts, err := parseCWInt64(v)
		if err != nil {
			return parsedFlowRow{}, fmt.Errorf("invalid end timestamp %q: %w", v, err)
		}
		row.endUnix = ts
		row.hasEnd = true
	}

	if v, ok := get("flow-direction"); ok {
		row.flowDirection = v
		row.hasDirection = true
	}

	if v, ok := get("tcp-flags"); ok && v != "" && v != "-" {
		if flags, err := parseCWInt64(v); err == nil {
			row.tcpFlags = flags
			row.hasTCPFlags = true
		}
	}

	return row, nil
}

func extractParquetFlowRow(raw parquet.Row, colNames map[int]string) (parsedFlowRow, error) {
	vals := make(map[string]parquet.Value, len(raw))
	for _, v := range raw {
		if v.IsNull() {
			continue
		}
		name, ok := colNames[v.Column()]
		if !ok {
			continue
		}
		vals[name] = v
	}

	var row parsedFlowRow
	if v, ok := vals["log-status"]; ok {
		row.logStatus = strings.ToUpper(strings.TrimSpace(parquetValueString(v)))
	}
	if v, ok := vals["action"]; ok {
		row.action = strings.ToUpper(strings.TrimSpace(parquetValueString(v)))
	}
	if row.logStatus == "NODATA" || row.logStatus == "SKIPDATA" || (row.action != "ACCEPT" && row.action != "REJECT") {
		return row, nil
	}

	if v, ok := vals["interface-id"]; ok {
		if s := strings.TrimSpace(parquetValueString(v)); s != "-" {
			row.interfaceID = s
		}
	}
	if v, ok := vals["srcaddr"]; ok {
		if s := strings.TrimSpace(parquetValueString(v)); s != "-" {
			row.srcAddr = s
		}
	}
	if v, ok := vals["dstaddr"]; ok {
		if s := strings.TrimSpace(parquetValueString(v)); s != "-" {
			row.dstAddr = s
		}
	}
	if v, ok := vals["protocol"]; ok {
		if s := strings.TrimSpace(parquetValueString(v)); s != "-" {
			row.protocol = s
		}
	}

	if v, ok := vals["dstport"]; ok {
		port, present, err := parquetValueInt64(v)
		if err != nil {
			return parsedFlowRow{}, fmt.Errorf("invalid dstport: %w", err)
		}
		if present {
			if port < 0 || port > maxValidPort {
				return parsedFlowRow{}, fmt.Errorf("dstport %d out of range 0..%d", port, maxValidPort)
			}
			row.dstPort = int(port)
		}
	}

	if v, ok := vals["packets"]; ok {
		packets, present, err := parquetValueInt64(v)
		if err != nil {
			return parsedFlowRow{}, fmt.Errorf("invalid packets: %w", err)
		}
		if present {
			if packets < 0 {
				return parsedFlowRow{}, fmt.Errorf("packets %d must be >= 0", packets)
			}
			row.packets = packets
		}
	}

	if v, ok := vals["bytes"]; ok {
		byteCount, present, err := parquetValueInt64(v)
		if err != nil {
			return parsedFlowRow{}, fmt.Errorf("invalid bytes: %w", err)
		}
		if present {
			if byteCount < 0 {
				return parsedFlowRow{}, fmt.Errorf("bytes %d must be >= 0", byteCount)
			}
			row.bytes = byteCount
		}
	}

	if v, ok := vals["start"]; ok {
		ts, present, err := parquetValueInt64(v)
		if err != nil {
			return parsedFlowRow{}, fmt.Errorf("invalid start timestamp: %w", err)
		}
		if present {
			row.startUnix = ts
			row.hasStart = true
		}
	}

	if v, ok := vals["end"]; ok {
		ts, present, err := parquetValueInt64(v)
		if err != nil {
			return parsedFlowRow{}, fmt.Errorf("invalid end timestamp: %w", err)
		}
		if present {
			row.endUnix = ts
			row.hasEnd = true
		}
	}

	if v, ok := vals["flow-direction"]; ok {
		row.flowDirection = strings.TrimSpace(parquetValueString(v))
		row.hasDirection = true
	}

	if v, ok := vals["tcp-flags"]; ok {
		if flags, present, err := parquetValueInt64(v); err == nil && present {
			row.tcpFlags = flags
			row.hasTCPFlags = true
		}
	}

	return row, nil
}

func parquetValueString(v parquet.Value) string {
	switch v.Kind() {
	case parquet.ByteArray, parquet.FixedLenByteArray:
		return string(v.ByteArray())
	case parquet.Int32:
		return strconv.FormatInt(int64(v.Int32()), 10)
	case parquet.Int64:
		return strconv.FormatInt(v.Int64(), 10)
	case parquet.Float:
		return strconv.FormatFloat(float64(v.Float()), 'f', -1, 32)
	case parquet.Double:
		return strconv.FormatFloat(v.Double(), 'f', -1, 64)
	case parquet.Boolean:
		return strconv.FormatBool(v.Boolean())
	default:
		return v.String()
	}
}

func parquetValueInt64(v parquet.Value) (int64, bool, error) {
	switch v.Kind() {
	case parquet.Int32:
		return int64(v.Int32()), true, nil
	case parquet.Int64:
		return v.Int64(), true, nil
	case parquet.ByteArray, parquet.FixedLenByteArray:
		s := strings.TrimSpace(string(v.ByteArray()))
		if s == "" || s == "-" {
			return 0, false, nil
		}
		n, err := parseCWInt64(s)
		return n, true, err
	case parquet.Float:
		s := strconv.FormatFloat(float64(v.Float()), 'f', -1, 32)
		n, err := parseCWInt64(s)
		return n, true, err
	case parquet.Double:
		s := strconv.FormatFloat(v.Double(), 'f', -1, 64)
		n, err := parseCWInt64(s)
		return n, true, err
	default:
		s := strings.TrimSpace(v.String())
		if s == "" || s == "-" {
			return 0, false, nil
		}
		n, err := parseCWInt64(s)
		return n, true, err
	}
}

type tcpSynState int8

const (
	tcpSynUnset tcpSynState = 0
	tcpSynFalse tcpSynState = 1
	tcpSynTrue  tcpSynState = 2
)

type flowAggKey struct {
	interfaceID string
	srcAddr     string
	dstAddr     string
	dstPort     int
	protocol    string
	action      string
	direction   string
	tcpSyn      tcpSynState
}

type flowAggCounts struct {
	packets     int64
	bytes       int64
	srcIsPublic bool
	srcCIDR     string
}

type flowAggregator struct {
	winStartUnix int64
	winEndUnix   int64
	eniSet       map[string]struct{}
	entries      map[flowAggKey]*flowAggCounts
}

func newFlowAggregator(winStartUnix, winEndUnix int64, eniSet map[string]struct{}) *flowAggregator {
	return &flowAggregator{
		winStartUnix: winStartUnix,
		winEndUnix:   winEndUnix,
		eniSet:       eniSet,
		entries:      make(map[flowAggKey]*flowAggCounts),
	}
}

func (a *flowAggregator) add(row parsedFlowRow) error {
	if row.logStatus == "NODATA" || row.logStatus == "SKIPDATA" {
		return nil
	}
	if row.action != "ACCEPT" && row.action != "REJECT" {
		return nil
	}
	if len(a.eniSet) > 0 {
		if _, ok := a.eniSet[row.interfaceID]; !ok {
			return nil
		}
	}

	// Skip rows whose interval falls strictly outside [winStartUnix, winEndUnix].
	switch {
	case row.hasStart && row.hasEnd:
		if row.endUnix < a.winStartUnix || row.startUnix > a.winEndUnix {
			return nil
		}
	case row.hasStart:
		if row.startUnix < a.winStartUnix || row.startUnix > a.winEndUnix {
			return nil
		}
	case row.hasEnd:
		if row.endUnix < a.winStartUnix || row.endUnix > a.winEndUnix {
			return nil
		}
	}

	direction := "unknown"
	if row.hasDirection {
		switch strings.ToLower(strings.TrimSpace(row.flowDirection)) {
		case "ingress":
			direction = "ingress"
		case "egress":
			direction = "egress"
		}
	}

	synState := tcpSynUnset
	if row.hasTCPFlags {
		if (row.tcpFlags&tcpFlagSYN) != 0 && (row.tcpFlags&tcpFlagACK) == 0 {
			synState = tcpSynTrue
		} else {
			synState = tcpSynFalse
		}
	}

	canonicalSrc := row.srcAddr
	var srcCIDR string
	if addr, err := netip.ParseAddr(row.srcAddr); err == nil {
		addr = addr.Unmap()
		canonicalSrc = addr.String()
		srcCIDR = netip.PrefixFrom(addr, addr.BitLen()).String()
	}

	key := flowAggKey{
		interfaceID: row.interfaceID,
		srcAddr:     canonicalSrc,
		dstAddr:     row.dstAddr,
		dstPort:     row.dstPort,
		protocol:    model.NormalizeProtocol(row.protocol),
		action:      row.action,
		direction:   direction,
		tcpSyn:      synState,
	}

	existing, ok := a.entries[key]
	if !ok {
		a.entries[key] = &flowAggCounts{
			packets:     row.packets,
			bytes:       row.bytes,
			srcIsPublic: model.IsPublicIP(canonicalSrc),
			srcCIDR:     srcCIDR,
		}
		return nil
	}

	if existing.packets > math.MaxInt64-row.packets {
		return fmt.Errorf("packet count overflow while aggregating flow observations")
	}
	if existing.bytes > math.MaxInt64-row.bytes {
		return fmt.Errorf("byte count overflow while aggregating flow observations")
	}
	existing.packets += row.packets
	existing.bytes += row.bytes
	return nil
}

func (a *flowAggregator) observations() []model.FlowObservation {
	keys := make([]flowAggKey, 0, len(a.entries))
	for k := range a.entries {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, compareFlowAggKeys)

	out := make([]model.FlowObservation, 0, len(keys))
	for _, k := range keys {
		counts := a.entries[k]
		var tcpSynOnly *bool
		switch k.tcpSyn {
		case tcpSynFalse:
			v := false
			tcpSynOnly = &v
		case tcpSynTrue:
			v := true
			tcpSynOnly = &v
		}
		var cidrs []string
		if counts.srcCIDR != "" {
			cidrs = []string{counts.srcCIDR}
		}
		out = append(out, model.FlowObservation{
			InterfaceID:      k.interfaceID,
			DstAddr:          k.dstAddr,
			DstPort:          k.dstPort,
			Protocol:         k.protocol,
			Direction:        k.direction,
			TCPSynOnly:       tcpSynOnly,
			SrcIsPublic:      counts.srcIsPublic,
			ObservedSrcCIDRs: cidrs,
			Action:           k.action,
			PacketCount:      counts.packets,
			ByteCount:        counts.bytes,
		})
	}
	return out
}

func compareFlowAggKeys(a, b flowAggKey) int {
	if c := strings.Compare(a.interfaceID, b.interfaceID); c != 0 {
		return c
	}
	if c := strings.Compare(a.dstAddr, b.dstAddr); c != 0 {
		return c
	}
	if a.dstPort != b.dstPort {
		if a.dstPort < b.dstPort {
			return -1
		}
		return 1
	}
	if c := strings.Compare(a.protocol, b.protocol); c != 0 {
		return c
	}
	if c := strings.Compare(a.action, b.action); c != 0 {
		return c
	}
	if c := strings.Compare(a.direction, b.direction); c != 0 {
		return c
	}
	if c := strings.Compare(a.srcAddr, b.srcAddr); c != 0 {
		return c
	}
	if a.tcpSyn != b.tcpSyn {
		if a.tcpSyn < b.tcpSyn {
			return -1
		}
		return 1
	}
	return 0
}
