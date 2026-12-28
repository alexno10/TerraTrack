package integration_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"go/parser"
	"go/token"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/athena"
	athenatypes "github.com/aws/aws-sdk-go-v2/service/athena/types"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs"
	cwtypes "github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs/types"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/aws-sdk-go-v2/service/rds"
	rdstypes "github.com/aws/aws-sdk-go-v2/service/rds/types"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/smithy-go"
	"github.com/parquet-go/parquet-go"

	"github.com/alexno10/TerraTrack/internal/cli"
	"github.com/alexno10/TerraTrack/internal/ingest/aws"
	"github.com/alexno10/TerraTrack/internal/model"
)

func repoRoot(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	return filepath.Clean(filepath.Join(wd, "..", ".."))
}

func fixturePath(t *testing.T, parts ...string) string {
	t.Helper()
	all := append([]string{repoRoot(t), "testdata", "fixtures"}, parts...)
	return filepath.Join(all...)
}

type runResult struct {
	stdout string
	stderr string
	code   int
	err    error
}

func runCLI(t *testing.T, factory func(ctx context.Context, region, profile string) (*aws.Clients, error), args ...string) runResult {
	t.Helper()
	var stdout, stderr bytes.Buffer
	cmd := cli.NewRootCmd(cli.Deps{
		Out:           &stdout,
		Err:           &stderr,
		NewAWSClients: factory,
		Version:       "0.1.0",
	})
	cmd.SetArgs(args)
	err := cmd.Execute()
	return runResult{
		stdout: stdout.String(),
		stderr: stderr.String(),
		code:   cli.ExitCode(err),
		err:    err,
	}
}

func decodeReport(t *testing.T, raw string) model.Report {
	t.Helper()
	var rep model.Report
	if err := json.Unmarshal([]byte(raw), &rep); err != nil {
		t.Fatalf("stdout is not valid JSON report: %v\nstdout:\n%s", err, raw)
	}
	return rep
}

func findFindings(rep model.Report, id string) []model.Finding {
	var out []model.Finding
	for _, f := range rep.Findings {
		if f.ID == id {
			out = append(out, f)
		}
	}
	return out
}

func findCheck(rep model.Report, id string) (model.CheckResult, bool) {
	for _, c := range rep.Checks {
		if c.ID == id {
			return c, true
		}
	}
	return model.CheckResult{}, false
}

func TestScanZeroNetworkGuarantee(t *testing.T) {
	root := repoRoot(t)
	checkNoAWSImports(t, filepath.Join(root, "internal", "cli", "scan.go"))
	for _, pkgDir := range []string{"report", "config", "graph", "rules"} {
		files, err := filepath.Glob(filepath.Join(root, "internal", pkgDir, "*.go"))
		if err != nil || len(files) == 0 {
			t.Fatalf("glob internal/%s files: %v (count=%d)", pkgDir, err, len(files))
		}
		for _, f := range files {
			checkNoAWSImports(t, f)
		}
	}

	panicFactory := func(ctx context.Context, region, profile string) (*aws.Clients, error) {
		panic("NewAWSClients must never be called during scan")
	}
	res := runCLI(t, panicFactory, "scan", fixturePath(t, "fresh-plan-unknowns", "plan.json"), "-o", "json", "--no-timestamp")
	if res.code != model.ExitPolicyFailed {
		t.Fatalf("expected exit %d, got %d (err=%v, stderr=%q)", model.ExitPolicyFailed, res.code, res.err, res.stderr)
	}
	if strings.TrimSpace(res.stderr) != "" {
		t.Fatalf("expected empty stderr on clean scan, got %q", res.stderr)
	}
	rep := decodeReport(t, res.stdout)
	if rep.SchemaVersion != "v1" || rep.Mode != "scan" {
		t.Fatalf("unexpected report header: schema=%q mode=%q", rep.SchemaVersion, rep.Mode)
	}
	hits := findFindings(rep, "TT-NET-001")
	if len(hits) == 0 {
		t.Fatalf("expected TT-NET-001 finding, got %+v", rep.Findings)
	}
	if hits[0].VerificationStatus != model.VerificationInferred {
		t.Fatalf("expected inferred verification status, got %q", hits[0].VerificationStatus)
	}
}

func checkNoAWSImports(t *testing.T, path string) {
	t.Helper()
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
	if err != nil {
		t.Fatalf("parse imports of %s: %v", path, err)
	}
	for _, imp := range file.Imports {
		p := strings.Trim(imp.Path.Value, `"`)
		if strings.Contains(p, "internal/ingest/aws") || strings.Contains(p, "github.com/aws/") {
			t.Errorf("%s must not import AWS package %q", path, p)
		}
	}
}

func TestAllEightRulesEndToEnd(t *testing.T) {
	t.Run("exposed-rds", func(t *testing.T) {
		res := runCLI(t, panicFactory,
			"compare", fixturePath(t, "exposed-rds", "plan.json"),
			"--state", fixturePath(t, "exposed-rds", "terraform.tfstate"),
			"--runtime-evidence", fixturePath(t, "exposed-rds", "runtime-evidence.json"),
			"-o", "json", "--no-timestamp",
		)
		if res.code != model.ExitPolicyFailed {
			t.Fatalf("expected exit 1, got %d (err=%v, stderr=%q)", res.code, res.err, res.stderr)
		}
		rep := decodeReport(t, res.stdout)
		hits := findFindings(rep, "TT-NET-003")
		if len(hits) != 1 {
			t.Fatalf("expected 1 TT-NET-003, got %+v", rep.Findings)
		}
		if hits[0].Severity != model.SeverityCritical || hits[0].VerificationStatus != model.VerificationConfirmed {
			t.Fatalf("unexpected TT-NET-003: %+v", hits[0])
		}
		if !slices.Contains(hits[0].Supersedes, "TT-NET-001") {
			t.Fatalf("expected TT-NET-003 to supersede TT-NET-001, got %v", hits[0].Supersedes)
		}
		if len(findFindings(rep, "TT-NET-001")) != 0 {
			t.Fatalf("expected TT-NET-001 to be suppressed by TT-NET-003")
		}
	})

	t.Run("fresh-plan-unknowns", func(t *testing.T) {
		res := runCLI(t, panicFactory,
			"scan", fixturePath(t, "fresh-plan-unknowns", "plan.json"),
			"-o", "json", "--no-timestamp",
		)
		if res.code != model.ExitPolicyFailed {
			t.Fatalf("expected exit 1, got %d (err=%v)", res.code, res.err)
		}
		rep := decodeReport(t, res.stdout)
		if len(findFindings(rep, "TT-NET-001")) != 1 {
			t.Fatalf("expected 1 TT-NET-001, got %+v", rep.Findings)
		}
	})

	t.Run("mitigated-sg", func(t *testing.T) {
		res := runCLI(t, panicFactory,
			"scan", fixturePath(t, "mitigated-sg", "plan.json"),
			"-o", "json", "--no-timestamp",
		)
		if res.code != model.ExitClean {
			t.Fatalf("expected exit 0 under default --fail-on medium, got %d (err=%v)", res.code, res.err)
		}
		rep := decodeReport(t, res.stdout)
		hits := findFindings(rep, "TT-NET-002")
		if len(hits) != 1 || hits[0].Severity != model.SeverityLow {
			t.Fatalf("expected 1 LOW TT-NET-002, got %+v", rep.Findings)
		}
		if len(findFindings(rep, "TT-NET-001")) != 0 {
			t.Fatalf("unexpected TT-NET-001: %+v", rep.Findings)
		}
	})

	t.Run("unused-permissive-sg", func(t *testing.T) {
		res := runCLI(t, panicFactory,
			"compare", fixturePath(t, "unused-permissive-sg", "plan.json"),
			"--state", fixturePath(t, "unused-permissive-sg", "terraform.tfstate"),
			"--runtime-evidence", fixturePath(t, "unused-permissive-sg", "runtime-evidence.json"),
			"-o", "json", "--no-timestamp",
		)
		if res.code != model.ExitPolicyFailed {
			t.Fatalf("expected exit 1, got %d (err=%v, stderr=%q)", res.code, res.err, res.stderr)
		}
		rep := decodeReport(t, res.stdout)
		hits := findFindings(rep, "TT-NET-004")
		if len(hits) != 1 || hits[0].Severity != model.SeverityMedium || hits[0].VerificationStatus != model.VerificationConfirmed {
			t.Fatalf("expected 1 MEDIUM confirmed TT-NET-004, got %+v", rep.Findings)
		}
	})

	t.Run("unapplied-fix", func(t *testing.T) {
		res := runCLI(t, panicFactory,
			"compare", fixturePath(t, "unapplied-fix", "plan.json"),
			"--state", fixturePath(t, "unapplied-fix", "terraform.tfstate"),
			"-o", "json", "--no-timestamp",
		)
		if res.code != model.ExitPolicyFailed {
			t.Fatalf("expected exit 1, got %d (err=%v, stderr=%q)", res.code, res.err, res.stderr)
		}
		rep := decodeReport(t, res.stdout)
		hits := findFindings(rep, "TT-DRIFT-001")
		if len(hits) != 1 || hits[0].Severity != model.SeverityHigh || hits[0].VerificationStatus != model.VerificationInferred {
			t.Fatalf("expected 1 HIGH inferred TT-DRIFT-001, got %+v", rep.Findings)
		}
	})

	t.Run("clickops-shadow", func(t *testing.T) {
		mock := loadMockLive(t, fixturePath(t, "clickops-shadow", "live.json"))
		res := runCLI(t, mock.factory(),
			"compare", fixturePath(t, "clickops-shadow", "plan.json"),
			"--state", fixturePath(t, "clickops-shadow", "terraform.tfstate"),
			"--live",
			"--runtime-evidence", fixturePath(t, "clickops-shadow", "runtime-evidence.json"),
			"-o", "json", "--no-timestamp",
		)
		if res.code != model.ExitPolicyFailed {
			t.Fatalf("expected exit 1, got %d (err=%v, stderr=%q)", res.code, res.err, res.stderr)
		}
		if !slices.Equal(mock.ec2.lastVPCFilter, []string{"vpc-shadow01"}) {
			t.Fatalf("expected compare --live to scope VPC filter to [vpc-shadow01], got %v", mock.ec2.lastVPCFilter)
		}
		rep := decodeReport(t, res.stdout)
		hits := findFindings(rep, "TT-DRIFT-002")
		if len(hits) != 1 || hits[0].Severity != model.SeverityCritical || hits[0].VerificationStatus != model.VerificationConfirmed {
			t.Fatalf("expected 1 CRITICAL confirmed TT-DRIFT-002, got %+v", rep.Findings)
		}
	})

	t.Run("unmanaged-exposure", func(t *testing.T) {
		mock := loadMockLive(t, fixturePath(t, "unmanaged-exposure", "live.json"))
		res := runCLI(t, mock.factory(),
			"compare", fixturePath(t, "unmanaged-exposure", "plan.json"),
			"--state", fixturePath(t, "unmanaged-exposure", "terraform.tfstate"),
			"--live",
			"-o", "json", "--no-timestamp",
		)
		if res.code != model.ExitPolicyFailed {
			t.Fatalf("expected exit 1, got %d (err=%v, stderr=%q)", res.code, res.err, res.stderr)
		}
		rep := decodeReport(t, res.stdout)
		hits := findFindings(rep, "TT-DRIFT-003")
		if len(hits) != 1 || hits[0].Severity != model.SeverityHigh || hits[0].VerificationStatus != model.VerificationConfirmed {
			t.Fatalf("expected 1 HIGH confirmed TT-DRIFT-003, got %+v", rep.Findings)
		}
	})

	t.Run("missing-flow-logs", func(t *testing.T) {
		mock := loadMockLive(t, fixturePath(t, "missing-flow-logs", "live.json"))
		res := runCLI(t, mock.factory(),
			"compare", fixturePath(t, "missing-flow-logs", "plan.json"),
			"--state", fixturePath(t, "missing-flow-logs", "terraform.tfstate"),
			"--live",
			"--runtime-evidence", fixturePath(t, "missing-flow-logs", "runtime-evidence.json"),
			"-o", "json", "--no-timestamp",
		)
		if res.code != model.ExitPolicyFailed {
			t.Fatalf("expected exit 1, got %d (err=%v, stderr=%q)", res.code, res.err, res.stderr)
		}
		rep := decodeReport(t, res.stdout)
		obsHits := findFindings(rep, "TT-OBS-001")
		if len(obsHits) != 1 || obsHits[0].Severity != model.SeverityMedium || obsHits[0].VerificationStatus != model.VerificationConfirmed {
			t.Fatalf("expected 1 MEDIUM confirmed TT-OBS-001, got %+v", rep.Findings)
		}
		net003Hits := findFindings(rep, "TT-NET-003")
		if len(net003Hits) == 0 || net003Hits[0].VerificationStatus != model.VerificationNotVerified {
			t.Fatalf("expected TT-NET-003 not_verified, got %+v", net003Hits)
		}
	})

	t.Run("ambiguous-rds-eni", func(t *testing.T) {
		mock := loadMockLive(t, fixturePath(t, "ambiguous-rds-eni", "live.json"))
		res := runCLI(t, mock.factory(),
			"analyze", "--live",
			"--runtime-evidence", fixturePath(t, "ambiguous-rds-eni", "runtime-evidence.json"),
			"-o", "json", "--no-timestamp",
		)
		if res.code != model.ExitPolicyFailed {
			t.Fatalf("expected exit 1, got %d (err=%v, stderr=%q)", res.code, res.err, res.stderr)
		}
		if len(mock.ec2.lastVPCFilter) != 0 {
			t.Fatalf("expected analyze --live without --vpc-id to run unscoped, got %v", mock.ec2.lastVPCFilter)
		}
		rep := decodeReport(t, res.stdout)
		net003Hits := findFindings(rep, "TT-NET-003")
		if len(net003Hits) != 2 {
			t.Fatalf("expected 2 TT-NET-003 findings (one per ambiguous RDS), got %+v", net003Hits)
		}
		for _, f := range net003Hits {
			if f.VerificationStatus != model.VerificationNotVerified {
				t.Fatalf("expected not_verified for ambiguous RDS %s, got %q", f.Resource.CloudID, f.VerificationStatus)
			}
		}
	})
}

func TestExitCodeMatrix(t *testing.T) {
	t.Run("exit_0_below_fail_on", func(t *testing.T) {
		res := runCLI(t, panicFactory,
			"scan", fixturePath(t, "mitigated-sg", "plan.json"),
			"--fail-on", "medium", "-o", "json", "--no-timestamp",
		)
		if res.code != model.ExitClean {
			t.Fatalf("expected exit 0, got %d", res.code)
		}
	})

	t.Run("exit_1_findings_at_threshold", func(t *testing.T) {
		res := runCLI(t, panicFactory,
			"scan", fixturePath(t, "mitigated-sg", "plan.json"),
			"--fail-on", "low", "-o", "json", "--no-timestamp",
		)
		if res.code != model.ExitPolicyFailed {
			t.Fatalf("expected exit 1, got %d", res.code)
		}
	})

	t.Run("exit_2_scan_live_rejected", func(t *testing.T) {
		res := runCLI(t, panicFactory, "scan", fixturePath(t, "mitigated-sg", "plan.json"), "--live")
		if res.code != model.ExitInvalidInput {
			t.Fatalf("expected exit 2, got %d (err=%v)", res.code, res.err)
		}
	})

	t.Run("exit_2_analyze_without_live", func(t *testing.T) {
		res := runCLI(t, panicFactory, "analyze")
		if res.code != model.ExitInvalidInput {
			t.Fatalf("expected exit 2, got %d (err=%v)", res.code, res.err)
		}
	})

	t.Run("exit_2_invalid_fail_on_and_output", func(t *testing.T) {
		if res := runCLI(t, panicFactory, "scan", fixturePath(t, "mitigated-sg", "plan.json"), "--fail-on", "bogus"); res.code != model.ExitInvalidInput {
			t.Fatalf("invalid fail-on: expected 2, got %d", res.code)
		}
		if res := runCLI(t, panicFactory, "scan", fixturePath(t, "mitigated-sg", "plan.json"), "-o", "yaml"); res.code != model.ExitInvalidInput {
			t.Fatalf("invalid output: expected 2, got %d", res.code)
		}
	})

	t.Run("exit_2_mutually_exclusive_runtime_flags", func(t *testing.T) {
		res := runCLI(t, panicFactory,
			"compare", fixturePath(t, "exposed-rds", "plan.json"),
			"--live",
			"--runtime-evidence", fixturePath(t, "exposed-rds", "runtime-evidence.json"),
			"--runtime-cw-log-group", "/aws/vpc/flow-logs",
		)
		if res.code != model.ExitInvalidInput {
			t.Fatalf("expected exit 2, got %d (err=%v)", res.code, res.err)
		}
	})

	t.Run("exit_2_cw_log_group_without_live", func(t *testing.T) {
		res := runCLI(t, panicFactory,
			"compare", fixturePath(t, "exposed-rds", "plan.json"),
			"--runtime-cw-log-group", "/aws/vpc/flow-logs",
		)
		if res.code != model.ExitInvalidInput {
			t.Fatalf("expected exit 2, got %d (err=%v)", res.code, res.err)
		}
	})

	t.Run("exit_2_zero_runtime_duration", func(t *testing.T) {
		for _, flag := range []string{"--runtime-window", "--runtime-min-window", "--runtime-cw-timeout"} {
			res := runCLI(t, panicFactory,
				"compare", fixturePath(t, "exposed-rds", "plan.json"),
				flag, "0d",
			)
			if res.code != model.ExitInvalidInput {
				t.Fatalf("%s 0d: expected exit 2, got %d (err=%v)", flag, res.code, res.err)
			}
		}
	})

	t.Run("exit_2_missing_runtime_evidence_file", func(t *testing.T) {
		res := runCLI(t, panicFactory,
			"compare", fixturePath(t, "exposed-rds", "plan.json"),
			"--runtime-evidence", filepath.Join(t.TempDir(), "does-not-exist.json"),
		)
		if res.code != model.ExitInvalidInput {
			t.Fatalf("expected exit 2 for missing runtime file IOError, got %d (err=%v)", res.code, res.err)
		}
	})

	t.Run("exit_2_corrupt_plan", func(t *testing.T) {
		corrupt := filepath.Join(t.TempDir(), "bad.json")
		if err := os.WriteFile(corrupt, []byte("{not json"), 0o600); err != nil {
			t.Fatal(err)
		}
		res := runCLI(t, panicFactory, "scan", corrupt)
		if res.code != model.ExitInvalidInput {
			t.Fatalf("expected exit 2, got %d (err=%v)", res.code, res.err)
		}
	})

	t.Run("exit_2_account_region_mismatch", func(t *testing.T) {
		mock := loadMockLive(t, fixturePath(t, "clickops-shadow", "live.json"))
		mock.sts.accountID = "999999999999"
		res := runCLI(t, mock.factory(),
			"compare", fixturePath(t, "clickops-shadow", "plan.json"),
			"--state", fixturePath(t, "clickops-shadow", "terraform.tfstate"),
			"--live",
			"-o", "json", "--no-timestamp",
		)
		if res.code != model.ExitInvalidInput {
			t.Fatalf("expected exit 2 on account mismatch, got %d (err=%v)", res.code, res.err)
		}
	})

	t.Run("exit_3_aws_init_error", func(t *testing.T) {
		failFactory := func(ctx context.Context, region, profile string) (*aws.Clients, error) {
			return nil, errors.New("no credentials found")
		}
		res := runCLI(t, failFactory, "analyze", "--live")
		if res.code != model.ExitOperationalError {
			t.Fatalf("expected exit 3, got %d (err=%v)", res.code, res.err)
		}
	})

	t.Run("exit_4_partial_access_denied_overrides_fail_on_none", func(t *testing.T) {
		mock := loadMockLive(t, fixturePath(t, "clickops-shadow", "live.json"))
		mock.ec2.denyFlowLogs = true
		res := runCLI(t, mock.factory(),
			"compare", fixturePath(t, "clickops-shadow", "plan.json"),
			"--state", fixturePath(t, "clickops-shadow", "terraform.tfstate"),
			"--live",
			"--fail-on", "none",
			"-o", "json", "--no-timestamp",
		)
		if res.code != model.ExitAssuranceIncomplete {
			t.Fatalf("expected exit 4 even with --fail-on none, got %d (err=%v, stderr=%q)", res.code, res.err, res.stderr)
		}
		if !strings.Contains(res.stderr, "DescribeFlowLogs") {
			t.Fatalf("expected stderr warning mentioning DescribeFlowLogs, got %q", res.stderr)
		}
		rep := decodeReport(t, res.stdout)
		chk, ok := findCheck(rep, "TT-OBS-001")
		if !ok || chk.Status != model.CheckFailed {
			t.Fatalf("expected TT-OBS-001 failed, got %+v", chk)
		}
	})

	t.Run("exit_4_malformed_runtime_evidence", func(t *testing.T) {
		bad := filepath.Join(t.TempDir(), "bad-runtime.json")
		if err := os.WriteFile(bad, []byte(`{"schema_version":"v99"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		res := runCLI(t, panicFactory,
			"compare", fixturePath(t, "exposed-rds", "plan.json"),
			"--runtime-evidence", bad,
			"--fail-on", "none",
			"-o", "json", "--no-timestamp",
		)
		if res.code != model.ExitAssuranceIncomplete {
			t.Fatalf("expected exit 4 for schema-invalid runtime evidence, got %d (err=%v, stderr=%q)", res.code, res.err, res.stderr)
		}
		if strings.TrimSpace(res.stderr) == "" {
			t.Fatalf("expected stderr diagnostic for malformed runtime evidence")
		}
		rep := decodeReport(t, res.stdout)
		chk, ok := findCheck(rep, "TT-NET-003")
		if !ok || chk.Status != model.CheckFailed {
			t.Fatalf("expected TT-NET-003 failed, got %+v", chk)
		}
	})

	t.Run("exit_4_cw_query_error_and_v2_safe_query", func(t *testing.T) {
		mock := loadMockLive(t, fixturePath(t, "unmanaged-exposure", "live.json"))
		mock.cw.startErr = errors.New("throttled")
		res := runCLI(t, mock.factory(),
			"analyze", "--live",
			"--runtime-cw-log-group", "/aws/vpc/v2-logs",
			"--fail-on", "none",
			"-o", "json", "--no-timestamp",
		)
		if res.code != model.ExitAssuranceIncomplete {
			t.Fatalf("expected exit 4 on CloudWatch query error, got %d (err=%v, stderr=%q)", res.code, res.err, res.stderr)
		}
		if strings.Contains(mock.cw.lastQuery, "flowDirection") || strings.Contains(mock.cw.lastQuery, "tcpFlags") {
			t.Fatalf("expected v2-safe query without v5 fields, got %q", mock.cw.lastQuery)
		}
		if !strings.Contains(mock.cw.lastQuery, "eni-drift03") {
			t.Fatalf("expected query scoped to eni-drift03, got %q", mock.cw.lastQuery)
		}
		rep := decodeReport(t, res.stdout)
		if chk, ok := findCheck(rep, "TT-NET-003"); !ok || chk.Status != model.CheckFailed {
			t.Fatalf("expected TT-NET-003 failed, got %+v", chk)
		}
	})

	t.Run("cw_log_group_v5_happy_path", func(t *testing.T) {
		mock := loadMockLive(t, fixturePath(t, "clickops-shadow", "live.json"))
		mock.cw.results = [][]cwtypes.ResultField{
			{
				{Field: awssdk.String("interfaceId"), Value: awssdk.String("eni-shadow01")},
				{Field: awssdk.String("srcAddr"), Value: awssdk.String("203.0.113.10")},
				{Field: awssdk.String("dstAddr"), Value: awssdk.String("10.60.10.20")},
				{Field: awssdk.String("dstPort"), Value: awssdk.String("22")},
				{Field: awssdk.String("protocol"), Value: awssdk.String("6")},
				{Field: awssdk.String("action"), Value: awssdk.String("ACCEPT")},
				{Field: awssdk.String("flowDirection"), Value: awssdk.String("ingress")},
				{Field: awssdk.String("tcpFlags"), Value: awssdk.String("2")},
				{Field: awssdk.String("packet_count"), Value: awssdk.String("12")},
				{Field: awssdk.String("byte_count"), Value: awssdk.String("2400")},
			},
		}
		res := runCLI(t, mock.factory(),
			"compare", fixturePath(t, "clickops-shadow", "plan.json"),
			"--state", fixturePath(t, "clickops-shadow", "terraform.tfstate"),
			"--live",
			"--runtime-cw-log-group", "/aws/vpc/v5-logs",
			"--runtime-window", "14d",
			"-o", "json", "--no-timestamp",
		)
		if res.code != model.ExitPolicyFailed {
			t.Fatalf("expected exit 1, got %d (err=%v, stderr=%q)", res.code, res.err, res.stderr)
		}
		if !strings.Contains(mock.cw.lastQuery, "flowDirection") || !strings.Contains(mock.cw.lastQuery, "tcpFlags") {
			t.Fatalf("expected v5 query fields, got %q", mock.cw.lastQuery)
		}
		rep := decodeReport(t, res.stdout)
		hits := findFindings(rep, "TT-DRIFT-002")
		if len(hits) != 1 || hits[0].Severity != model.SeverityCritical {
			t.Fatalf("expected CRITICAL TT-DRIFT-002 from CW query, got %+v", rep.Findings)
		}
	})

	t.Run("cw_log_group_skips_unscoped_query_when_no_target_enis", func(t *testing.T) {
		mock := loadMockLive(t, fixturePath(t, "ambiguous-rds-eni", "live.json"))
		res := runCLI(t, mock.factory(),
			"analyze", "--live",
			"--runtime-cw-log-group", "/aws/vpc/v5-logs",
			"-o", "json", "--no-timestamp",
		)
		if mock.cw.startCalled {
			t.Fatalf("expected StartQuery NOT to be called when no unambiguous ENIs exist; query=%q", mock.cw.lastQuery)
		}
		if !strings.Contains(res.stderr, "no unambiguously resolved target ENIs") {
			t.Fatalf("expected stderr warning about skipped CloudWatch query, got %q", res.stderr)
		}
		if res.code != model.ExitPolicyFailed {
			t.Fatalf("expected exit 1, got %d (err=%v, stderr=%q)", res.code, res.err, res.stderr)
		}
		rep := decodeReport(t, res.stdout)
		hits := findFindings(rep, "TT-NET-003")
		if len(hits) != 2 {
			t.Fatalf("expected 2 TT-NET-003 findings, got %+v", hits)
		}
		for _, f := range hits {
			if f.VerificationStatus != model.VerificationNotVerified {
				t.Fatalf("expected not_verified for ambiguous RDS %s, got %q", f.Resource.CloudID, f.VerificationStatus)
			}
		}
	})
}

func TestStdoutStderrIsolationAndGoldenDeterminism(t *testing.T) {
	mock := loadMockLive(t, fixturePath(t, "clickops-shadow", "live.json"))
	mock.ec2.denyFlowLogs = true

	args := []string{
		"compare", fixturePath(t, "clickops-shadow", "plan.json"),
		"--state", fixturePath(t, "clickops-shadow", "terraform.tfstate"),
		"--live", "-o", "json", "--no-timestamp",
	}
	run1 := runCLI(t, mock.factory(), args...)
	run2 := runCLI(t, mock.factory(), args...)

	if run1.code != model.ExitAssuranceIncomplete || run2.code != model.ExitAssuranceIncomplete {
		t.Fatalf("expected exit 4 for both runs, got %d and %d", run1.code, run2.code)
	}
	if run1.stdout != run2.stdout {
		t.Fatalf("expected byte-identical stdout across runs:\n--- run1 ---\n%s\n--- run2 ---\n%s", run1.stdout, run2.stdout)
	}
	rep := decodeReport(t, run1.stdout)
	if rep.SchemaVersion != "v1" {
		t.Fatalf("expected schema_version v1, got %q", rep.SchemaVersion)
	}
	if rep.Timestamp != "" {
		t.Fatalf("expected empty timestamp with --no-timestamp, got %q", rep.Timestamp)
	}
	if strings.TrimSpace(run1.stderr) == "" || !strings.Contains(run1.stderr, "DescribeFlowLogs") {
		t.Fatalf("expected warning strictly on stderr, got %q", run1.stderr)
	}
}

func TestDoctorAndVersionCommands(t *testing.T) {
	t.Run("version", func(t *testing.T) {
		res := runCLI(t, panicFactory, "version")
		if res.code != 0 {
			t.Fatalf("expected exit 0, got %d", res.code)
		}
		if strings.TrimSpace(res.stdout) != "terratrack 0.1.0" {
			t.Fatalf("expected 'terratrack 0.1.0', got %q", res.stdout)
		}
	})

	t.Run("version_default_and_build_metadata", func(t *testing.T) {
		origCommit, origDate := cli.BuildCommit, cli.BuildDate
		t.Cleanup(func() {
			cli.BuildCommit = origCommit
			cli.BuildDate = origDate
		})

		cli.BuildCommit = ""
		cli.BuildDate = ""
		var stdout, stderr bytes.Buffer
		cmd := cli.NewRootCmd(cli.Deps{Out: &stdout, Err: &stderr, NewAWSClients: panicFactory})
		cmd.SetArgs([]string{"version"})
		if err := cmd.Execute(); err != nil {
			t.Fatalf("default version failed: %v", err)
		}
		if got := stdout.String(); got != "terratrack "+cli.DefaultVersion+"\n" {
			t.Fatalf("default version stdout = %q, want %q", got, "terratrack "+cli.DefaultVersion+"\n")
		}
		if cli.DefaultVersion != "0.2.0" {
			t.Fatalf("DefaultVersion = %q, want 0.2.0", cli.DefaultVersion)
		}

		cli.BuildCommit = "abc1234"
		cli.BuildDate = "2026-12-28T00:00:00Z"
		stdout.Reset()
		stderr.Reset()
		cmd = cli.NewRootCmd(cli.Deps{Out: &stdout, Err: &stderr, NewAWSClients: panicFactory})
		cmd.SetArgs([]string{"version"})
		if err := cmd.Execute(); err != nil {
			t.Fatalf("build metadata version failed: %v", err)
		}
		want := "terratrack 0.2.0 (commit=abc1234, built=2026-12-28T00:00:00Z)\n"
		if got := stdout.String(); got != want {
			t.Fatalf("build metadata version stdout = %q, want %q", got, want)
		}
	})

	t.Run("doctor_s3_and_athena_probes", func(t *testing.T) {
		mock := loadMockLive(t, fixturePath(t, "clickops-shadow", "live.json"))
		mock.s3 = &fakeS3{}
		mock.athena = &fakeAthena{}

		res := runCLI(t, mock.factory(),
			"doctor",
			"--runtime-s3-bucket", "s3://flow-logs-bucket/awslogs",
			"--runtime-s3-prefix", "us-east-1",
			"--runtime-athena-database", "flow_logs_db",
			"--runtime-athena-workgroup", "secops",
			"-o", "json",
		)
		if res.code != model.ExitClean {
			t.Fatalf("expected exit 0, got %d (err=%v, stderr=%q)", res.code, res.err, res.stderr)
		}
		var doc model.DoctorResult
		if err := json.Unmarshal([]byte(res.stdout), &doc); err != nil {
			t.Fatalf("decode doctor json: %v\nstdout:\n%s", err, res.stdout)
		}
		if !doc.AllOK {
			t.Fatalf("expected AllOK=true, got %+v", doc)
		}
		if mock.s3.lastBucket != "flow-logs-bucket" || mock.s3.lastPrefix != "awslogs/us-east-1" {
			t.Fatalf("unexpected S3 probe args: bucket=%q prefix=%q", mock.s3.lastBucket, mock.s3.lastPrefix)
		}
		if mock.athena.lastWorkgroup != "secops" {
			t.Fatalf("unexpected Athena workgroup probe: %q", mock.athena.lastWorkgroup)
		}
		foundS3, foundAthena := false, false
		for _, p := range doc.Probes {
			if p.Action == "s3:ListObjectsV2" && p.Status == "ok" {
				foundS3 = true
			}
			if p.Action == "athena:GetWorkGroup" && p.Status == "ok" {
				foundAthena = true
			}
		}
		if !foundS3 || !foundAthena {
			t.Fatalf("expected ok probes for s3:ListObjectsV2 and athena:GetWorkGroup, got %+v", doc.Probes)
		}

		mock.s3.listErr = &smithy.GenericAPIError{Code: "AccessDenied", Message: "Access Denied"}
		resDenied := runCLI(t, mock.factory(),
			"doctor",
			"--runtime-s3-bucket", "flow-logs-bucket",
			"-o", "json",
		)
		if resDenied.code != model.ExitAssuranceIncomplete {
			t.Fatalf("expected exit 4 on S3 AccessDenied in doctor, got %d (err=%v)", resDenied.code, resDenied.err)
		}
	})

	t.Run("doctor_rejects_sarif", func(t *testing.T) {
		mock := loadMockLive(t, fixturePath(t, "clickops-shadow", "live.json"))
		res := runCLI(t, mock.factory(), "doctor", "-o", "sarif")
		if res.code != model.ExitInvalidInput {
			t.Fatalf("expected exit 2 for doctor -o sarif, got %d (err=%v)", res.code, res.err)
		}
	})

	t.Run("doctor_ok", func(t *testing.T) {
		mock := loadMockLive(t, fixturePath(t, "clickops-shadow", "live.json"))
		res := runCLI(t, mock.factory(), "doctor", "-o", "json")
		if res.code != model.ExitClean {
			t.Fatalf("expected exit 0, got %d (err=%v, stderr=%q)", res.code, res.err, res.stderr)
		}
		var doc model.DoctorResult
		if err := json.Unmarshal([]byte(res.stdout), &doc); err != nil {
			t.Fatalf("decode doctor json: %v\nstdout:\n%s", err, res.stdout)
		}
		if !doc.AllOK || doc.AccountID != "123456789012" {
			t.Fatalf("unexpected doctor result: %+v", doc)
		}
	})

	t.Run("doctor_access_denied", func(t *testing.T) {
		mock := loadMockLive(t, fixturePath(t, "clickops-shadow", "live.json"))
		mock.ec2.denyFlowLogs = true
		res := runCLI(t, mock.factory(), "doctor", "-o", "json")
		if res.code != model.ExitAssuranceIncomplete {
			t.Fatalf("expected exit 4 on AccessDenied, got %d (err=%v)", res.code, res.err)
		}
		var doc model.DoctorResult
		if err := json.Unmarshal([]byte(res.stdout), &doc); err != nil {
			t.Fatalf("decode doctor json: %v", err)
		}
		if !doc.HasAccessDenied || doc.AllOK {
			t.Fatalf("expected HasAccessDenied=true AllOK=false, got %+v", doc)
		}
	})

	t.Run("doctor_text_and_operational_error", func(t *testing.T) {
		mock := loadMockLive(t, fixturePath(t, "clickops-shadow", "live.json"))
		res := runCLI(t, mock.factory(), "doctor", "-o", "text", "--no-color")
		if res.code != model.ExitClean || !strings.Contains(res.stdout, "TerraTrack Doctor") {
			t.Fatalf("unexpected doctor text result: code=%d stdout=%q", res.code, res.stdout)
		}
		mock.sts.err = errors.New("network unreachable")
		resErr := runCLI(t, mock.factory(), "doctor")
		if resErr.code != model.ExitOperationalError {
			t.Fatalf("expected exit 3 on non-AccessDenied STS error, got %d (err=%v)", resErr.code, resErr.err)
		}
	})

	t.Run("doctor_mixed_access_denied_and_error_exits_3", func(t *testing.T) {
		mock := loadMockLive(t, fixturePath(t, "clickops-shadow", "live.json"))
		mock.ec2.denyFlowLogs = true
		mock.ec2.vpcErr = errors.New("upstream 503 service unavailable")
		res := runCLI(t, mock.factory(), "doctor", "-o", "json")
		if res.code != model.ExitOperationalError {
			t.Fatalf("expected exit 3 (precedence 3 > 4) on mixed access_denied + error probes, got %d (err=%v)", res.code, res.err)
		}
		var doc model.DoctorResult
		if err := json.Unmarshal([]byte(res.stdout), &doc); err != nil {
			t.Fatalf("decode doctor json: %v\nstdout:\n%s", err, res.stdout)
		}
		if !doc.HasAccessDenied || doc.AllOK {
			t.Fatalf("expected HasAccessDenied=true AllOK=false, got %+v", doc)
		}
		hasErrProbe := false
		for _, p := range doc.Probes {
			if p.Status == "error" {
				hasErrProbe = true
				break
			}
		}
		if !hasErrProbe {
			t.Fatalf("expected at least one error probe, got %+v", doc.Probes)
		}
	})
}

func TestCompareLiveScopesExistingVPCWithoutManagedVPC(t *testing.T) {
	dir := t.TempDir()
	planPath := filepath.Join(dir, "plan.json")
	statePath := filepath.Join(dir, "terraform.tfstate")

	const planJSON = `{
		"format_version": "1.2",
		"planned_values": {
			"root_module": {
				"resources": [
					{
						"address": "aws_subnet.app",
						"mode": "managed",
						"type": "aws_subnet",
						"name": "app",
						"values": {"id": "subnet-data01", "vpc_id": "vpc-data01", "cidr_block": "10.20.1.0/24"}
					},
					{
						"address": "aws_security_group.app",
						"mode": "managed",
						"type": "aws_security_group",
						"name": "app",
						"values": {"id": "sg-data01", "vpc_id": "vpc-data01", "name": "app-sg", "ingress": []}
					},
					{
						"address": "aws_instance.app",
						"mode": "managed",
						"type": "aws_instance",
						"name": "app",
						"values": {"id": "i-data01", "subnet_id": "subnet-data01", "vpc_security_group_ids": ["sg-data01"]}
					}
				]
			}
		}
	}`
	const stateJSON = `{
		"version": 4,
		"resources": [
			{
				"mode": "managed",
				"type": "aws_security_group",
				"name": "app",
				"instances": [{
					"attributes": {
						"id": "sg-data01",
						"vpc_id": "vpc-data01",
						"name": "app-sg",
						"arn": "arn:aws:ec2:us-east-1:123456789012:security-group/sg-data01",
						"ingress": []
					}
				}]
			}
		]
	}`
	if err := os.WriteFile(planPath, []byte(planJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(statePath, []byte(stateJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	mock := &mockLiveHarness{
		region: "us-east-1",
		sts:    &fakeSTS{accountID: "123456789012", arn: "arn:aws:iam::123456789012:user/terratrack-test"},
		ec2: &fakeEC2{
			data: mockLiveFile{
				AccountID:      "123456789012",
				Region:         "us-east-1",
				VPCs:           []mockVPC{{ID: "vpc-data01", CIDR: "10.20.0.0/16"}},
				Subnets:        []mockSubnet{{ID: "subnet-data01", VPCID: "vpc-data01", CIDR: "10.20.1.0/24", AZ: "us-east-1a"}},
				SecurityGroups: []mockSG{{ID: "sg-data01", VPCID: "vpc-data01", Name: "app-sg"}},
				Instances:      []mockInstance{{ID: "i-data01", VPCID: "vpc-data01", SubnetID: "subnet-data01", SGIDs: []string{"sg-data01"}, ENIID: "eni-data01", PrivateIP: "10.20.1.10"}},
				FlowLogs:       []mockFlowLog{{ResourceID: "vpc-data01", Status: "ACTIVE", TrafficType: "ALL", CreatedAt: "2026-11-01T00:00:00Z"}},
			},
		},
		rds: &fakeRDS{},
		cw:  &fakeCWLogs{},
	}

	res := runCLI(t, mock.factory(),
		"compare", planPath,
		"--state", statePath,
		"--live",
		"-o", "json", "--no-timestamp",
	)
	if res.code != model.ExitClean {
		t.Fatalf("expected exit 0, got %d (err=%v, stderr=%q, stdout=%s)", res.code, res.err, res.stderr, res.stdout)
	}
	for _, call := range []string{
		"DescribeVpcs",
		"DescribeSubnets",
		"DescribeRouteTables",
		"DescribeInternetGateways",
		"DescribeSecurityGroups",
		"DescribeInstances",
		"DescribeNetworkInterfaces",
	} {
		if got := mock.ec2.vpcFilterByCall[call]; !slices.Equal(got, []string{"vpc-data01"}) {
			t.Fatalf("%s VPC filter = %v, want [vpc-data01]", call, got)
		}
	}
}

func panicFactory(ctx context.Context, region, profile string) (*aws.Clients, error) {
	panic("unexpected AWS client initialization")
}

type mockLiveFile struct {
	AccountID          string            `json:"account_id"`
	Region             string            `json:"region"`
	VPCs               []mockVPC         `json:"vpcs"`
	Subnets            []mockSubnet      `json:"subnets"`
	IGWs               []mockIGW         `json:"igws"`
	RouteTables        []mockRouteTable  `json:"route_tables"`
	SecurityGroups     []mockSG          `json:"security_groups"`
	SecurityGroupRules []mockSGRule      `json:"security_group_rules"`
	Instances          []mockInstance    `json:"instances"`
	DBSubnetGroups     []mockDBSubnetGrp `json:"db_subnet_groups"`
	DBInstances        []mockDBInstance  `json:"db_instances"`
	ENIs               []mockENI         `json:"enis"`
	FlowLogs           []mockFlowLog     `json:"flow_logs"`
}

type mockVPC struct{ ID, CIDR string }
type mockSubnet struct {
	ID    string `json:"id"`
	VPCID string `json:"vpc_id"`
	CIDR  string `json:"cidr"`
	AZ    string `json:"az"`
}
type mockIGW struct {
	ID    string `json:"id"`
	VPCID string `json:"vpc_id"`
}
type mockRoute struct {
	Dest      string `json:"dest"`
	GatewayID string `json:"gateway_id"`
	State     string `json:"state"`
}
type mockRouteTable struct {
	ID        string      `json:"id"`
	VPCID     string      `json:"vpc_id"`
	SubnetIDs []string    `json:"subnet_ids"`
	Routes    []mockRoute `json:"routes"`
}
type mockSG struct {
	ID    string `json:"id"`
	VPCID string `json:"vpc_id"`
	Name  string `json:"name"`
}
type mockSGRule struct {
	SGID     string `json:"sg_id"`
	Protocol string `json:"protocol"`
	FromPort int32  `json:"from_port"`
	ToPort   int32  `json:"to_port"`
	CIDRIPv4 string `json:"cidr_ipv4"`
}
type mockInstance struct {
	ID        string   `json:"id"`
	VPCID     string   `json:"vpc_id"`
	SubnetID  string   `json:"subnet_id"`
	SGIDs     []string `json:"sg_ids"`
	ENIID     string   `json:"eni_id"`
	PrivateIP string   `json:"private_ip"`
	PublicIP  string   `json:"public_ip"`
}
type mockDBSubnetGrp struct {
	Name      string   `json:"name"`
	VPCID     string   `json:"vpc_id"`
	SubnetIDs []string `json:"subnet_ids"`
}
type mockDBInstance struct {
	ID                 string   `json:"id"`
	VPCID              string   `json:"vpc_id"`
	SubnetGroup        string   `json:"subnet_group"`
	SubnetIDs          []string `json:"subnet_ids"`
	SGIDs              []string `json:"sg_ids"`
	PubliclyAccessible bool     `json:"publicly_accessible"`
	Port               int32    `json:"port"`
}
type mockENI struct {
	ID          string   `json:"id"`
	VPCID       string   `json:"vpc_id"`
	SubnetID    string   `json:"subnet_id"`
	AZ          string   `json:"az"`
	SGIDs       []string `json:"sg_ids"`
	Description string   `json:"description"`
	PrivateIP   string   `json:"private_ip"`
}
type mockFlowLog struct {
	ResourceID  string `json:"resource_id"`
	Status      string `json:"status"`
	TrafficType string `json:"traffic_type"`
	CreatedAt   string `json:"created_at"`
	LogFormat   string `json:"log_format"`
}

type mockLiveHarness struct {
	region string
	sts    *fakeSTS
	ec2    *fakeEC2
	rds    *fakeRDS
	cw     *fakeCWLogs
	s3     *fakeS3
	athena *fakeAthena
}

func loadMockLive(t *testing.T, path string) *mockLiveHarness {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read mock live %s: %v", path, err)
	}
	var f mockLiveFile
	if err := json.Unmarshal(data, &f); err != nil {
		t.Fatalf("decode mock live %s: %v", path, err)
	}
	return &mockLiveHarness{
		region: f.Region,
		sts:    &fakeSTS{accountID: f.AccountID, arn: "arn:aws:iam::" + f.AccountID + ":user/terratrack-test"},
		ec2:    &fakeEC2{data: f},
		rds:    &fakeRDS{data: f},
		cw:     &fakeCWLogs{},
	}
}

func (h *mockLiveHarness) factory() func(ctx context.Context, region, profile string) (*aws.Clients, error) {
	return func(ctx context.Context, region, profile string) (*aws.Clients, error) {
		reg := h.region
		if region != "" {
			reg = region
		}
		clients := &aws.Clients{
			STS:    h.sts,
			EC2:    h.ec2,
			RDS:    h.rds,
			CWLogs: h.cw,
			Region: reg,
		}
		if h.s3 != nil {
			clients.S3 = h.s3
		}
		if h.athena != nil {
			clients.Athena = h.athena
		}
		return clients, nil
	}
}

type fakeSTS struct {
	accountID string
	arn       string
	err       error
}

func (f *fakeSTS) GetCallerIdentity(ctx context.Context, in *sts.GetCallerIdentityInput, optFns ...func(*sts.Options)) (*sts.GetCallerIdentityOutput, error) {
	if f.err != nil {
		return nil, f.err
	}
	return &sts.GetCallerIdentityOutput{
		Account: awssdk.String(f.accountID),
		Arn:     awssdk.String(f.arn),
	}, nil
}

type fakeEC2 struct {
	data            mockLiveFile
	denyFlowLogs    bool
	vpcErr          error
	lastVPCFilter   []string
	vpcFilterByCall map[string][]string
}

func (f *fakeEC2) recordVPCFilter(call string, filters []ec2types.Filter) {
	if f.vpcFilterByCall == nil {
		f.vpcFilterByCall = make(map[string][]string)
	}
	for _, flt := range filters {
		name := awssdk.ToString(flt.Name)
		if name == "vpc-id" || name == "attachment.vpc-id" {
			vals := slices.Clone(flt.Values)
			f.vpcFilterByCall[call] = vals
			if call == "DescribeVpcs" {
				f.lastVPCFilter = vals
			}
		}
	}
}

func (f *fakeEC2) DescribeVpcs(ctx context.Context, in *ec2.DescribeVpcsInput, optFns ...func(*ec2.Options)) (*ec2.DescribeVpcsOutput, error) {
	if f.vpcErr != nil {
		return nil, f.vpcErr
	}
	f.recordVPCFilter("DescribeVpcs", in.Filters)
	var out []ec2types.Vpc
	for _, v := range f.data.VPCs {
		out = append(out, ec2types.Vpc{VpcId: awssdk.String(v.ID), CidrBlock: awssdk.String(v.CIDR)})
	}
	return &ec2.DescribeVpcsOutput{Vpcs: out}, nil
}

func (f *fakeEC2) DescribeSubnets(ctx context.Context, in *ec2.DescribeSubnetsInput, optFns ...func(*ec2.Options)) (*ec2.DescribeSubnetsOutput, error) {
	f.recordVPCFilter("DescribeSubnets", in.Filters)
	var out []ec2types.Subnet
	for _, s := range f.data.Subnets {
		out = append(out, ec2types.Subnet{
			SubnetId:         awssdk.String(s.ID),
			VpcId:            awssdk.String(s.VPCID),
			CidrBlock:        awssdk.String(s.CIDR),
			AvailabilityZone: awssdk.String(s.AZ),
		})
	}
	return &ec2.DescribeSubnetsOutput{Subnets: out}, nil
}

func (f *fakeEC2) DescribeRouteTables(ctx context.Context, in *ec2.DescribeRouteTablesInput, optFns ...func(*ec2.Options)) (*ec2.DescribeRouteTablesOutput, error) {
	f.recordVPCFilter("DescribeRouteTables", in.Filters)
	var out []ec2types.RouteTable
	for _, rt := range f.data.RouteTables {
		var assocs []ec2types.RouteTableAssociation
		for _, sid := range rt.SubnetIDs {
			assocs = append(assocs, ec2types.RouteTableAssociation{SubnetId: awssdk.String(sid)})
		}
		var routes []ec2types.Route
		for _, r := range rt.Routes {
			routes = append(routes, ec2types.Route{
				DestinationCidrBlock: awssdk.String(r.Dest),
				GatewayId:            awssdk.String(r.GatewayID),
				State:                ec2types.RouteState(r.State),
			})
		}
		out = append(out, ec2types.RouteTable{
			RouteTableId: awssdk.String(rt.ID),
			VpcId:        awssdk.String(rt.VPCID),
			Associations: assocs,
			Routes:       routes,
		})
	}
	return &ec2.DescribeRouteTablesOutput{RouteTables: out}, nil
}

func (f *fakeEC2) DescribeInternetGateways(ctx context.Context, in *ec2.DescribeInternetGatewaysInput, optFns ...func(*ec2.Options)) (*ec2.DescribeInternetGatewaysOutput, error) {
	f.recordVPCFilter("DescribeInternetGateways", in.Filters)
	var out []ec2types.InternetGateway
	for _, igw := range f.data.IGWs {
		out = append(out, ec2types.InternetGateway{
			InternetGatewayId: awssdk.String(igw.ID),
			Attachments:       []ec2types.InternetGatewayAttachment{{VpcId: awssdk.String(igw.VPCID)}},
		})
	}
	return &ec2.DescribeInternetGatewaysOutput{InternetGateways: out}, nil
}

func (f *fakeEC2) DescribeAddresses(ctx context.Context, in *ec2.DescribeAddressesInput, optFns ...func(*ec2.Options)) (*ec2.DescribeAddressesOutput, error) {
	return &ec2.DescribeAddressesOutput{}, nil
}

func (f *fakeEC2) DescribeSecurityGroups(ctx context.Context, in *ec2.DescribeSecurityGroupsInput, optFns ...func(*ec2.Options)) (*ec2.DescribeSecurityGroupsOutput, error) {
	f.recordVPCFilter("DescribeSecurityGroups", in.Filters)
	var out []ec2types.SecurityGroup
	for _, sg := range f.data.SecurityGroups {
		out = append(out, ec2types.SecurityGroup{
			GroupId:   awssdk.String(sg.ID),
			VpcId:     awssdk.String(sg.VPCID),
			GroupName: awssdk.String(sg.Name),
		})
	}
	return &ec2.DescribeSecurityGroupsOutput{SecurityGroups: out}, nil
}

func (f *fakeEC2) DescribeSecurityGroupRules(ctx context.Context, in *ec2.DescribeSecurityGroupRulesInput, optFns ...func(*ec2.Options)) (*ec2.DescribeSecurityGroupRulesOutput, error) {
	var out []ec2types.SecurityGroupRule
	for _, r := range f.data.SecurityGroupRules {
		out = append(out, ec2types.SecurityGroupRule{
			GroupId:    awssdk.String(r.SGID),
			IsEgress:   awssdk.Bool(false),
			IpProtocol: awssdk.String(r.Protocol),
			FromPort:   awssdk.Int32(r.FromPort),
			ToPort:     awssdk.Int32(r.ToPort),
			CidrIpv4:   awssdk.String(r.CIDRIPv4),
		})
	}
	return &ec2.DescribeSecurityGroupRulesOutput{SecurityGroupRules: out}, nil
}

func (f *fakeEC2) DescribeInstances(ctx context.Context, in *ec2.DescribeInstancesInput, optFns ...func(*ec2.Options)) (*ec2.DescribeInstancesOutput, error) {
	f.recordVPCFilter("DescribeInstances", in.Filters)
	var insts []ec2types.Instance
	for _, i := range f.data.Instances {
		var groups []ec2types.GroupIdentifier
		var niGroups []ec2types.GroupIdentifier
		for _, gid := range i.SGIDs {
			groups = append(groups, ec2types.GroupIdentifier{GroupId: awssdk.String(gid)})
			niGroups = append(niGroups, ec2types.GroupIdentifier{GroupId: awssdk.String(gid)})
		}
		ni := ec2types.InstanceNetworkInterface{
			NetworkInterfaceId: awssdk.String(i.ENIID),
			SubnetId:           awssdk.String(i.SubnetID),
			PrivateIpAddress:   awssdk.String(i.PrivateIP),
			Groups:             niGroups,
		}
		if i.PublicIP != "" {
			ni.Association = &ec2types.InstanceNetworkInterfaceAssociation{PublicIp: awssdk.String(i.PublicIP)}
		}
		insts = append(insts, ec2types.Instance{
			InstanceId:        awssdk.String(i.ID),
			VpcId:             awssdk.String(i.VPCID),
			SubnetId:          awssdk.String(i.SubnetID),
			PublicIpAddress:   awssdk.String(i.PublicIP),
			SecurityGroups:    groups,
			NetworkInterfaces: []ec2types.InstanceNetworkInterface{ni},
			State:             &ec2types.InstanceState{Name: ec2types.InstanceStateNameRunning},
		})
	}
	var res []ec2types.Reservation
	if len(insts) > 0 {
		res = append(res, ec2types.Reservation{Instances: insts})
	}
	return &ec2.DescribeInstancesOutput{Reservations: res}, nil
}

func (f *fakeEC2) DescribeNetworkInterfaces(ctx context.Context, in *ec2.DescribeNetworkInterfacesInput, optFns ...func(*ec2.Options)) (*ec2.DescribeNetworkInterfacesOutput, error) {
	f.recordVPCFilter("DescribeNetworkInterfaces", in.Filters)
	var out []ec2types.NetworkInterface
	for _, eni := range f.data.ENIs {
		var groups []ec2types.GroupIdentifier
		for _, gid := range eni.SGIDs {
			groups = append(groups, ec2types.GroupIdentifier{GroupId: awssdk.String(gid)})
		}
		out = append(out, ec2types.NetworkInterface{
			NetworkInterfaceId: awssdk.String(eni.ID),
			VpcId:              awssdk.String(eni.VPCID),
			SubnetId:           awssdk.String(eni.SubnetID),
			AvailabilityZone:   awssdk.String(eni.AZ),
			PrivateIpAddress:   awssdk.String(eni.PrivateIP),
			Description:        awssdk.String(eni.Description),
			Groups:             groups,
		})
	}
	return &ec2.DescribeNetworkInterfacesOutput{NetworkInterfaces: out}, nil
}

func (f *fakeEC2) DescribeFlowLogs(ctx context.Context, in *ec2.DescribeFlowLogsInput, optFns ...func(*ec2.Options)) (*ec2.DescribeFlowLogsOutput, error) {
	if f.denyFlowLogs {
		return nil, &smithy.GenericAPIError{Code: "UnauthorizedOperation", Message: "not authorized to perform ec2:DescribeFlowLogs"}
	}
	var out []ec2types.FlowLog
	for _, fl := range f.data.FlowLogs {
		t, _ := time.Parse(time.RFC3339, fl.CreatedAt)
		out = append(out, ec2types.FlowLog{
			ResourceId:    awssdk.String(fl.ResourceID),
			FlowLogStatus: awssdk.String(fl.Status),
			TrafficType:   ec2types.TrafficType(fl.TrafficType),
			CreationTime:  awssdk.Time(t),
			LogFormat:     awssdk.String(fl.LogFormat),
		})
	}
	return &ec2.DescribeFlowLogsOutput{FlowLogs: out}, nil
}

type fakeRDS struct {
	data mockLiveFile
}

func (f *fakeRDS) DescribeDBSubnetGroups(ctx context.Context, in *rds.DescribeDBSubnetGroupsInput, optFns ...func(*rds.Options)) (*rds.DescribeDBSubnetGroupsOutput, error) {
	var out []rdstypes.DBSubnetGroup
	for _, g := range f.data.DBSubnetGroups {
		var subs []rdstypes.Subnet
		for _, sid := range g.SubnetIDs {
			subs = append(subs, rdstypes.Subnet{SubnetIdentifier: awssdk.String(sid)})
		}
		out = append(out, rdstypes.DBSubnetGroup{
			DBSubnetGroupName: awssdk.String(g.Name),
			VpcId:             awssdk.String(g.VPCID),
			Subnets:           subs,
		})
	}
	return &rds.DescribeDBSubnetGroupsOutput{DBSubnetGroups: out}, nil
}

func (f *fakeRDS) DescribeDBInstances(ctx context.Context, in *rds.DescribeDBInstancesInput, optFns ...func(*rds.Options)) (*rds.DescribeDBInstancesOutput, error) {
	var out []rdstypes.DBInstance
	for _, db := range f.data.DBInstances {
		var subs []rdstypes.Subnet
		for _, sid := range db.SubnetIDs {
			subs = append(subs, rdstypes.Subnet{SubnetIdentifier: awssdk.String(sid)})
		}
		var sgs []rdstypes.VpcSecurityGroupMembership
		for _, gid := range db.SGIDs {
			sgs = append(sgs, rdstypes.VpcSecurityGroupMembership{VpcSecurityGroupId: awssdk.String(gid), Status: awssdk.String("active")})
		}
		out = append(out, rdstypes.DBInstance{
			DBInstanceIdentifier: awssdk.String(db.ID),
			PubliclyAccessible:   awssdk.Bool(db.PubliclyAccessible),
			DBSubnetGroup: &rdstypes.DBSubnetGroup{
				DBSubnetGroupName: awssdk.String(db.SubnetGroup),
				VpcId:             awssdk.String(db.VPCID),
				Subnets:           subs,
			},
			VpcSecurityGroups: sgs,
			Endpoint: &rdstypes.Endpoint{
				Address: awssdk.String(db.ID + ".example.rds.amazonaws.com"),
				Port:    awssdk.Int32(db.Port),
			},
		})
	}
	return &rds.DescribeDBInstancesOutput{DBInstances: out}, nil
}

type fakeCWLogs struct {
	startCalled bool
	lastQuery   string
	startErr    error
	results     [][]cwtypes.ResultField
}

func (f *fakeCWLogs) StartQuery(ctx context.Context, in *cloudwatchlogs.StartQueryInput, optFns ...func(*cloudwatchlogs.Options)) (*cloudwatchlogs.StartQueryOutput, error) {
	f.startCalled = true
	f.lastQuery = awssdk.ToString(in.QueryString)
	if f.startErr != nil {
		return nil, f.startErr
	}
	return &cloudwatchlogs.StartQueryOutput{QueryId: awssdk.String("q-1")}, nil
}

func (f *fakeCWLogs) GetQueryResults(ctx context.Context, in *cloudwatchlogs.GetQueryResultsInput, optFns ...func(*cloudwatchlogs.Options)) (*cloudwatchlogs.GetQueryResultsOutput, error) {
	return &cloudwatchlogs.GetQueryResultsOutput{
		Status:  cwtypes.QueryStatusComplete,
		Results: f.results,
	}, nil
}

func (f *fakeCWLogs) DescribeLogGroups(ctx context.Context, in *cloudwatchlogs.DescribeLogGroupsInput, optFns ...func(*cloudwatchlogs.Options)) (*cloudwatchlogs.DescribeLogGroupsOutput, error) {
	return &cloudwatchlogs.DescribeLogGroupsOutput{}, nil
}

type fakeS3 struct {
	listCalled bool
	lastBucket string
	lastPrefix string
	listErr    error
	getErr     error
	objects    map[string][]byte
}

func (f *fakeS3) ListObjectsV2(ctx context.Context, in *s3.ListObjectsV2Input, optFns ...func(*s3.Options)) (*s3.ListObjectsV2Output, error) {
	f.listCalled = true
	f.lastBucket = awssdk.ToString(in.Bucket)
	f.lastPrefix = awssdk.ToString(in.Prefix)
	if f.listErr != nil {
		return nil, f.listErr
	}
	var keys []string
	for k := range f.objects {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	contents := make([]s3types.Object, 0, len(keys))
	for _, k := range keys {
		contents = append(contents, s3types.Object{
			Key:  awssdk.String(k),
			Size: awssdk.Int64(int64(len(f.objects[k]))),
		})
	}
	return &s3.ListObjectsV2Output{Contents: contents}, nil
}

func (f *fakeS3) GetObject(ctx context.Context, in *s3.GetObjectInput, optFns ...func(*s3.Options)) (*s3.GetObjectOutput, error) {
	if f.getErr != nil {
		return nil, f.getErr
	}
	key := awssdk.ToString(in.Key)
	data, ok := f.objects[key]
	if !ok {
		return nil, fmt.Errorf("mock s3 object not found: %s", key)
	}
	return &s3.GetObjectOutput{Body: io.NopCloser(bytes.NewReader(data))}, nil
}

type fakeAthena struct {
	startCalled   bool
	lastQuery     string
	lastDatabase  string
	lastOutput    string
	lastWorkgroup string
	startErr      error
	execState     athenatypes.QueryExecutionState
	stateReason   string
	rows          []athenatypes.Row
	workgroupErr  error
}

func (f *fakeAthena) StartQueryExecution(ctx context.Context, in *athena.StartQueryExecutionInput, optFns ...func(*athena.Options)) (*athena.StartQueryExecutionOutput, error) {
	f.startCalled = true
	f.lastQuery = awssdk.ToString(in.QueryString)
	if in.QueryExecutionContext != nil {
		f.lastDatabase = awssdk.ToString(in.QueryExecutionContext.Database)
	}
	if in.ResultConfiguration != nil {
		f.lastOutput = awssdk.ToString(in.ResultConfiguration.OutputLocation)
	}
	f.lastWorkgroup = awssdk.ToString(in.WorkGroup)
	if f.startErr != nil {
		return nil, f.startErr
	}
	return &athena.StartQueryExecutionOutput{QueryExecutionId: awssdk.String("athena-exec-1")}, nil
}

func (f *fakeAthena) GetQueryExecution(ctx context.Context, in *athena.GetQueryExecutionInput, optFns ...func(*athena.Options)) (*athena.GetQueryExecutionOutput, error) {
	state := f.execState
	if state == "" {
		state = athenatypes.QueryExecutionStateSucceeded
	}
	return &athena.GetQueryExecutionOutput{
		QueryExecution: &athenatypes.QueryExecution{
			QueryExecutionId: in.QueryExecutionId,
			Status: &athenatypes.QueryExecutionStatus{
				State:             state,
				StateChangeReason: awssdk.String(f.stateReason),
			},
		},
	}, nil
}

func (f *fakeAthena) GetQueryResults(ctx context.Context, in *athena.GetQueryResultsInput, optFns ...func(*athena.Options)) (*athena.GetQueryResultsOutput, error) {
	return &athena.GetQueryResultsOutput{
		ResultSet: &athenatypes.ResultSet{Rows: f.rows},
	}, nil
}

func (f *fakeAthena) GetWorkGroup(ctx context.Context, in *athena.GetWorkGroupInput, optFns ...func(*athena.Options)) (*athena.GetWorkGroupOutput, error) {
	f.lastWorkgroup = awssdk.ToString(in.WorkGroup)
	if f.workgroupErr != nil {
		return nil, f.workgroupErr
	}
	return &athena.GetWorkGroupOutput{
		WorkGroup: &athenatypes.WorkGroup{Name: in.WorkGroup},
	}, nil
}

func gzipString(t *testing.T, plain string) []byte {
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

func writeTestParquet[T any](t *testing.T, rows []T) []byte {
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

func athenaRow(vals ...string) athenatypes.Row {
	data := make([]athenatypes.Datum, len(vals))
	for i, v := range vals {
		data[i] = athenatypes.Datum{VarCharValue: awssdk.String(v)}
	}
	return athenatypes.Row{Data: data}
}

type sarifDoc struct {
	Schema  string `json:"$schema"`
	Version string `json:"version"`
	Runs    []struct {
		Tool struct {
			Driver struct {
				Name  string `json:"name"`
				Rules []struct {
					ID string `json:"id"`
				} `json:"rules"`
			} `json:"driver"`
		} `json:"tool"`
		Invocations []struct {
			ExecutionSuccessful bool   `json:"executionSuccessful"`
			EndTimeUTC          string `json:"endTimeUtc"`
		} `json:"invocations"`
		Results []struct {
			RuleID       string `json:"ruleId"`
			Level        string `json:"level"`
			Suppressions []struct {
				Kind          string `json:"kind"`
				Status        string `json:"status"`
				Justification string `json:"justification"`
			} `json:"suppressions"`
		} `json:"results"`
	} `json:"runs"`
}

func decodeSARIF(t *testing.T, raw string) sarifDoc {
	t.Helper()
	var doc sarifDoc
	if err := json.Unmarshal([]byte(raw), &doc); err != nil {
		t.Fatalf("stdout is not valid SARIF JSON: %v\nstdout:\n%s", err, raw)
	}
	return doc
}

func TestSARIFAndFormatAlias(t *testing.T) {
	plan := fixturePath(t, "fresh-plan-unknowns", "plan.json")

	resFormat := runCLI(t, panicFactory, "scan", plan, "--format", "sarif", "--no-timestamp")
	resOutput := runCLI(t, panicFactory, "scan", plan, "-o", "sarif", "--no-timestamp")

	if resFormat.code != model.ExitPolicyFailed || resOutput.code != model.ExitPolicyFailed {
		t.Fatalf("expected exit 1 for both SARIF runs, got %d and %d", resFormat.code, resOutput.code)
	}
	if strings.TrimSpace(resFormat.stderr) != "" || strings.TrimSpace(resOutput.stderr) != "" {
		t.Fatalf("expected empty stderr on SARIF runs, got %q and %q", resFormat.stderr, resOutput.stderr)
	}
	if resFormat.stdout != resOutput.stdout {
		t.Fatalf("expected deterministic byte-identical SARIF between --format and -o:\n--- --format ---\n%s\n--- -o ---\n%s", resFormat.stdout, resOutput.stdout)
	}

	doc := decodeSARIF(t, resFormat.stdout)
	if doc.Version != "2.1.0" || !strings.Contains(doc.Schema, "sarif-2.1.0") {
		t.Fatalf("unexpected SARIF header: version=%q schema=%q", doc.Version, doc.Schema)
	}
	if len(doc.Runs) != 1 || doc.Runs[0].Tool.Driver.Name != "TerraTrack" {
		t.Fatalf("unexpected SARIF runs/tool: %+v", doc.Runs)
	}
	if len(doc.Runs[0].Tool.Driver.Rules) != 8 {
		t.Fatalf("expected 8 SARIF rule descriptors, got %d", len(doc.Runs[0].Tool.Driver.Rules))
	}
	if len(doc.Runs[0].Invocations) != 1 || !doc.Runs[0].Invocations[0].ExecutionSuccessful || doc.Runs[0].Invocations[0].EndTimeUTC != "" {
		t.Fatalf("unexpected SARIF invocation with --no-timestamp: %+v", doc.Runs[0].Invocations)
	}
	if len(doc.Runs[0].Results) != 1 || doc.Runs[0].Results[0].RuleID != "TT-NET-001" {
		t.Fatalf("expected 1 TT-NET-001 SARIF result, got %+v", doc.Runs[0].Results)
	}

	t.Run("conflicting_output_and_format_exits_2", func(t *testing.T) {
		for _, args := range [][]string{
			{"scan", plan, "-o", "json", "--format", "sarif"},
			{"compare", plan, "-o", "json", "--format", "sarif"},
			{"analyze", "--live", "-o", "json", "--format", "sarif"},
		} {
			res := runCLI(t, panicFactory, args...)
			if res.code != model.ExitInvalidInput {
				t.Fatalf("args %v: expected exit 2, got %d (err=%v)", args, res.code, res.err)
			}
		}
	})

	t.Run("matching_output_and_format_succeeds", func(t *testing.T) {
		res := runCLI(t, panicFactory, "scan", plan, "-o", "JSON", "--format", "json", "--no-timestamp")
		if res.code != model.ExitPolicyFailed {
			t.Fatalf("expected exit 1 on matching format flags, got %d (err=%v)", res.code, res.err)
		}
		rep := decodeReport(t, res.stdout)
		if rep.SchemaVersion != "v1" {
			t.Fatalf("expected v1 JSON report, got %q", rep.SchemaVersion)
		}
	})
}

func TestConfigFileSupport(t *testing.T) {
	t.Run("active_suppression_exits_0_and_populates_sarif", func(t *testing.T) {
		cfgPath := filepath.Join(t.TempDir(), ".terratrack.yaml")
		cfgYAML := `version: 1
suppressions:
  - rule_id: TT-NET-001
    resource: aws_instance.app
    reason: temporary migration window
    expires: "2099-12-31"
`
		if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
			t.Fatal(err)
		}

		plan := fixturePath(t, "fresh-plan-unknowns", "plan.json")
		resJSON := runCLI(t, panicFactory, "scan", plan, "--config", cfgPath, "-o", "json", "--no-timestamp")
		if resJSON.code != model.ExitClean {
			t.Fatalf("expected exit 0 with active suppression, got %d (err=%v, stderr=%q)", resJSON.code, resJSON.err, resJSON.stderr)
		}
		if strings.TrimSpace(resJSON.stderr) != "" {
			t.Fatalf("expected empty stderr with active suppression, got %q", resJSON.stderr)
		}
		rep := decodeReport(t, resJSON.stdout)
		if len(rep.Findings) != 0 || rep.Summary.SuppressedTotal != 1 || len(rep.SuppressedFindings) != 1 {
			t.Fatalf("expected 0 active and 1 suppressed finding, got active=%d suppressed=%d summary=%+v", len(rep.Findings), len(rep.SuppressedFindings), rep.Summary)
		}
		if rep.Inputs.Config != cfgPath {
			t.Fatalf("expected inputs.config=%q, got %q", cfgPath, rep.Inputs.Config)
		}

		resSARIF := runCLI(t, panicFactory, "scan", plan, "--config", cfgPath, "--format", "sarif", "--no-timestamp")
		if resSARIF.code != model.ExitClean {
			t.Fatalf("expected exit 0 for suppressed SARIF scan, got %d (err=%v)", resSARIF.code, resSARIF.err)
		}
		doc := decodeSARIF(t, resSARIF.stdout)
		if len(doc.Runs) != 1 || len(doc.Runs[0].Results) != 1 {
			t.Fatalf("expected 1 SARIF result with suppression, got %+v", doc.Runs)
		}
		supps := doc.Runs[0].Results[0].Suppressions
		if len(supps) != 1 || supps[0].Kind != "inSource" || supps[0].Status != "accepted" || !strings.Contains(supps[0].Justification, "temporary migration window") {
			t.Fatalf("unexpected SARIF suppressions: %+v", supps)
		}
	})

	t.Run("expired_suppression_exits_1_and_warns_stderr", func(t *testing.T) {
		cfgPath := filepath.Join(t.TempDir(), ".terratrack.yaml")
		cfgYAML := `version: 1
suppressions:
  - rule_id: TT-NET-001
    resource: aws_instance.app
    reason: old waiver
    expires: "2020-01-01"
`
		if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
			t.Fatal(err)
		}

		plan := fixturePath(t, "fresh-plan-unknowns", "plan.json")
		res := runCLI(t, panicFactory, "scan", plan, "--config", cfgPath, "-o", "json", "--no-timestamp")
		if res.code != model.ExitPolicyFailed {
			t.Fatalf("expected exit 1 with expired suppression, got %d (err=%v, stderr=%q)", res.code, res.err, res.stderr)
		}
		if !strings.Contains(res.stderr, "warning: expired suppression for TT-NET-001") {
			t.Fatalf("expected expired suppression warning on stderr, got %q", res.stderr)
		}
		rep := decodeReport(t, res.stdout)
		if len(findFindings(rep, "TT-NET-001")) != 1 {
			t.Fatalf("expected active TT-NET-001 finding, got %+v", rep.Findings)
		}
		if len(rep.Warnings) == 0 {
			t.Fatalf("expected report warnings to include expired suppression")
		}
	})

	t.Run("custom_sensitive_port_9092", func(t *testing.T) {
		dir := t.TempDir()
		planPath := filepath.Join(dir, "plan.json")
		const kafkaPlan = `{
			"format_version": "1.2",
			"planned_values": {
				"root_module": {
					"resources": [
						{"address": "aws_vpc.main", "mode": "managed", "type": "aws_vpc", "name": "main", "values": {"id": "vpc-kafka01", "cidr_block": "10.91.0.0/16"}},
						{"address": "aws_internet_gateway.main", "mode": "managed", "type": "aws_internet_gateway", "name": "main", "values": {"id": "igw-kafka01", "vpc_id": "vpc-kafka01"}},
						{"address": "aws_subnet.pub", "mode": "managed", "type": "aws_subnet", "name": "pub", "values": {"id": "subnet-kafka01", "vpc_id": "vpc-kafka01", "cidr_block": "10.91.1.0/24", "map_public_ip_on_launch": true}},
						{"address": "aws_route_table.pub", "mode": "managed", "type": "aws_route_table", "name": "pub", "values": {"id": "rtb-kafka01", "vpc_id": "vpc-kafka01", "route": [{"cidr_block": "0.0.0.0/0", "gateway_id": "igw-kafka01"}]}},
						{"address": "aws_route_table_association.pub", "mode": "managed", "type": "aws_route_table_association", "name": "pub", "values": {"id": "rtbassoc-kafka01", "route_table_id": "rtb-kafka01", "subnet_id": "subnet-kafka01"}},
						{"address": "aws_security_group.kafka", "mode": "managed", "type": "aws_security_group", "name": "kafka", "values": {"id": "sg-kafka01", "vpc_id": "vpc-kafka01", "name": "kafka-sg", "ingress": [{"protocol": "tcp", "from_port": 9092, "to_port": 9092, "cidr_blocks": ["0.0.0.0/0"]}]}},
						{"address": "aws_instance.broker", "mode": "managed", "type": "aws_instance", "name": "broker", "values": {"id": "i-kafka01", "subnet_id": "subnet-kafka01", "vpc_security_group_ids": ["sg-kafka01"], "associate_public_ip_address": true}}
					]
				}
			}
		}`
		if err := os.WriteFile(planPath, []byte(kafkaPlan), 0o600); err != nil {
			t.Fatal(err)
		}

		resDefault := runCLI(t, panicFactory, "scan", planPath, "--no-config", "-o", "json", "--no-timestamp")
		if resDefault.code != model.ExitClean {
			t.Fatalf("without custom port 9092: expected exit 0, got %d (stdout=%s)", resDefault.code, resDefault.stdout)
		}

		cfgPath := filepath.Join(dir, ".terratrack.yaml")
		cfgYAML := `version: 1
sensitive_ports:
  mode: merge
  tier1: [9092]
`
		if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
			t.Fatal(err)
		}

		resCustom := runCLI(t, panicFactory, "scan", planPath, "--config", cfgPath, "-o", "json", "--no-timestamp")
		if resCustom.code != model.ExitPolicyFailed {
			t.Fatalf("with custom port 9092: expected exit 1, got %d (err=%v, stderr=%q)", resCustom.code, resCustom.err, resCustom.stderr)
		}
		rep := decodeReport(t, resCustom.stdout)
		hits := findFindings(rep, "TT-NET-001")
		if len(hits) != 1 || hits[0].Severity != model.SeverityCritical || !strings.Contains(hits[0].Title, "tcp/9092") {
			t.Fatalf("expected CRITICAL TT-NET-001 on tcp/9092, got %+v", hits)
		}
	})

	t.Run("severity_override_and_fail_on_precedence", func(t *testing.T) {
		dir := t.TempDir()
		plan := fixturePath(t, "mitigated-sg", "plan.json")

		overrideCfg := filepath.Join(dir, "override.yaml")
		if err := os.WriteFile(overrideCfg, []byte("version: 1\nseverity:\n  overrides:\n    TT-NET-002: high\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		res := runCLI(t, panicFactory, "scan", plan, "--config", overrideCfg, "-o", "json", "--no-timestamp")
		if res.code != model.ExitPolicyFailed {
			t.Fatalf("expected exit 1 with TT-NET-002 overridden to high, got %d", res.code)
		}
		rep := decodeReport(t, res.stdout)
		hits := findFindings(rep, "TT-NET-002")
		if len(hits) != 1 || hits[0].Severity != model.SeverityHigh {
			t.Fatalf("expected HIGH TT-NET-002, got %+v", hits)
		}

		failOnCfg := filepath.Join(dir, "failon.yaml")
		if err := os.WriteFile(failOnCfg, []byte("version: 1\nseverity:\n  fail_on: critical\n  overrides:\n    TT-NET-002: high\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		resCfgFailOn := runCLI(t, panicFactory, "scan", plan, "--config", failOnCfg, "-o", "json", "--no-timestamp")
		if resCfgFailOn.code != model.ExitClean {
			t.Fatalf("expected config fail_on=critical to exit 0 for HIGH finding, got %d", resCfgFailOn.code)
		}

		resCLIOverride := runCLI(t, panicFactory, "scan", plan, "--config", failOnCfg, "--fail-on", "medium", "-o", "json", "--no-timestamp")
		if resCLIOverride.code != model.ExitPolicyFailed {
			t.Fatalf("expected explicit CLI --fail-on medium to override config fail_on=critical, got %d", resCLIOverride.code)
		}
	})

	t.Run("invalid_yaml_and_mutually_exclusive_flags", func(t *testing.T) {
		badCfg := filepath.Join(t.TempDir(), "bad.yaml")
		if err := os.WriteFile(badCfg, []byte("version: 1\nunknown_field: true\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		plan := fixturePath(t, "mitigated-sg", "plan.json")
		if res := runCLI(t, panicFactory, "scan", plan, "--config", badCfg); res.code != model.ExitInvalidInput {
			t.Fatalf("expected exit 2 for invalid YAML, got %d (err=%v)", res.code, res.err)
		}
		if res := runCLI(t, panicFactory, "scan", plan, "--config", badCfg, "--no-config"); res.code != model.ExitInvalidInput {
			t.Fatalf("expected exit 2 for --config + --no-config on scan, got %d (err=%v)", res.code, res.err)
		}
		if res := runCLI(t, panicFactory, "compare", plan, "--config", badCfg, "--no-config"); res.code != model.ExitInvalidInput {
			t.Fatalf("expected exit 2 for --config + --no-config on compare, got %d (err=%v)", res.code, res.err)
		}
	})

	t.Run("cwd_discovery_and_no_config_flag", func(t *testing.T) {
		plan := fixturePath(t, "fresh-plan-unknowns", "plan.json")
		tmpCwd := t.TempDir()
		cfgYAML := `version: 1
suppressions:
  - rule_id: TT-NET-001
    resource: aws_instance.app
    reason: discovered from cwd
    expires: "2099-12-31"
`
		if err := os.WriteFile(filepath.Join(tmpCwd, ".terratrack.yaml"), []byte(cfgYAML), 0o600); err != nil {
			t.Fatal(err)
		}

		origWD, err := os.Getwd()
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Chdir(tmpCwd); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = os.Chdir(origWD)
		})

		resAuto := runCLI(t, panicFactory, "scan", plan, "-o", "json", "--no-timestamp")
		if resAuto.code != model.ExitClean {
			t.Fatalf("expected cwd auto-discovered config to suppress and exit 0, got %d (err=%v, stderr=%q)", resAuto.code, resAuto.err, resAuto.stderr)
		}

		resNoCfg := runCLI(t, panicFactory, "scan", plan, "--no-config", "-o", "json", "--no-timestamp")
		if resNoCfg.code != model.ExitPolicyFailed {
			t.Fatalf("expected --no-config to ignore cwd config and exit 1, got %d (err=%v)", resNoCfg.code, resNoCfg.err)
		}
	})
}

func TestV020Fixtures(t *testing.T) {
	t.Run("alb-private-ec2", func(t *testing.T) {
		res := runCLI(t, panicFactory,
			"scan", fixturePath(t, "alb-private-ec2", "plan.json"),
			"--no-config", "-o", "json", "--no-timestamp",
		)
		if res.code != model.ExitPolicyFailed {
			t.Fatalf("expected exit 1, got %d (err=%v, stderr=%q)", res.code, res.err, res.stderr)
		}
		rep := decodeReport(t, res.stdout)
		hits := findFindings(rep, "TT-NET-001")
		if len(hits) != 1 {
			t.Fatalf("expected 1 TT-NET-001 finding, got %+v", rep.Findings)
		}
		if hits[0].Severity != model.SeverityCritical || hits[0].VerificationStatus != model.VerificationInferred {
			t.Fatalf("expected CRITICAL inferred TT-NET-001, got %+v", hits[0])
		}
		if hits[0].Resource.TerraformAddress != "aws_instance.private_es" {
			t.Fatalf("expected resource aws_instance.private_es, got %+v", hits[0].Resource)
		}
		if !strings.Contains(hits[0].Title, "tcp/9200") || !strings.Contains(hits[0].Evidence.Declared, "es-public-alb") {
			t.Fatalf("expected ALB 9200 exposure evidence, got title=%q evidence=%q", hits[0].Title, hits[0].Evidence.Declared)
		}
	})

	t.Run("nacl-mitigated", func(t *testing.T) {
		res := runCLI(t, panicFactory,
			"scan", fixturePath(t, "nacl-mitigated", "plan.json"),
			"--no-config", "--fail-on", "medium", "-o", "json", "--no-timestamp",
		)
		if res.code != model.ExitClean {
			t.Fatalf("expected exit 0 under --fail-on medium, got %d (err=%v, stderr=%q)", res.code, res.err, res.stderr)
		}
		rep := decodeReport(t, res.stdout)
		if len(findFindings(rep, "TT-NET-001")) != 0 {
			t.Fatalf("expected 0 TT-NET-001 findings, got %+v", rep.Findings)
		}
		hits := findFindings(rep, "TT-NET-002")
		if len(hits) != 1 || hits[0].Severity != model.SeverityLow || hits[0].VerificationStatus != model.VerificationInferred {
			t.Fatalf("expected 1 LOW inferred TT-NET-002, got %+v", rep.Findings)
		}
		if !strings.Contains(hits[0].Title, "NACL") {
			t.Fatalf("expected NACL mitigation in TT-NET-002 title, got %q", hits[0].Title)
		}
	})

	t.Run("prefix-list-eks", func(t *testing.T) {
		res := runCLI(t, panicFactory,
			"scan", fixturePath(t, "prefix-list-eks", "plan.json"),
			"--no-config", "-o", "json", "--no-timestamp",
		)
		if res.code != model.ExitPolicyFailed {
			t.Fatalf("expected exit 1, got %d (err=%v, stderr=%q)", res.code, res.err, res.stderr)
		}
		rep := decodeReport(t, res.stdout)
		hits := findFindings(rep, "TT-NET-001")
		if len(hits) != 2 {
			t.Fatalf("expected 2 TT-NET-001 findings (EC2 prefix list + EKS), got %+v", rep.Findings)
		}
		var foundEC2, foundEKS bool
		for _, f := range hits {
			switch f.Resource.TerraformAddress {
			case "aws_instance.db_host":
				foundEC2 = true
				if f.Severity != model.SeverityCritical || !strings.Contains(f.Title, "tcp/5432") || !strings.Contains(f.Evidence.Declared, "pl-0123456789abcdef0") {
					t.Fatalf("unexpected EC2 prefix list finding: %+v", f)
				}
			case "aws_eks_cluster.prod":
				foundEKS = true
				if f.Severity != model.SeverityHigh || !strings.Contains(f.Title, "tcp/6443") {
					t.Fatalf("unexpected EKS finding: %+v", f)
				}
			}
		}
		if !foundEC2 || !foundEKS {
			t.Fatalf("expected both EC2 and EKS TT-NET-001 findings, got %+v", hits)
		}
	})
}

func newExposedRuntimeLiveHarness() *mockLiveHarness {
	data := mockLiveFile{
		AccountID: "123456789012",
		Region:    "us-east-1",
		VPCs:      []mockVPC{{ID: "vpc-rt01", CIDR: "10.90.0.0/16"}},
		Subnets:   []mockSubnet{{ID: "subnet-rt01", VPCID: "vpc-rt01", CIDR: "10.90.1.0/24", AZ: "us-east-1a"}},
		IGWs:      []mockIGW{{ID: "igw-rt01", VPCID: "vpc-rt01"}},
		RouteTables: []mockRouteTable{
			{
				ID:        "rtb-rt01",
				VPCID:     "vpc-rt01",
				SubnetIDs: []string{"subnet-rt01"},
				Routes:    []mockRoute{{Dest: "0.0.0.0/0", GatewayID: "igw-rt01", State: "active"}},
			},
		},
		SecurityGroups: []mockSG{{ID: "sg-rt01", VPCID: "vpc-rt01", Name: "rt-db-sg"}},
		SecurityGroupRules: []mockSGRule{
			{SGID: "sg-rt01", Protocol: "tcp", FromPort: 5432, ToPort: 5432, CIDRIPv4: "0.0.0.0/0"},
		},
		Instances: []mockInstance{
			{
				ID:        "i-rt01",
				VPCID:     "vpc-rt01",
				SubnetID:  "subnet-rt01",
				SGIDs:     []string{"sg-rt01"},
				ENIID:     "eni-0a1b2c3d",
				PrivateIP: "10.90.1.10",
				PublicIP:  "198.51.100.10",
			},
		},
		FlowLogs: []mockFlowLog{
			{
				ResourceID:  "vpc-rt01",
				Status:      "ACTIVE",
				TrafficType: "ALL",
				CreatedAt:   "2020-01-01T00:00:00Z",
				LogFormat:   "${version} ${interface-id} ${srcaddr} ${dstaddr} ${dstport} ${protocol} ${packets} ${bytes} ${action} ${flow-direction} ${tcp-flags}",
			},
		},
	}
	return &mockLiveHarness{
		region: data.Region,
		sts:    &fakeSTS{accountID: data.AccountID, arn: "arn:aws:iam::123456789012:user/terratrack-test"},
		ec2:    &fakeEC2{data: data},
		rds:    &fakeRDS{data: data},
		cw:     &fakeCWLogs{},
		s3:     &fakeS3{},
		athena: &fakeAthena{},
	}
}

func TestS3AndAthenaRuntimeFlows(t *testing.T) {
	now := time.Now().UTC()
	inWinStart := now.Add(-2 * time.Hour).Unix()
	inWinEnd := now.Add(-1 * time.Hour).Unix()

	t.Run("s3_gzip_confirmed_tt_net_003", func(t *testing.T) {
		mock := newExposedRuntimeLiveHarness()
		key := fmt.Sprintf("awslogs/prod/%s/flow.log.gz", now.Format("2006/01/02"))
		logContent := strings.Join([]string{
			"interface-id srcaddr dstaddr dstport protocol packets bytes start end action log-status flow-direction tcp-flags",
			fmt.Sprintf("eni-0a1b2c3d 203.0.113.42 10.90.1.10 5432 6 25 3200 %d %d ACCEPT OK ingress 2", inWinStart, inWinEnd),
		}, "\n")
		mock.s3.objects = map[string][]byte{
			key: gzipString(t, logContent),
		}

		res := runCLI(t, mock.factory(),
			"analyze", "--live", "--no-config",
			"--runtime-s3-bucket", "s3://flow-logs-bucket/awslogs",
			"--runtime-s3-prefix", "prod",
			"-o", "json", "--no-timestamp",
		)
		if res.code != model.ExitPolicyFailed {
			t.Fatalf("expected exit 1, got %d (err=%v, stderr=%q)", res.code, res.err, res.stderr)
		}
		if mock.s3.lastBucket != "flow-logs-bucket" || mock.s3.lastPrefix != "awslogs/prod" {
			t.Fatalf("unexpected S3 query location: bucket=%q prefix=%q", mock.s3.lastBucket, mock.s3.lastPrefix)
		}
		rep := decodeReport(t, res.stdout)
		if rep.Inputs.RuntimeEvidence.Source != "aws_vpc_flow_logs_s3" {
			t.Fatalf("expected runtime source aws_vpc_flow_logs_s3, got %q", rep.Inputs.RuntimeEvidence.Source)
		}
		hits := findFindings(rep, "TT-NET-003")
		if len(hits) != 1 || hits[0].Severity != model.SeverityCritical || hits[0].VerificationStatus != model.VerificationConfirmed {
			t.Fatalf("expected 1 CRITICAL confirmed TT-NET-003, got %+v", rep.Findings)
		}
		if !slices.Contains(hits[0].Supersedes, "TT-NET-001") {
			t.Fatalf("expected TT-NET-003 to supersede TT-NET-001, got %v", hits[0].Supersedes)
		}
	})

	t.Run("s3_parquet_confirmed_tt_net_003", func(t *testing.T) {
		type parquetFlowRow struct {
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
			TCPFlags      int32  `parquet:"tcp_flags"`
		}

		mock := newExposedRuntimeLiveHarness()
		key := fmt.Sprintf("hive/year=%04d/month=%02d/day=%02d/part-000.parquet", now.Year(), int(now.Month()), now.Day())
		mock.s3.objects = map[string][]byte{
			key: writeTestParquet(t, []parquetFlowRow{
				{
					InterfaceID:   "eni-0a1b2c3d",
					SrcAddr:       "203.0.113.88",
					DstAddr:       "10.90.1.10",
					DstPort:       5432,
					Protocol:      6,
					Packets:       40,
					Bytes:         4800,
					Start:         inWinStart,
					End:           inWinEnd,
					Action:        "ACCEPT",
					LogStatus:     "OK",
					FlowDirection: "ingress",
					TCPFlags:      2,
				},
			}),
		}

		res := runCLI(t, mock.factory(),
			"analyze", "--live", "--no-config",
			"--runtime-s3-bucket", "flow-logs-bucket",
			"--runtime-s3-prefix", "hive/",
			"-o", "json", "--no-timestamp",
		)
		if res.code != model.ExitPolicyFailed {
			t.Fatalf("expected exit 1, got %d (err=%v, stderr=%q)", res.code, res.err, res.stderr)
		}
		rep := decodeReport(t, res.stdout)
		if rep.Inputs.RuntimeEvidence.Source != "aws_vpc_flow_logs_s3" {
			t.Fatalf("expected runtime source aws_vpc_flow_logs_s3, got %q", rep.Inputs.RuntimeEvidence.Source)
		}
		hits := findFindings(rep, "TT-NET-003")
		if len(hits) != 1 || hits[0].Severity != model.SeverityCritical || hits[0].VerificationStatus != model.VerificationConfirmed {
			t.Fatalf("expected 1 CRITICAL confirmed TT-NET-003 from Parquet, got %+v", rep.Findings)
		}
	})

	t.Run("s3_error_exits_4", func(t *testing.T) {
		mock := newExposedRuntimeLiveHarness()
		mock.s3.listErr = errors.New("s3 throttled")

		res := runCLI(t, mock.factory(),
			"analyze", "--live", "--no-config",
			"--runtime-s3-bucket", "flow-logs-bucket",
			"--fail-on", "none",
			"-o", "json", "--no-timestamp",
		)
		if res.code != model.ExitAssuranceIncomplete {
			t.Fatalf("expected exit 4 on S3 error, got %d (err=%v, stderr=%q)", res.code, res.err, res.stderr)
		}
		if !strings.Contains(res.stderr, "runtime S3 Flow Logs query failed") {
			t.Fatalf("expected S3 failure warning on stderr, got %q", res.stderr)
		}
		rep := decodeReport(t, res.stdout)
		if chk, ok := findCheck(rep, "TT-NET-003"); !ok || chk.Status != model.CheckFailed {
			t.Fatalf("expected TT-NET-003 failed, got %+v", chk)
		}
	})

	t.Run("athena_confirmed_tt_net_003", func(t *testing.T) {
		mock := newExposedRuntimeLiveHarness()
		mock.athena.rows = []athenatypes.Row{
			athenaRow("interface_id", "srcaddr", "dstaddr", "dstport", "protocol", "action", "flow_direction", "tcp_flags", "packet_count", "byte_count"),
			athenaRow("eni-0a1b2c3d", "203.0.113.77", "10.90.1.10", "5432", "6", "ACCEPT", "ingress", "2", "18", "2160"),
		}

		res := runCLI(t, mock.factory(),
			"analyze", "--live", "--no-config",
			"--runtime-athena-database", "flow_db",
			"--runtime-athena-table", "vpc_flows",
			"--runtime-athena-output", "s3://athena-results/out/",
			"--runtime-athena-workgroup", "secops",
			"-o", "json", "--no-timestamp",
		)
		if res.code != model.ExitPolicyFailed {
			t.Fatalf("expected exit 1, got %d (err=%v, stderr=%q)", res.code, res.err, res.stderr)
		}
		if !mock.athena.startCalled || !strings.Contains(mock.athena.lastQuery, `"flow_db"."vpc_flows"`) || !strings.Contains(mock.athena.lastQuery, `'eni-0a1b2c3d'`) {
			t.Fatalf("unexpected Athena query: called=%v query=%q", mock.athena.startCalled, mock.athena.lastQuery)
		}
		if mock.athena.lastWorkgroup != "secops" || mock.athena.lastOutput != "s3://athena-results/out/" {
			t.Fatalf("unexpected Athena options: wg=%q output=%q", mock.athena.lastWorkgroup, mock.athena.lastOutput)
		}
		rep := decodeReport(t, res.stdout)
		if rep.Inputs.RuntimeEvidence.Source != "aws_vpc_flow_logs_athena" {
			t.Fatalf("expected runtime source aws_vpc_flow_logs_athena, got %q", rep.Inputs.RuntimeEvidence.Source)
		}
		hits := findFindings(rep, "TT-NET-003")
		if len(hits) != 1 || hits[0].Severity != model.SeverityCritical || hits[0].VerificationStatus != model.VerificationConfirmed {
			t.Fatalf("expected 1 CRITICAL confirmed TT-NET-003 from Athena, got %+v", rep.Findings)
		}
	})

	t.Run("athena_error_exits_4", func(t *testing.T) {
		mock := newExposedRuntimeLiveHarness()
		mock.athena.startErr = errors.New("athena query rejected")

		res := runCLI(t, mock.factory(),
			"analyze", "--live", "--no-config",
			"--runtime-athena-database", "flow_db",
			"--runtime-athena-table", "vpc_flows",
			"--fail-on", "none",
			"-o", "json", "--no-timestamp",
		)
		if res.code != model.ExitAssuranceIncomplete {
			t.Fatalf("expected exit 4 on Athena error, got %d (err=%v, stderr=%q)", res.code, res.err, res.stderr)
		}
		if !strings.Contains(res.stderr, "runtime Athena Flow Logs query failed") {
			t.Fatalf("expected Athena failure warning on stderr, got %q", res.stderr)
		}
		rep := decodeReport(t, res.stdout)
		if chk, ok := findCheck(rep, "TT-NET-003"); !ok || chk.Status != model.CheckFailed {
			t.Fatalf("expected TT-NET-003 failed, got %+v", chk)
		}
	})

	t.Run("skip_s3_and_athena_when_no_target_enis", func(t *testing.T) {
		mockS3 := loadMockLive(t, fixturePath(t, "ambiguous-rds-eni", "live.json"))
		mockS3.s3 = &fakeS3{}
		resS3 := runCLI(t, mockS3.factory(),
			"analyze", "--live", "--no-config",
			"--runtime-s3-bucket", "flow-logs-bucket",
			"-o", "json", "--no-timestamp",
		)
		if mockS3.s3.listCalled {
			t.Fatalf("expected S3 ListObjectsV2 NOT to be called when no unambiguous target ENIs exist")
		}
		if !strings.Contains(resS3.stderr, "no unambiguously resolved target ENIs") {
			t.Fatalf("expected stderr warning about skipped S3 query, got %q", resS3.stderr)
		}

		mockAthena := loadMockLive(t, fixturePath(t, "ambiguous-rds-eni", "live.json"))
		mockAthena.athena = &fakeAthena{}
		resAthena := runCLI(t, mockAthena.factory(),
			"analyze", "--live", "--no-config",
			"--runtime-athena-database", "flow_db",
			"--runtime-athena-table", "vpc_flows",
			"-o", "json", "--no-timestamp",
		)
		if mockAthena.athena.startCalled {
			t.Fatalf("expected Athena StartQueryExecution NOT to be called when no unambiguous target ENIs exist")
		}
		if !strings.Contains(resAthena.stderr, "no unambiguously resolved target ENIs") {
			t.Fatalf("expected stderr warning about skipped Athena query, got %q", resAthena.stderr)
		}
	})

	t.Run("runtime_flag_validation_exits_2", func(t *testing.T) {
		plan := fixturePath(t, "exposed-rds", "plan.json")
		evPath := fixturePath(t, "exposed-rds", "runtime-evidence.json")
		cases := []struct {
			name string
			args []string
		}{
			{
				name: "s3_and_cw_conflict",
				args: []string{"compare", plan, "--live", "--runtime-s3-bucket", "bkt", "--runtime-cw-log-group", "/aws/vpc/flows"},
			},
			{
				name: "s3_and_athena_conflict",
				args: []string{"compare", plan, "--live", "--runtime-s3-bucket", "bkt", "--runtime-athena-database", "db", "--runtime-athena-table", "tbl"},
			},
			{
				name: "evidence_and_athena_conflict",
				args: []string{"compare", plan, "--live", "--runtime-evidence", evPath, "--runtime-athena-database", "db", "--runtime-athena-table", "tbl"},
			},
			{
				name: "athena_db_without_table",
				args: []string{"compare", plan, "--live", "--runtime-athena-database", "db"},
			},
			{
				name: "athena_table_without_db",
				args: []string{"compare", plan, "--live", "--runtime-athena-table", "tbl"},
			},
			{
				name: "s3_without_live",
				args: []string{"compare", plan, "--runtime-s3-bucket", "bkt"},
			},
			{
				name: "athena_without_live",
				args: []string{"compare", plan, "--runtime-athena-database", "db", "--runtime-athena-table", "tbl"},
			},
			{
				name: "invalid_s3_uri",
				args: []string{"compare", plan, "--live", "--runtime-s3-bucket", "http://bad-scheme/prefix"},
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				res := runCLI(t, panicFactory, tc.args...)
				if res.code != model.ExitInvalidInput {
					t.Fatalf("%s: expected exit 2, got %d (err=%v)", tc.name, res.code, res.err)
				}
			})
		}
	})
}

func TestCompareLiveScopesVPCFromNACLLBAndTargetGroup(t *testing.T) {
	dir := t.TempDir()
	planPath := filepath.Join(dir, "plan.json")
	const planJSON = `{
		"format_version": "1.2",
		"planned_values": {
			"root_module": {
				"resources": [
					{
						"address": "aws_network_acl.n1",
						"mode": "managed",
						"type": "aws_network_acl",
						"name": "n1",
						"values": {"id": "acl-v1", "vpc_id": "vpc-nacl01"}
					},
					{
						"address": "aws_lb.l1",
						"mode": "managed",
						"type": "aws_lb",
						"name": "l1",
						"values": {"id": "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/l1/1111", "arn": "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/l1/1111", "vpc_id": "vpc-lb01", "internal": true}
					},
					{
						"address": "aws_lb_target_group.t1",
						"mode": "managed",
						"type": "aws_lb_target_group",
						"name": "t1",
						"values": {"id": "arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/t1/2222", "arn": "arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/t1/2222", "vpc_id": "vpc-tg01", "port": 80, "protocol": "HTTP"}
					}
				]
			}
		}
	}`
	if err := os.WriteFile(planPath, []byte(planJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	mock := &mockLiveHarness{
		region: "us-east-1",
		sts:    &fakeSTS{accountID: "123456789012", arn: "arn:aws:iam::123456789012:user/terratrack-test"},
		ec2:    &fakeEC2{data: mockLiveFile{AccountID: "123456789012", Region: "us-east-1"}},
		rds:    &fakeRDS{},
		cw:     &fakeCWLogs{},
	}

	res := runCLI(t, mock.factory(), "compare", planPath, "--live", "--no-config", "-o", "json", "--no-timestamp")
	if res.code != model.ExitClean {
		t.Fatalf("expected exit 0, got %d (err=%v, stderr=%q)", res.code, res.err, res.stderr)
	}
	want := []string{"vpc-lb01", "vpc-nacl01", "vpc-tg01"}
	if !slices.Equal(mock.ec2.lastVPCFilter, want) {
		t.Fatalf("DescribeVpcs filter = %v, want %v", mock.ec2.lastVPCFilter, want)
	}
}
