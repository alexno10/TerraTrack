package integration_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs"
	cwtypes "github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs/types"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/aws-sdk-go-v2/service/rds"
	rdstypes "github.com/aws/aws-sdk-go-v2/service/rds/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/smithy-go"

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
	reportFiles, err := filepath.Glob(filepath.Join(root, "internal", "report", "*.go"))
	if err != nil || len(reportFiles) == 0 {
		t.Fatalf("glob report files: %v (count=%d)", err, len(reportFiles))
	}
	for _, f := range reportFiles {
		checkNoAWSImports(t, f)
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
		return &aws.Clients{
			STS:    h.sts,
			EC2:    h.ec2,
			RDS:    h.rds,
			CWLogs: h.cw,
			Region: reg,
		}, nil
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
