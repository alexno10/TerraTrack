package report_test

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/alexno10/TerraTrack/internal/model"
	"github.com/alexno10/TerraTrack/internal/report"
)

func sampleReport(reversed bool) *model.Report {
	checks := []model.CheckResult{
		{ID: "TT-DRIFT-001", Status: model.CheckCompleted, Message: "no drift"},
		{ID: "TT-OBS-001", Status: model.CheckSkipped, Message: "runtime disabled"},
		{ID: "TT-NET-001", Status: model.CheckFailed, Message: ""},
	}
	findings := []model.Finding{
		{
			ID:                 "TT-NET-001",
			Title:              "Public SSH ingress",
			Severity:           model.SeverityHigh,
			VerificationStatus: model.VerificationInferred,
			Supersedes:         []string{},
			RelatedFindings:    []string{"TT-NET-004", "TT-NET-002"},
			Resource: model.ResourceRef{
				TerraformAddress: "aws_security_group.web",
				CloudID:          "sg-web",
				Type:             "aws_security_group",
			},
			Evidence: model.EvidenceBundle{
				Declared: "0.0.0.0/0 -> tcp/22",
				State:    "state sg-web allows 0.0.0.0/0 -> tcp/22",
			},
			Remediation: "Restrict tcp/22 to bastion or VPN CIDR (<10.0.0.0/8 & internal>).",
		},
		{
			ID:                 "TT-NET-003",
			Title:              "Database exposed to internet",
			Severity:           model.SeverityCritical,
			VerificationStatus: model.VerificationConfirmed,
			Supersedes:         []string{"TT-NET-005", "TT-NET-001"},
			RelatedFindings:    []string{"TT-OBS-002"},
			Resource: model.ResourceRef{
				TerraformAddress: "aws_db_instance.primary",
				CloudID:          "db-primary",
				Type:             "aws_db_instance",
			},
			Evidence: model.EvidenceBundle{
				Declared: "publicly_accessible=true",
				State:    "state publicly_accessible=true",
				Live:     "live sg-db permits 0.0.0.0/0 -> tcp/5432",
				Runtime:  "12 packets from 198.51.100.10 -> tcp/5432",
			},
			Remediation: "Disable public accessibility and restrict security group ingress.",
		},
	}

	if reversed {
		checks = []model.CheckResult{checks[2], checks[1], checks[0]}
		findings = []model.Finding{findings[1], findings[0]}
		findings[0].Supersedes = []string{"TT-NET-001", "TT-NET-005"}
		findings[1].RelatedFindings = []string{"TT-NET-002", "TT-NET-004"}
	}

	return &model.Report{
		Tool:      model.ToolInfo{Name: "terratrack", Version: "0.1.0"},
		Timestamp: "2026-12-24T14:30:00Z",
		Mode:      "compare",
		Inputs: model.InputsMeta{
			Plan:        "tfplan.json",
			State:       "terraform.tfstate",
			StateSource: "local",
			LiveAWS: model.LiveAWSMeta{
				Enabled:   true,
				Region:    "us-east-1",
				AccountID: "123456789012",
			},
			RuntimeEvidence: model.RuntimeMeta{
				Enabled:     true,
				Source:      "aws_vpc_flow_logs",
				WindowHours: 24,
			},
		},
		Summary: model.Summary{
			FindingsTotal: 2,
			BySeverity: model.SeveritySummary{
				Critical: 1,
				High:     1,
			},
			ByVerification: model.VerificationSummary{
				Confirmed: 1,
				Inferred:  1,
			},
			Checks: model.CheckSummary{
				Completed: 1,
				Skipped:   1,
				Failed:    1,
			},
		},
		Checks:   checks,
		Findings: findings,
	}
}

func TestWriteJSONSchemaAndByteIdenticalDeterminism(t *testing.T) {
	repA := sampleReport(false)
	repB := sampleReport(true)

	var bufA, bufB bytes.Buffer
	if err := report.WriteJSON(&bufA, repA, true); err != nil {
		t.Fatalf("WriteJSON(repA): %v", err)
	}
	if err := report.WriteJSON(&bufB, repB, true); err != nil {
		t.Fatalf("WriteJSON(repB): %v", err)
	}

	if !bytes.Equal(bufA.Bytes(), bufB.Bytes()) {
		t.Fatalf("expected byte-identical JSON output:\n--- A ---\n%s\n--- B ---\n%s", bufA.String(), bufB.String())
	}

	raw := bufA.String()
	if !strings.HasSuffix(raw, "\n") {
		t.Fatalf("expected trailing newline in JSON output")
	}
	if !strings.Contains(raw, "\n  \"schema_version\": \"v1\"") {
		t.Fatalf("expected indented JSON with schema_version v1, got:\n%s", raw)
	}
	if strings.Contains(raw, "<10.0.0.0/8 & internal>") == false {
		t.Fatalf("expected SetEscapeHTML(false) to preserve < and &, got:\n%s", raw)
	}

	var decoded map[string]any
	if err := json.Unmarshal(bufA.Bytes(), &decoded); err != nil {
		t.Fatalf("unmarshal JSON: %v", err)
	}
	if got := decoded["schema_version"]; got != "v1" {
		t.Fatalf("schema_version = %v, want v1", got)
	}
	if _, exists := decoded["timestamp"]; exists {
		t.Fatalf("expected timestamp to be omitted when noTimestamp=true")
	}

	findings, ok := decoded["findings"].([]any)
	if !ok || len(findings) != 2 {
		t.Fatalf("expected 2 findings, got %T (%v)", decoded["findings"], decoded["findings"])
	}
	first := findings[0].(map[string]any)
	if first["id"] != "TT-NET-003" {
		t.Fatalf("expected critical TT-NET-003 first, got %v", first["id"])
	}
	ev := first["evidence"].(map[string]any)
	if ev["state"] != "state publicly_accessible=true" {
		t.Fatalf("expected evidence.state serialized, got %v", ev["state"])
	}

	if repA.SchemaVersion != "" {
		t.Fatalf("expected caller SchemaVersion untouched, got %q", repA.SchemaVersion)
	}
	if repA.Timestamp != "2026-12-24T14:30:00Z" {
		t.Fatalf("expected caller Timestamp untouched, got %q", repA.Timestamp)
	}
	if repA.Checks[0].ID != "TT-DRIFT-001" || repA.Checks[1].ID != "TT-OBS-001" {
		t.Fatalf("expected caller Checks order untouched, got %+v", repA.Checks)
	}
	if repA.Findings[0].ID != "TT-NET-001" {
		t.Fatalf("expected caller Findings order untouched, got %+v", repA.Findings)
	}
	if repA.Findings[1].Supersedes[0] != "TT-NET-005" {
		t.Fatalf("expected caller Supersedes untouched, got %+v", repA.Findings[1].Supersedes)
	}
	if repA.Findings[0].RelatedFindings[0] != "TT-NET-004" {
		t.Fatalf("expected caller RelatedFindings untouched, got %+v", repA.Findings[0].RelatedFindings)
	}

	var withTS bytes.Buffer
	if err := report.WriteJSON(&withTS, repA, false); err != nil {
		t.Fatalf("WriteJSON(noTimestamp=false): %v", err)
	}
	if !strings.Contains(withTS.String(), `"timestamp": "2026-12-24T14:30:00Z"`) {
		t.Fatalf("expected timestamp preserved when noTimestamp=false, got:\n%s", withTS.String())
	}
}

func TestWriteTextModesAndNoColor(t *testing.T) {
	rep := sampleReport(false)

	var fullBuf bytes.Buffer
	if err := report.WriteText(&fullBuf, rep, report.TextOptions{Compact: false, NoColor: true}); err != nil {
		t.Fatalf("WriteText(full): %v", err)
	}
	full := fullBuf.String()
	if strings.Contains(full, "\x1b[") {
		t.Fatalf("expected zero ANSI escape sequences when NoColor=true, got:\n%q", full)
	}
	for _, want := range []string{
		"compare",
		"tfplan.json",
		"terraform.tfstate",
		"us-east-1",
		"123456789012",
		"aws_vpc_flow_logs",
		"findings_total: 2",
		"critical=1",
		"high=1",
		"confirmed=1",
		"inferred=1",
		"completed=1",
		"skipped=1",
		"failed=1",
		"TT-DRIFT-001",
		"no drift",
		"TT-OBS-001",
		"runtime disabled",
		"TT-NET-001",
		"CRITICAL",
		"HIGH",
		"confirmed",
		"inferred",
		"aws_db_instance.primary",
		"db-primary",
		"supersedes: TT-NET-001, TT-NET-005",
		"related_findings: TT-OBS-002",
		"declared: publicly_accessible=true",
		"state: state publicly_accessible=true",
		"live: live sg-db permits 0.0.0.0/0 -> tcp/5432",
		"runtime: 12 packets from 198.51.100.10 -> tcp/5432",
		"remediation: Disable public accessibility and restrict security group ingress.",
	} {
		if !strings.Contains(full, want) {
			t.Fatalf("expected default text output to contain %q, got:\n%s", want, full)
		}
	}
	if strings.Index(full, "TT-NET-003") > strings.Index(full, "aws_security_group.web") {
		t.Fatalf("expected deterministic sorting to place CRITICAL TT-NET-003 before HIGH finding:\n%s", full)
	}
	if rep.Findings[0].ID != "TT-NET-001" {
		t.Fatalf("expected WriteText not to mutate caller Findings slice")
	}

	rep.Findings[0].Title = "Public SSH\ningress"
	var compactBuf bytes.Buffer
	if err := report.WriteText(&compactBuf, rep, report.TextOptions{Compact: true, NoColor: true}); err != nil {
		t.Fatalf("WriteText(compact): %v", err)
	}
	compact := compactBuf.String()
	if strings.Contains(compact, "\x1b[") {
		t.Fatalf("expected zero ANSI escape sequences in compact NoColor output, got %q", compact)
	}
	lines := strings.Split(strings.TrimSuffix(compact, "\n"), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 compact lines, got %d:\n%s", len(lines), compact)
	}
	if !strings.Contains(lines[0], "CRITICAL") || !strings.Contains(lines[0], "TT-NET-003") ||
		!strings.Contains(lines[0], "confirmed") || !strings.Contains(lines[0], "aws_db_instance.primary") ||
		!strings.Contains(lines[0], "Database exposed to internet") {
		t.Fatalf("unexpected first compact line: %q", lines[0])
	}
	if !strings.Contains(lines[1], "HIGH") || !strings.Contains(lines[1], "TT-NET-001") ||
		!strings.Contains(lines[1], "inferred") || !strings.Contains(lines[1], "aws_security_group.web") ||
		!strings.Contains(lines[1], "Public SSH ingress") {
		t.Fatalf("unexpected second compact line: %q", lines[1])
	}

	empty := &model.Report{Mode: "scan"}
	var emptyBuf bytes.Buffer
	if err := report.WriteText(&emptyBuf, empty, report.TextOptions{Compact: true, NoColor: true}); err != nil {
		t.Fatalf("WriteText(compact empty): %v", err)
	}
	emptyLines := strings.Split(strings.TrimSuffix(emptyBuf.String(), "\n"), "\n")
	if len(emptyLines) != 1 || !strings.Contains(emptyLines[0], "0 findings") {
		t.Fatalf("expected single summary line for 0 findings, got %q", emptyBuf.String())
	}
}

func TestWriteDoctorTextAndJSON(t *testing.T) {
	res := &model.DoctorResult{
		AccountID: "123456789012",
		ARN:       "arn:aws:iam::123456789012:role/terratrack-readonly",
		Region:    "us-west-2",
		Probes: []model.ProbeResult{
			{Action: "sts:GetCallerIdentity", Status: "ok"},
			{Action: "ec2:DescribeFlowLogs", Status: "access_denied", Message: "AccessDenied: not authorized"},
		},
		AllOK:           false,
		HasAccessDenied: true,
	}

	var jsonBuf bytes.Buffer
	if err := report.WriteDoctorJSON(&jsonBuf, res); err != nil {
		t.Fatalf("WriteDoctorJSON: %v", err)
	}
	if !strings.HasSuffix(jsonBuf.String(), "\n") {
		t.Fatalf("expected trailing newline in doctor JSON")
	}
	var decoded model.DoctorResult
	if err := json.Unmarshal(jsonBuf.Bytes(), &decoded); err != nil {
		t.Fatalf("unmarshal doctor JSON: %v", err)
	}
	if decoded.AccountID != res.AccountID || !decoded.HasAccessDenied || decoded.AllOK || len(decoded.Probes) != 2 {
		t.Fatalf("unexpected decoded doctor JSON: %+v", decoded)
	}
	if decoded.Probes[0].Status != "ok" || decoded.Probes[1].Status != "access_denied" {
		t.Fatalf("unexpected decoded probes: %+v", decoded.Probes)
	}

	nilProbes := &model.DoctorResult{Region: "eu-west-1", AllOK: true}
	var nilProbesBuf bytes.Buffer
	if err := report.WriteDoctorJSON(&nilProbesBuf, nilProbes); err != nil {
		t.Fatalf("WriteDoctorJSON(nil probes): %v", err)
	}
	if !strings.Contains(nilProbesBuf.String(), `"probes": []`) {
		t.Fatalf("expected empty probes array, got:\n%s", nilProbesBuf.String())
	}
	if nilProbes.Probes != nil {
		t.Fatalf("expected caller nil Probes slice untouched")
	}

	var textBuf bytes.Buffer
	if err := report.WriteDoctorText(&textBuf, res, true); err != nil {
		t.Fatalf("WriteDoctorText: %v", err)
	}
	text := textBuf.String()
	if strings.Contains(text, "\x1b[") {
		t.Fatalf("expected zero ANSI escape sequences when noColor=true, got %q", text)
	}
	for _, want := range []string{
		"123456789012",
		"arn:aws:iam::123456789012:role/terratrack-readonly",
		"us-west-2",
		"sts:GetCallerIdentity",
		"ok",
		"ec2:DescribeFlowLogs",
		"access_denied",
		"AccessDenied: not authorized",
		"ready: false",
		"access_denied: true",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("expected doctor text to contain %q, got:\n%s", want, text)
		}
	}
}

func TestNilGuards(t *testing.T) {
	var buf bytes.Buffer
	rep := &model.Report{}
	doc := &model.DoctorResult{}

	if err := report.WriteJSON(nil, rep, true); err == nil {
		t.Fatal("expected error for nil writer in WriteJSON")
	}
	if err := report.WriteJSON(&buf, nil, true); err == nil {
		t.Fatal("expected error for nil report in WriteJSON")
	}
	if err := report.WriteText(nil, rep, report.TextOptions{}); err == nil {
		t.Fatal("expected error for nil writer in WriteText")
	}
	if err := report.WriteText(&buf, nil, report.TextOptions{}); err == nil {
		t.Fatal("expected error for nil report in WriteText")
	}
	if err := report.WriteDoctorJSON(nil, doc); err == nil {
		t.Fatal("expected error for nil writer in WriteDoctorJSON")
	}
	if err := report.WriteDoctorJSON(&buf, nil); err == nil {
		t.Fatal("expected error for nil doctor result in WriteDoctorJSON")
	}
	if err := report.WriteDoctorText(nil, doc, true); err == nil {
		t.Fatal("expected error for nil writer in WriteDoctorText")
	}
	if err := report.WriteDoctorText(&buf, nil, true); err == nil {
		t.Fatal("expected error for nil doctor result in WriteDoctorText")
	}
}

func TestWriteJSONAndTextWithSuppressionsConfigAndWarnings(t *testing.T) {
	repA := sampleReportWithSuppressions(false)
	repB := sampleReportWithSuppressions(true)

	var jsonA, jsonB bytes.Buffer
	if err := report.WriteJSON(&jsonA, repA, true); err != nil {
		t.Fatalf("WriteJSON(repA): %v", err)
	}
	if err := report.WriteJSON(&jsonB, repB, true); err != nil {
		t.Fatalf("WriteJSON(repB): %v", err)
	}
	if !bytes.Equal(jsonA.Bytes(), jsonB.Bytes()) {
		t.Fatalf("expected byte-identical JSON with suppressions and warnings:\n--- A ---\n%s\n--- B ---\n%s", jsonA.String(), jsonB.String())
	}

	// Verify caller SuppressedFindings and Warnings were not mutated.
	if repA.SuppressedFindings[0].RuleID != "TT-NET-002" {
		t.Fatalf("expected caller SuppressedFindings order untouched, got %+v", repA.SuppressedFindings[0])
	}
	if repA.SuppressedFindings[0].Finding.RelatedFindings[0] != "TT-DRIFT-002" {
		t.Fatalf("expected caller SuppressedFindings nested RelatedFindings untouched, got %v", repA.SuppressedFindings[0].Finding.RelatedFindings)
	}
	if !strings.Contains(repA.Warnings[0], "TT-NET-001") {
		t.Fatalf("expected caller Warnings order untouched, got %v", repA.Warnings)
	}

	var textBuf bytes.Buffer
	if err := report.WriteText(&textBuf, repA, report.TextOptions{NoColor: true}); err != nil {
		t.Fatalf("WriteText: %v", err)
	}
	text := textBuf.String()
	for _, want := range []string{
		"  config: .terratrack.yaml",
		"  suppressed_total: 2",
		"Suppressed Findings:",
		"[SUPPRESSED] TT-NET-002 aws_security_group.internal (expires 2027-01-31): Accepted private-subnet defense-in-depth exception",
		"[SUPPRESSED] TT-OBS-001 vpc-012345 (expires 2026-12-31): Legacy sandbox VPC",
		"Warnings:",
		"expired suppression for TT-NET-001 on aws_db_instance.old (expired 2026-01-01): legacy",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("expected text output to contain %q, got:\n%s", want, text)
		}
	}

	// Ensure Suppressed Findings and Warnings still print when 0 active findings remain.
	allSuppressed := sampleReportWithSuppressions(false)
	allSuppressed.Findings = nil
	allSuppressed.Summary.FindingsTotal = 0
	var zeroActiveBuf bytes.Buffer
	if err := report.WriteText(&zeroActiveBuf, allSuppressed, report.TextOptions{NoColor: true}); err != nil {
		t.Fatalf("WriteText(all suppressed): %v", err)
	}
	zeroText := zeroActiveBuf.String()
	for _, want := range []string{
		"Findings:\n  (none)\n",
		"Suppressed Findings:",
		"[SUPPRESSED] TT-NET-002",
		"Warnings:",
	} {
		if !strings.Contains(zeroText, want) {
			t.Fatalf("expected zero-active text output to contain %q, got:\n%s", want, zeroText)
		}
	}

	// Ensure baseline report without Config/Suppressions/Warnings omits new sections.
	base := sampleReport(false)
	var baseBuf bytes.Buffer
	if err := report.WriteText(&baseBuf, base, report.TextOptions{NoColor: true}); err != nil {
		t.Fatalf("WriteText(base): %v", err)
	}
	baseText := baseBuf.String()
	for _, forbidden := range []string{"  config:", "suppressed_total:", "Suppressed Findings:", "Warnings:"} {
		if strings.Contains(baseText, forbidden) {
			t.Fatalf("expected baseline text output not to contain %q, got:\n%s", forbidden, baseText)
		}
	}
}
