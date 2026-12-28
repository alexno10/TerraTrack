package report_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/alexno10/TerraTrack/internal/model"
	"github.com/alexno10/TerraTrack/internal/report"
)

type parsedSARIF struct {
	Schema  string `json:"$schema"`
	Version string `json:"version"`
	Runs    []struct {
		Tool struct {
			Driver struct {
				Name           string `json:"name"`
				Version        string `json:"version"`
				InformationURI string `json:"informationUri"`
				Rules          []struct {
					ID               string `json:"id"`
					Name             string `json:"name"`
					ShortDescription struct {
						Text string `json:"text"`
					} `json:"shortDescription"`
					FullDescription struct {
						Text string `json:"text"`
					} `json:"fullDescription"`
					HelpURI              string `json:"helpUri"`
					DefaultConfiguration struct {
						Level string `json:"level"`
					} `json:"defaultConfiguration"`
					Properties struct {
						Tags             []string `json:"tags"`
						SecuritySeverity string   `json:"security-severity"`
					} `json:"properties"`
				} `json:"rules"`
			} `json:"driver"`
		} `json:"tool"`
		Invocations []struct {
			ExecutionSuccessful        bool   `json:"executionSuccessful"`
			EndTimeUTC                 string `json:"endTimeUtc"`
			ToolExecutionNotifications []struct {
				Level   string `json:"level"`
				Message struct {
					Text string `json:"text"`
				} `json:"message"`
				AssociatedRule *struct {
					ID    string `json:"id"`
					Index *int   `json:"index"`
				} `json:"associatedRule"`
			} `json:"toolExecutionNotifications"`
		} `json:"invocations"`
		Results []struct {
			RuleID    string `json:"ruleId"`
			RuleIndex *int   `json:"ruleIndex"`
			Level     string `json:"level"`
			Message   struct {
				Text string `json:"text"`
			} `json:"message"`
			Locations []struct {
				PhysicalLocation struct {
					ArtifactLocation struct {
						URI string `json:"uri"`
					} `json:"artifactLocation"`
					Region struct {
						StartLine int `json:"startLine"`
					} `json:"region"`
				} `json:"physicalLocation"`
				LogicalLocations []struct {
					Name               string `json:"name"`
					FullyQualifiedName string `json:"fullyQualifiedName"`
					Kind               string `json:"kind"`
				} `json:"logicalLocations"`
			} `json:"locations"`
			PartialFingerprints map[string]string `json:"partialFingerprints"`
			Suppressions        []struct {
				Kind          string `json:"kind"`
				Status        string `json:"status"`
				Justification string `json:"justification"`
			} `json:"suppressions"`
			Properties struct {
				Severity           string               `json:"severity"`
				VerificationStatus string               `json:"verification_status"`
				SecuritySeverity   string               `json:"security-severity"`
				Supersedes         []string             `json:"supersedes"`
				RelatedFindings    []string             `json:"related_findings"`
				Evidence           model.EvidenceBundle `json:"evidence"`
			} `json:"properties"`
		} `json:"results"`
	} `json:"runs"`
}

func sampleReportWithSuppressions(reversed bool) *model.Report {
	rep := sampleReport(reversed)
	rep.Tool.Version = "0.2.0"
	rep.Inputs.Config = ".terratrack.yaml"
	suppressed := []model.SuppressedFinding{
		{
			Finding: model.Finding{
				ID:                 "TT-NET-002",
				Title:              "Mitigated SG rule",
				Severity:           model.SeverityLow,
				VerificationStatus: model.VerificationInferred,
				Supersedes:         []string{},
				RelatedFindings:    []string{"TT-DRIFT-002", "TT-DRIFT-001"},
				Resource: model.ResourceRef{
					TerraformAddress: "aws_security_group.internal",
					CloudID:          "sg-internal",
					Type:             "aws_security_group",
				},
				Evidence: model.EvidenceBundle{
					Declared: "0.0.0.0/0 -> tcp/5432 in private subnet",
				},
				Remediation: "Restrict CIDR to VPC subnet range.",
			},
			RuleID:  "TT-NET-002",
			Pattern: "aws_security_group.internal",
			Reason:  "Accepted private-subnet defense-in-depth exception",
			Expires: "2027-01-31",
		},
		{
			Finding: model.Finding{
				ID:                 "TT-OBS-001",
				Title:              "Flow Logs disabled",
				Severity:           model.SeverityMedium,
				VerificationStatus: model.VerificationConfirmed,
				Resource: model.ResourceRef{
					CloudID: "vpc-012345",
					Type:    "aws_vpc",
				},
				Evidence: model.EvidenceBundle{
					Live: "no active ALL or ACCEPT flow log on vpc-012345",
				},
				Remediation: "Enable VPC Flow Logs.",
			},
			RuleID:  "TT-OBS-001",
			Pattern: "vpc-*",
			Reason:  "Legacy sandbox VPC",
			Expires: "2026-12-31",
		},
	}
	warnings := []string{
		"expired suppression for TT-NET-001 on aws_db_instance.old (expired 2026-01-01): legacy",
		"expired suppression for TT-DRIFT-001 on aws_instance.bastion (expired 2026-02-01): temp",
	}
	if reversed {
		suppressed = []model.SuppressedFinding{suppressed[1], suppressed[0]}
		suppressed[1].Finding.RelatedFindings = []string{"TT-DRIFT-001", "TT-DRIFT-002"}
		warnings = []string{warnings[1], warnings[0]}
	}
	rep.SuppressedFindings = suppressed
	rep.Summary.SuppressedTotal = len(suppressed)
	rep.Warnings = warnings
	return rep
}

func TestWriteSARIFSchemaDeterminismAndImmutability(t *testing.T) {
	repA := sampleReportWithSuppressions(false)
	repB := sampleReportWithSuppressions(true)

	var bufA, bufB bytes.Buffer
	if err := report.WriteSARIF(&bufA, repA, true); err != nil {
		t.Fatalf("WriteSARIF(repA): %v", err)
	}
	if err := report.WriteSARIF(&bufB, repB, true); err != nil {
		t.Fatalf("WriteSARIF(repB): %v", err)
	}

	if !bytes.Equal(bufA.Bytes(), bufB.Bytes()) {
		t.Fatalf("expected byte-identical SARIF output:\n--- A ---\n%s\n--- B ---\n%s", bufA.String(), bufB.String())
	}
	if !strings.HasSuffix(bufA.String(), "\n") {
		t.Fatal("expected trailing newline in SARIF output")
	}
	if !strings.Contains(bufA.String(), "<10.0.0.0/8 & internal>") {
		t.Fatalf("expected unescaped HTML characters in SARIF output")
	}

	// Verify caller report was not mutated.
	if repA.Checks[0].ID != "TT-DRIFT-001" || repA.Findings[0].ID != "TT-NET-001" {
		t.Fatalf("expected caller Checks and Findings untouched")
	}
	if repA.SuppressedFindings[0].RuleID != "TT-NET-002" || repA.SuppressedFindings[0].Finding.RelatedFindings[0] != "TT-DRIFT-002" {
		t.Fatalf("expected caller SuppressedFindings untouched, got %+v", repA.SuppressedFindings[0])
	}
	if !strings.Contains(repA.Warnings[0], "TT-NET-001") {
		t.Fatalf("expected caller Warnings order untouched, got %v", repA.Warnings)
	}

	var doc parsedSARIF
	if err := json.Unmarshal(bufA.Bytes(), &doc); err != nil {
		t.Fatalf("unmarshal SARIF: %v", err)
	}

	if doc.Schema != "https://json.schemastore.org/sarif-2.1.0.json" {
		t.Fatalf("$schema = %q", doc.Schema)
	}
	if doc.Version != "2.1.0" {
		t.Fatalf("version = %q, want 2.1.0", doc.Version)
	}
	if len(doc.Runs) != 1 {
		t.Fatalf("len(runs) = %d, want 1", len(doc.Runs))
	}

	run := doc.Runs[0]
	if run.Tool.Driver.Name != "TerraTrack" || run.Tool.Driver.Version != "0.2.0" || run.Tool.Driver.InformationURI != "https://github.com/alexno10/TerraTrack" {
		t.Fatalf("unexpected driver metadata: %+v", run.Tool.Driver)
	}

	wantRuleIDs := []string{
		"TT-DRIFT-001", "TT-DRIFT-002", "TT-DRIFT-003",
		"TT-NET-001", "TT-NET-002", "TT-NET-003", "TT-NET-004",
		"TT-OBS-001",
	}
	if len(run.Tool.Driver.Rules) != len(wantRuleIDs) {
		t.Fatalf("len(rules) = %d, want %d", len(run.Tool.Driver.Rules), len(wantRuleIDs))
	}
	for i, r := range run.Tool.Driver.Rules {
		if r.ID != wantRuleIDs[i] {
			t.Fatalf("rules[%d].id = %q, want %q", i, r.ID, wantRuleIDs[i])
		}
		if r.Name == "" || r.ShortDescription.Text == "" || r.FullDescription.Text == "" {
			t.Fatalf("rules[%d] missing required text fields: %+v", i, r)
		}
		wantHelp := "https://github.com/alexno10/TerraTrack/blob/main/docs/rules.md#" + strings.ToLower(r.ID)
		if r.HelpURI != wantHelp {
			t.Fatalf("rules[%d].helpUri = %q, want %q", i, r.HelpURI, wantHelp)
		}
		if r.DefaultConfiguration.Level == "" || r.Properties.SecuritySeverity == "" {
			t.Fatalf("rules[%d] missing level/security-severity: %+v", i, r)
		}
		if !slices.Contains(r.Properties.Tags, "security") || !slices.Contains(r.Properties.Tags, "aws") || !slices.Contains(r.Properties.Tags, "terraform") {
			t.Fatalf("rules[%d] missing core tags: %v", i, r.Properties.Tags)
		}
	}

	// Verify invocations (noTimestamp=true omits endTimeUtc).
	if len(run.Invocations) != 1 {
		t.Fatalf("len(invocations) = %d, want 1", len(run.Invocations))
	}
	inv := run.Invocations[0]
	if inv.ExecutionSuccessful {
		t.Fatal("expected executionSuccessful=false when TT-NET-001 check failed")
	}
	if inv.EndTimeUTC != "" {
		t.Fatalf("expected endTimeUtc omitted when noTimestamp=true, got %q", inv.EndTimeUTC)
	}
	if len(inv.ToolExecutionNotifications) != 3 {
		t.Fatalf("len(toolExecutionNotifications) = %d, want 3 (1 failed check + 2 warnings)", len(inv.ToolExecutionNotifications))
	}
	if inv.ToolExecutionNotifications[0].Level != "error" || !strings.Contains(inv.ToolExecutionNotifications[0].Message.Text, "TT-NET-001") {
		t.Fatalf("unexpected failed check notification: %+v", inv.ToolExecutionNotifications[0])
	}
	if inv.ToolExecutionNotifications[0].AssociatedRule == nil || inv.ToolExecutionNotifications[0].AssociatedRule.ID != "TT-NET-001" {
		t.Fatalf("expected associatedRule TT-NET-001, got %+v", inv.ToolExecutionNotifications[0].AssociatedRule)
	}
	if inv.ToolExecutionNotifications[1].Level != "warning" || inv.ToolExecutionNotifications[2].Level != "warning" {
		t.Fatalf("expected warning notifications, got %+v", inv.ToolExecutionNotifications[1:])
	}

	// Verify active + suppressed results (2 active + 2 suppressed = 4).
	if len(run.Results) != 4 {
		t.Fatalf("len(results) = %d, want 4", len(run.Results))
	}
	first := run.Results[0]
	if first.RuleID != "TT-NET-003" || first.Level != "error" || first.Properties.SecuritySeverity != "9.5" {
		t.Fatalf("unexpected first result: %+v", first)
	}
	if first.RuleIndex == nil || *first.RuleIndex != 5 {
		t.Fatalf("expected ruleIndex 5 for TT-NET-003, got %v", first.RuleIndex)
	}
	if len(first.Suppressions) != 0 {
		t.Fatalf("expected active finding to have no suppressions, got %+v", first.Suppressions)
	}
	for _, want := range []string{
		"Database exposed to internet",
		"confirmed",
		"publicly_accessible=true",
		"live sg-db permits 0.0.0.0/0 -> tcp/5432",
		"12 packets from 198.51.100.10 -> tcp/5432",
		"Disable public accessibility",
	} {
		if !strings.Contains(first.Message.Text, want) {
			t.Fatalf("expected result message to contain %q, got:\n%s", want, first.Message.Text)
		}
	}
	if !slices.Equal(first.Properties.Supersedes, []string{"TT-NET-001", "TT-NET-005"}) {
		t.Fatalf("unexpected supersedes: %v", first.Properties.Supersedes)
	}
	if !slices.Equal(first.Properties.RelatedFindings, []string{"TT-OBS-002"}) {
		t.Fatalf("unexpected related_findings: %v", first.Properties.RelatedFindings)
	}
	wantSum := sha256.Sum256([]byte("TT-NET-003|aws_db_instance.primary|Database exposed to internet"))
	wantHash := hex.EncodeToString(wantSum[:])
	if got := first.PartialFingerprints["primaryLocationLineHash"]; got != wantHash {
		t.Fatalf("primaryLocationLineHash = %q, want %q", got, wantHash)
	}

	// Suppressed results appear after active results (sorted by severity: TT-OBS-001 medium, then TT-NET-002 low).
	suppRes0 := run.Results[2]
	if suppRes0.RuleID != "TT-OBS-001" || len(suppRes0.Suppressions) != 1 {
		t.Fatalf("unexpected suppressed result 0: %+v", suppRes0)
	}
	if suppRes0.Suppressions[0].Kind != "inSource" || suppRes0.Suppressions[0].Status != "accepted" ||
		suppRes0.Suppressions[0].Justification != "Legacy sandbox VPC (expires 2026-12-31)" {
		t.Fatalf("unexpected suppression metadata: %+v", suppRes0.Suppressions[0])
	}
	if suppRes0.Locations[0].LogicalLocations[0].FullyQualifiedName != "vpc-012345" ||
		suppRes0.Locations[0].LogicalLocations[0].Kind != "aws_vpc" {
		t.Fatalf("unexpected logical location for cloud-only resource: %+v", suppRes0.Locations[0].LogicalLocations[0])
	}

	// Verify noTimestamp=false emits endTimeUtc.
	var withTS bytes.Buffer
	if err := report.WriteSARIF(&withTS, repA, false); err != nil {
		t.Fatalf("WriteSARIF(noTimestamp=false): %v", err)
	}
	var docTS parsedSARIF
	if err := json.Unmarshal(withTS.Bytes(), &docTS); err != nil {
		t.Fatalf("unmarshal SARIF with timestamp: %v", err)
	}
	if docTS.Runs[0].Invocations[0].EndTimeUTC != "2026-12-24T14:30:00Z" {
		t.Fatalf("endTimeUtc = %q, want 2026-12-24T14:30:00Z", docTS.Runs[0].Invocations[0].EndTimeUTC)
	}
}

func TestWriteSARIFSeverityMappingsAndOverrides(t *testing.T) {
	rep := &model.Report{
		Mode: "scan",
		Inputs: model.InputsMeta{
			Plan: `testdata\fixtures\exposed-rds\plan.json`,
		},
		Findings: []model.Finding{
			{ID: "TT-NET-001", Title: "Crit", Severity: model.SeverityCritical, VerificationStatus: model.VerificationConfirmed, Resource: model.ResourceRef{TerraformAddress: "a"}},
			{ID: "TT-NET-002", Title: "Overridden High", Severity: model.SeverityHigh, VerificationStatus: model.VerificationInferred, Resource: model.ResourceRef{TerraformAddress: "b"}},
			{ID: "TT-NET-004", Title: "Med", Severity: model.SeverityMedium, VerificationStatus: model.VerificationNotVerified, Resource: model.ResourceRef{TerraformAddress: "c"}},
			{ID: "TT-DRIFT-001", Title: "Low", Severity: model.SeverityLow, VerificationStatus: model.VerificationInferred, Resource: model.ResourceRef{TerraformAddress: "d"}},
			{ID: "TT-OBS-001", Title: "Info", Severity: model.SeverityInfo, VerificationStatus: model.VerificationConfirmed, Resource: model.ResourceRef{TerraformAddress: "e"}},
		},
	}

	var buf bytes.Buffer
	if err := report.WriteSARIF(&buf, rep, true); err != nil {
		t.Fatalf("WriteSARIF: %v", err)
	}
	var doc parsedSARIF
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}

	if !doc.Runs[0].Invocations[0].ExecutionSuccessful {
		t.Fatal("expected executionSuccessful=true when no checks failed")
	}

	want := []struct {
		ruleID string
		level  string
		score  string
	}{
		{"TT-NET-001", "error", "9.5"},
		{"TT-NET-002", "error", "7.8"},
		{"TT-NET-004", "warning", "5.5"},
		{"TT-DRIFT-001", "note", "3.0"},
		{"TT-OBS-001", "note", "1.0"},
	}
	if len(doc.Runs[0].Results) != len(want) {
		t.Fatalf("len(results) = %d, want %d", len(doc.Runs[0].Results), len(want))
	}
	for i, w := range want {
		res := doc.Runs[0].Results[i]
		if res.RuleID != w.ruleID || res.Level != w.level || res.Properties.SecuritySeverity != w.score {
			t.Fatalf("result[%d] = (%s, %s, %s), want (%s, %s, %s)",
				i, res.RuleID, res.Level, res.Properties.SecuritySeverity, w.ruleID, w.level, w.score)
		}
		if res.Locations[0].PhysicalLocation.ArtifactLocation.URI != "testdata/fixtures/exposed-rds/plan.json" {
			t.Fatalf("expected forward-slash normalized URI, got %q", res.Locations[0].PhysicalLocation.ArtifactLocation.URI)
		}
		if res.Locations[0].PhysicalLocation.Region.StartLine != 1 {
			t.Fatalf("expected startLine=1, got %d", res.Locations[0].PhysicalLocation.Region.StartLine)
		}
	}
}

func TestWriteSARIFArtifactURIFallbacksAndEmptyResults(t *testing.T) {
	// State fallback when Plan is empty.
	stateRep := &model.Report{
		Mode:   "analyze",
		Inputs: model.InputsMeta{State: `.\env\terraform.tfstate`},
		Findings: []model.Finding{
			{ID: "TT-NET-001", Title: "SSH", Severity: model.SeverityHigh, Resource: model.ResourceRef{TerraformAddress: "aws_instance.web", Type: "aws_instance"}},
		},
	}
	var stateBuf bytes.Buffer
	if err := report.WriteSARIF(&stateBuf, stateRep, true); err != nil {
		t.Fatalf("WriteSARIF(state): %v", err)
	}
	var stateDoc parsedSARIF
	if err := json.Unmarshal(stateBuf.Bytes(), &stateDoc); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if got := stateDoc.Runs[0].Results[0].Locations[0].PhysicalLocation.ArtifactLocation.URI; got != "env/terraform.tfstate" {
		t.Fatalf("state URI = %q, want env/terraform.tfstate", got)
	}

	// Live-only fallback when Plan and State are empty.
	liveRep := &model.Report{
		Mode: "analyze",
		Findings: []model.Finding{
			{ID: "TT-NET-001", Title: "SSH", Severity: model.SeverityHigh, Resource: model.ResourceRef{CloudID: "i-0abc123", Type: "aws_instance"}},
		},
	}
	var liveBuf bytes.Buffer
	if err := report.WriteSARIF(&liveBuf, liveRep, true); err != nil {
		t.Fatalf("WriteSARIF(live): %v", err)
	}
	var liveDoc parsedSARIF
	if err := json.Unmarshal(liveBuf.Bytes(), &liveDoc); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if got := liveDoc.Runs[0].Results[0].Locations[0].PhysicalLocation.ArtifactLocation.URI; got != "terraform/i-0abc123" {
		t.Fatalf("live URI = %q, want terraform/i-0abc123", got)
	}

	// Empty findings report still emits "results": [].
	emptyRep := &model.Report{Mode: "scan"}
	var emptyBuf bytes.Buffer
	if err := report.WriteSARIF(&emptyBuf, emptyRep, true); err != nil {
		t.Fatalf("WriteSARIF(empty): %v", err)
	}
	if !strings.Contains(emptyBuf.String(), `"results": []`) {
		t.Fatalf("expected empty results JSON array, got:\n%s", emptyBuf.String())
	}
}

func TestWriteSARIFNilGuards(t *testing.T) {
	var buf bytes.Buffer
	if err := report.WriteSARIF(nil, &model.Report{}, true); err == nil {
		t.Fatal("expected error for nil writer")
	}
	if err := report.WriteSARIF(&buf, nil, true); err == nil {
		t.Fatal("expected error for nil report")
	}
}
