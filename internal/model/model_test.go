package model_test

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/alexno10/TerraTrack/internal/model"
)

func TestNetworkUtilities(t *testing.T) {
	if got := model.NormalizeProtocol("-1"); got != "all" {
		t.Fatalf("want all, got %s", got)
	}
	if got := model.NormalizeProtocol("ALL"); got != "all" {
		t.Fatalf("want all, got %s", got)
	}
	if got := model.NormalizeProtocol("6"); got != "tcp" {
		t.Fatalf("want tcp, got %s", got)
	}
	if got := model.NormalizeProtocol("17"); got != "udp" {
		t.Fatalf("want udp, got %s", got)
	}
	if got := model.NormalizeProtocol("1"); got != "icmp" {
		t.Fatalf("want icmp, got %s", got)
	}
	if got := model.NormalizeProtocol("58"); got != "icmpv6" {
		t.Fatalf("want icmpv6, got %s", got)
	}
	if got := model.NormalizeProtocol(" TCP "); got != "tcp" {
		t.Fatalf("want tcp, got %s", got)
	}

	if got, err := model.NormalizeCIDR("10.0.1.5/24"); err != nil || got != "10.0.1.0/24" {
		t.Fatalf("NormalizeCIDR(10.0.1.5/24) = %q, %v", got, err)
	}
	if _, err := model.NormalizeCIDR("not-a-cidr"); err == nil {
		t.Fatal("expected error for invalid CIDR")
	}

	if !model.IsAnyCIDR("0.0.0.0/0") || !model.IsAnyCIDR("::/0") || model.IsAnyCIDR("10.0.0.0/8") || model.IsAnyCIDR("invalid") {
		t.Fatal("IsAnyCIDR classification mismatch")
	}

	if !model.IsBroadCIDR("0.0.0.0/0") || !model.IsBroadCIDR("10.0.0.0/16") || model.IsBroadCIDR("10.0.1.0/24") {
		t.Fatal("IPv4 broad CIDR classification mismatch")
	}
	if !model.IsBroadCIDR("::/0") || !model.IsBroadCIDR("2001:db8::/48") || model.IsBroadCIDR("2001:db8::/64") {
		t.Fatal("IPv6 broad CIDR classification mismatch")
	}
	if model.IsBroadCIDR("invalid") {
		t.Fatal("expected invalid CIDR not to be broad")
	}

	for _, priv := range []string{"10.0.0.5", "172.16.1.1", "192.168.1.1", "100.64.0.10", "169.254.169.254", "127.0.0.1", "0.0.0.0", "224.0.0.1", "fc00::1", "fe80::1", "::1", "::", "ff02::1", "::ffff:10.0.0.5", "invalid"} {
		if model.IsPublicIP(priv) {
			t.Fatalf("expected non-public IP: %s", priv)
		}
	}
	if !model.IsPublicIP("198.51.100.42") || !model.IsPublicIP("2606:4700:4700::1111") || !model.IsPublicIP("::ffff:198.51.100.42") {
		t.Fatal("expected public IPs to return true")
	}

	if d, err := model.ParseDurationDays("14d"); err != nil || d != 14*24*time.Hour {
		t.Fatalf("ParseDurationDays(14d) = %v, %v", d, err)
	}
	if d, err := model.ParseDurationDays("24h"); err != nil || d != 24*time.Hour {
		t.Fatalf("ParseDurationDays(24h) = %v, %v", d, err)
	}
	if _, err := model.ParseDurationDays("-1d"); err == nil {
		t.Fatal("expected error for negative day duration")
	}
	if _, err := model.ParseDurationDays(""); err == nil {
		t.Fatal("expected error for empty duration")
	}

	tier, ports := model.ClassifySensitivePort("tcp", 5000, 6000)
	if tier != model.Tier1 || len(ports) == 0 {
		t.Fatalf("expected Tier1 covering 5432, got %v %v", tier, ports)
	}
	tierAll, allPorts := model.ClassifySensitivePort("-1", 0, 0)
	if tierAll != model.Tier1 || len(allPorts) == 0 {
		t.Fatalf("expected Tier1 for wildcard protocol, got %v %v", tierAll, allPorts)
	}
	tierRange, rangePorts := model.ClassifySensitivePort("tcp", 0, 65535)
	if tierRange != model.Tier1 || len(rangePorts) == 0 {
		t.Fatalf("expected Tier1 for 0-65535, got %v %v", tierRange, rangePorts)
	}
	tier2, ports2 := model.ClassifySensitivePort("tcp", 22, 22)
	if tier2 != model.Tier2 || len(ports2) != 1 || ports2[0] != 22 {
		t.Fatalf("expected Tier2 for SSH 22, got %v %v", tier2, ports2)
	}
	for _, p := range []int{23, 1433, 1521, 2375, 3306, 3389, 5432, 5985, 5986, 6379, 9200, 11211, 27017} {
		gotTier, _ := model.ClassifySensitivePort("tcp", p, p)
		if gotTier != model.Tier1 {
			t.Fatalf("expected Tier1 for port %d, got %v", p, gotTier)
		}
	}
	for _, p := range []int{21, 22, 445, 2049, 6443} {
		gotTier, _ := model.ClassifySensitivePort("tcp", p, p)
		if gotTier != model.Tier2 {
			t.Fatalf("expected Tier2 for port %d, got %v", p, gotTier)
		}
	}
	if gotTier, _ := model.ClassifySensitivePort("tcp", 443, 443); gotTier != model.TierNone {
		t.Fatalf("expected TierNone for 443, got %v", gotTier)
	}
	if gotTier, _ := model.ClassifySensitivePort("icmp", 22, 22); gotTier != model.TierNone {
		t.Fatalf("expected TierNone for icmp, got %v", gotTier)
	}
}

func TestSeverityAndExitCodePrecedence(t *testing.T) {
	sev, err := model.ParseSeverity("CRITICAL")
	if err != nil || sev != model.SeverityCritical {
		t.Fatalf("ParseSeverity(CRITICAL) = %q, %v", sev, err)
	}
	if _, err := model.ParseSeverity("urgent"); err == nil {
		t.Fatal("expected error for unknown severity")
	}
	if !(model.SeverityCritical.Rank() > model.SeverityHigh.Rank() &&
		model.SeverityHigh.Rank() > model.SeverityMedium.Rank() &&
		model.SeverityMedium.Rank() > model.SeverityLow.Rank() &&
		model.SeverityLow.Rank() > model.SeverityInfo.Rank() &&
		model.SeverityInfo.Rank() > model.SeverityNone.Rank()) {
		t.Fatal("severity rank ordering mismatch")
	}

	crit := []model.Finding{{ID: "TT-NET-001", Severity: model.SeverityCritical}}
	if got := model.ResolveExitCode(model.ExitInputs{HasFailedRequiredCheck: true, Findings: crit, FailOn: model.SeverityNone}); got != model.ExitAssuranceIncomplete {
		t.Fatalf("failed required check must return 4 even with --fail-on none, got %d", got)
	}
	if got := model.ResolveExitCode(model.ExitInputs{InvalidInput: true, OperationalError: true, HasFailedRequiredCheck: true}); got != model.ExitInvalidInput {
		t.Fatalf("precedence 2>3>4 violated, got %d", got)
	}
	if got := model.ResolveExitCode(model.ExitInputs{OperationalError: true, HasFailedRequiredCheck: true}); got != model.ExitOperationalError {
		t.Fatalf("precedence 3>4 violated, got %d", got)
	}
	if got := model.ResolveExitCode(model.ExitInputs{Findings: crit, FailOn: model.SeverityHigh}); got != model.ExitPolicyFailed {
		t.Fatalf("expected exit 1, got %d", got)
	}
	if got := model.ResolveExitCode(model.ExitInputs{Findings: crit, FailOn: model.SeverityNone}); got != model.ExitClean {
		t.Fatalf("expected exit 0 with --fail-on none and no failed checks, got %d", got)
	}
	if got := model.ResolveExitCode(model.ExitInputs{Findings: []model.Finding{{ID: "TT-NET-002", Severity: model.SeverityLow}}, FailOn: model.SeverityMedium}); got != model.ExitClean {
		t.Fatalf("expected exit 0 when below threshold, got %d", got)
	}
}

func TestIngressRuleCanonicalKeyAndCovers(t *testing.T) {
	r1 := model.IngressRule{
		SGKey:           "sg-1",
		Protocol:        "6",
		FromPort:        5432,
		ToPort:          5432,
		TargetType:      "cidr_v4",
		CanonicalTarget: "0.0.0.0/0",
		OriginLayer:     model.LayerDeclared,
	}
	r2 := model.IngressRule{
		SGKey:           "sg-2",
		Protocol:        "TCP",
		FromPort:        5432,
		ToPort:          5432,
		TargetType:      "cidr_v4",
		CanonicalTarget: "0.0.0.0/0",
		OriginLayer:     model.LayerLive,
	}
	if r1.CanonicalKey() != r2.CanonicalKey() {
		t.Fatalf("equivalent rules across layers must share CanonicalKey: %q vs %q", r1.CanonicalKey(), r2.CanonicalKey())
	}
	if !r1.Covers("tcp", 5432) || r1.Covers("udp", 5432) || r1.Covers("tcp", 3306) {
		t.Fatal("IngressRule.Covers mismatch for TCP rule")
	}
	allRule := model.IngressRule{Protocol: "-1", FromPort: 0, ToPort: 0, TargetType: "cidr_v4", CanonicalTarget: "0.0.0.0/0"}
	if !allRule.Covers("tcp", 5432) || !allRule.Covers("udp", 53) || allRule.Covers("tcp", 70000) {
		t.Fatal("IngressRule.Covers mismatch for wildcard protocol rule")
	}
	allRuleNorm := model.IngressRule{Protocol: "all", FromPort: 0, ToPort: 65535, TargetType: "cidr_v4", CanonicalTarget: "0.0.0.0/0"}
	if allRule.CanonicalKey() != allRuleNorm.CanonicalKey() {
		t.Fatalf("wildcard rules must share CanonicalKey: %q vs %q", allRule.CanonicalKey(), allRuleNorm.CanonicalKey())
	}
}

func TestLayerSnapshotInit(t *testing.T) {
	snap := model.NewLayerSnapshot(model.LayerDeclared)
	if snap.Layer != model.LayerDeclared ||
		snap.VPCs == nil || snap.Subnets == nil || snap.InternetGateways == nil ||
		snap.RouteTables == nil || snap.NetworkACLs == nil || snap.ManagedPrefixLists == nil ||
		snap.LoadBalancers == nil || snap.TargetGroups == nil ||
		snap.EIPs == nil || snap.DBSubnetGroups == nil ||
		snap.SecurityGroups == nil || snap.Workloads == nil {
		t.Fatalf("expected all LayerSnapshot maps initialized: %+v", snap)
	}
}

func TestPortPolicyMergeReplaceAndExclude(t *testing.T) {
	merged, err := model.NewPortPolicy("merge", []int{9092, 22}, []int{8080}, []int{21})
	if err != nil {
		t.Fatalf("NewPortPolicy merge: %v", err)
	}
	if tier, _ := merged.Classify("tcp", 9092, 9092); tier != model.Tier1 {
		t.Fatalf("expected 9092 in Tier1, got %v", tier)
	}
	if tier, _ := merged.Classify("tcp", 22, 22); tier != model.Tier1 {
		t.Fatalf("expected promoted 22 in Tier1, got %v", tier)
	}
	if tier, _ := merged.Classify("tcp", 8080, 8080); tier != model.Tier2 {
		t.Fatalf("expected 8080 in Tier2, got %v", tier)
	}
	if merged.IsSensitive("tcp", 21) {
		t.Fatal("expected excluded port 21 not to be sensitive")
	}

	replaced, err := model.NewPortPolicy("replace", []int{5432}, []int{8443}, nil)
	if err != nil {
		t.Fatalf("NewPortPolicy replace: %v", err)
	}
	if replaced.IsSensitive("tcp", 22) {
		t.Fatal("expected built-in port 22 omitted in replace mode")
	}
	entries := replaced.CoveredEntries("tcp", 5000, 9000)
	if len(entries) != 2 || entries[0].Port != 5432 || entries[0].Tier != model.Tier1 || entries[1].Port != 8443 || entries[1].Tier != model.Tier2 {
		t.Fatalf("unexpected CoveredEntries: %+v", entries)
	}

	if _, err := model.NewPortPolicy("invalid", nil, nil, nil); err == nil {
		t.Fatal("expected error for invalid mode")
	}
	if _, err := model.NewPortPolicy("merge", []int{70000}, nil, nil); err == nil {
		t.Fatal("expected error for out-of-range port")
	}
}

func TestReportSortDeterministicAndJSONSchema(t *testing.T) {
	r := &model.Report{
		SchemaVersion: "v1",
		Tool:          model.ToolInfo{Name: "terratrack", Version: "0.1.0"},
		Mode:          "compare",
		Checks:        []model.CheckResult{{ID: "TT-OBS-001", Status: model.CheckCompleted}, {ID: "TT-DRIFT-001", Status: model.CheckCompleted}},
		Findings: []model.Finding{
			{ID: "TT-NET-002", Severity: model.SeverityLow, Resource: model.ResourceRef{TerraformAddress: "b"}},
			{ID: "TT-NET-003", Severity: model.SeverityCritical, Resource: model.ResourceRef{TerraformAddress: "a"}, Supersedes: []string{"TT-NET-001", "TT-A"}, MatchWorkloadKey: "wk-secret"},
			{ID: "TT-NET-003", Severity: model.SeverityCritical, Title: "B", Resource: model.ResourceRef{CloudID: "db-1"}},
			{ID: "TT-NET-003", Severity: model.SeverityCritical, Title: "A", Resource: model.ResourceRef{CloudID: "db-1"}},
		},
	}
	r.SortDeterministic()
	if r.Checks[0].ID != "TT-DRIFT-001" || r.Findings[0].ID != "TT-NET-003" || r.Findings[0].Resource.TerraformAddress != "a" || r.Findings[0].Supersedes[0] != "TT-A" {
		t.Fatalf("unexpected deterministic order: %+v", r)
	}
	if r.Findings[1].Title != "A" || r.Findings[2].Title != "B" {
		t.Fatalf("expected tie-break by Title asc after CloudID fallback: %+v", r.Findings)
	}

	raw, err := json.Marshal(r)
	if err != nil {
		t.Fatalf("marshal report: %v", err)
	}
	s := string(raw)
	for _, want := range []string{
		`"schema_version":"v1"`,
		`"by_verification":`,
		`"not_verified":0`,
		`"not_applicable":0`,
		`"related_findings":[]`,
		`"supersedes":[]`,
	} {
		if !strings.Contains(s, want) {
			t.Fatalf("expected JSON to contain %s, got %s", want, s)
		}
	}
	for _, forbid := range []string{`"timestamp"`, `"MatchWorkloadKey"`, `"wk-secret"`, `"declared":`, `"state":`, `"live":`, `"runtime":`} {
		if strings.Contains(s, forbid) {
			t.Fatalf("expected JSON to omit %s, got %s", forbid, s)
		}
	}

	empty := &model.Report{}
	empty.SortDeterministic()
	emptyRaw, err := json.Marshal(empty)
	if err != nil {
		t.Fatalf("marshal empty report: %v", err)
	}
	es := string(emptyRaw)
	if !strings.Contains(es, `"checks":[]`) || !strings.Contains(es, `"findings":[]`) {
		t.Fatalf("expected empty slices instead of null, got %s", es)
	}
}

func TestRuntimeAndDoctorJSONTags(t *testing.T) {
	now := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	syn := true
	ev := model.RuntimeEvidence{
		SchemaVersion: "v1",
		Source:        "aws_vpc_flow_logs",
		AccountID:     "123456789012",
		Region:        "us-east-1",
		Window:        model.TimeWindow{Start: now.Add(-24 * time.Hour), End: now},
		FlowLogCoverage: []model.FlowLogCoverage{{
			ResourceID:       "vpc-1",
			ResourceType:     "vpc",
			Active:           true,
			TrafficType:      "ALL",
			CreatedAt:        &now,
			HasFlowDirection: true,
			HasTCPFlags:      true,
		}},
		Observations: []model.FlowObservation{{
			InterfaceID:      "eni-1",
			WorkloadHint:     "db-1",
			DstAddr:          "10.0.1.25",
			DstPort:          5432,
			Protocol:         "tcp",
			Direction:        "ingress",
			TCPSynOnly:       &syn,
			SrcIsPublic:      true,
			ObservedSrcCIDRs: []string{"198.51.100.0/24"},
			Action:           "ACCEPT",
			PacketCount:      10,
			ByteCount:        200,
		}},
	}
	b, err := json.Marshal(ev)
	if err != nil {
		t.Fatalf("marshal runtime evidence: %v", err)
	}
	for _, want := range []string{
		`"flow_log_coverage"`, `"resource_id":"vpc-1"`, `"has_flow_direction":true`, `"has_tcp_flags":true`,
		`"interface_id":"eni-1"`, `"workload_hint":"db-1"`, `"tcp_syn_only":true`, `"observed_src_cidrs":["198.51.100.0/24"]`,
	} {
		if !strings.Contains(string(b), want) {
			t.Fatalf("missing %s in runtime JSON: %s", want, string(b))
		}
	}

	doc := model.DoctorResult{
		AccountID:       "123456789012",
		ARN:             "arn:aws:iam::123456789012:user/test",
		Region:          "us-east-1",
		Probes:          []model.ProbeResult{{Action: "ec2:DescribeVpcs", Status: "ok", Message: ""}},
		AllOK:           true,
		HasAccessDenied: false,
	}
	db, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("marshal doctor result: %v", err)
	}
	for _, want := range []string{`"account_id"`, `"all_ok":true`, `"has_access_denied":false`, `"action":"ec2:DescribeVpcs"`, `"message":""`} {
		if !strings.Contains(string(db), want) {
			t.Fatalf("missing %s in doctor JSON: %s", want, string(db))
		}
	}
}
