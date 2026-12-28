package rules

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/alexno10/TerraTrack/internal/model"
)

func boolPtr(v bool) *bool { return &v }

func makeBaseVPCSnapshot(layer model.Layer) *model.LayerSnapshot {
	snap := model.NewLayerSnapshot(layer)
	snap.VPCs["vpc-1"] = &model.VPC{
		LogicalKey:  "vpc-1",
		CloudID:     "vpc-1",
		CIDRBlock:   "10.0.0.0/16",
		OriginLayer: layer,
	}
	snap.InternetGateways["igw-1"] = &model.InternetGateway{
		LogicalKey:  "igw-1",
		CloudID:     "igw-1",
		VPCKey:      "vpc-1",
		OriginLayer: layer,
	}
	snap.Subnets["sub-pub"] = &model.Subnet{
		LogicalKey:  "sub-pub",
		CloudID:     "sub-pub",
		VPCKey:      "vpc-1",
		CIDRBlock:   "10.0.1.0/24",
		OriginLayer: layer,
	}
	snap.Subnets["sub-priv"] = &model.Subnet{
		LogicalKey:  "sub-priv",
		CloudID:     "sub-priv",
		VPCKey:      "vpc-1",
		CIDRBlock:   "10.0.2.0/24",
		OriginLayer: layer,
	}
	snap.RouteTables["rt-pub"] = &model.RouteTable{
		LogicalKey:  "rt-pub",
		CloudID:     "rt-pub",
		VPCKey:      "vpc-1",
		SubnetKeys:  []string{"sub-pub"},
		Routes:      []model.Route{{DestinationCIDR: "0.0.0.0/0", GatewayID: "igw-1", State: "active"}},
		OriginLayer: layer,
	}
	snap.RouteTables["rt-priv"] = &model.RouteTable{
		LogicalKey:  "rt-priv",
		CloudID:     "rt-priv",
		VPCKey:      "vpc-1",
		SubnetKeys:  []string{"sub-priv"},
		Routes:      []model.Route{{DestinationCIDR: "10.0.0.0/16", GatewayID: "local", State: "active"}},
		OriginLayer: layer,
	}
	return snap
}

func TestTTNET001_SeverityAndVerification(t *testing.T) {
	t.Run("static plan EC2 SSH is HIGH and Inferred", func(t *testing.T) {
		declared := makeBaseVPCSnapshot(model.LayerDeclared)
		declared.SecurityGroups["sg-ssh"] = &model.SecurityGroup{
			LogicalKey:       "sg-ssh",
			CloudID:          "sg-ssh",
			TerraformAddress: "aws_security_group.ssh",
			VPCKey:           "vpc-1",
			IngressRules: []model.IngressRule{{
				SGKey:           "sg-ssh",
				Protocol:        "tcp",
				FromPort:        22,
				ToPort:          22,
				TargetType:      "cidr_v4",
				CanonicalTarget: "0.0.0.0/0",
				OriginLayer:     model.LayerDeclared,
			}},
			OriginLayer: model.LayerDeclared,
		}
		declared.Workloads["i-web"] = &model.Workload{
			LogicalKey:        "i-web",
			TerraformAddress:  "aws_instance.web",
			CloudID:           "i-web",
			Kind:              "ec2",
			VPCKey:            "vpc-1",
			SubnetKeys:        []string{"sub-pub"},
			AttachedSGKeys:    []string{"sg-ssh"},
			AssociatePublicIP: boolPtr(true),
			OriginLayer:       model.LayerDeclared,
		}

		res, findings := NewTTNET001().Evaluate(&EvalContext{Declared: declared})
		if res.ID != "TT-NET-001" || res.Status != model.CheckCompleted {
			t.Fatalf("unexpected check result: %+v", res)
		}
		if len(findings) != 1 {
			t.Fatalf("expected 1 finding, got %d: %+v", len(findings), findings)
		}
		f := findings[0]
		if f.Severity != model.SeverityHigh {
			t.Fatalf("expected severity high, got %s", f.Severity)
		}
		if f.VerificationStatus != model.VerificationInferred {
			t.Fatalf("expected inferred, got %s", f.VerificationStatus)
		}
		if f.Resource.Type != "aws_instance" || f.Resource.TerraformAddress != "aws_instance.web" || f.Resource.CloudID != "i-web" {
			t.Fatalf("unexpected resource ref: %+v", f.Resource)
		}
		if f.MatchWorkloadKey != "aws_instance.web" || f.MatchResourceKey != "aws_instance.web" ||
			f.MatchProtocol != "tcp" || f.MatchPort != 22 ||
			f.MatchSGKey != "aws_security_group.ssh" || f.MatchRuleKey != "tcp:22-22:cidr_v4:0.0.0.0/0" {
			t.Fatalf("unexpected correlation metadata: %+v", f)
		}
		if f.Evidence.Declared == "" {
			t.Fatalf("expected declared evidence to be populated")
		}
	})

	t.Run("live RDS 5432 is CRITICAL and Confirmed with cross-layer evidence", func(t *testing.T) {
		declared := makeBaseVPCSnapshot(model.LayerDeclared)
		state := makeBaseVPCSnapshot(model.LayerState)
		live := makeBaseVPCSnapshot(model.LayerLive)

		for _, s := range []*model.LayerSnapshot{declared, state, live} {
			s.SecurityGroups["sg-db"] = &model.SecurityGroup{
				LogicalKey:  "sg-db",
				CloudID:     "sg-db",
				VPCKey:      "vpc-1",
				OriginLayer: s.Layer,
				IngressRules: []model.IngressRule{{
					SGKey:           "sg-db",
					Protocol:        "tcp",
					FromPort:        5432,
					ToPort:          5432,
					TargetType:      "cidr_v4",
					CanonicalTarget: "0.0.0.0/0",
					OriginLayer:     s.Layer,
				}},
			}
			s.Workloads["orders-db"] = &model.Workload{
				LogicalKey:         "orders-db",
				CloudID:            "orders-db",
				Kind:               "rds",
				VPCKey:             "vpc-1",
				SubnetKeys:         []string{"sub-pub"},
				AttachedSGKeys:     []string{"sg-db"},
				PubliclyAccessible: true,
				OriginLayer:        s.Layer,
			}
		}
		declared.Workloads["orders-db"].TerraformAddress = "aws_db_instance.orders"
		declared.SecurityGroups["sg-db"].TerraformAddress = "aws_security_group.db"

		ctx := &EvalContext{
			Declared:         declared,
			State:            state,
			Live:             live,
			AddressByCloudID: map[string]string{"orders-db": "aws_db_instance.orders", "sg-db": "aws_security_group.db"},
		}
		res, findings := NewTTNET001().Evaluate(ctx)
		if res.Status != model.CheckCompleted || len(findings) != 1 {
			t.Fatalf("unexpected result=%+v findings=%+v", res, findings)
		}
		f := findings[0]
		if f.Severity != model.SeverityCritical || f.VerificationStatus != model.VerificationConfirmed {
			t.Fatalf("expected critical/confirmed, got %s/%s", f.Severity, f.VerificationStatus)
		}
		if f.Resource.TerraformAddress != "aws_db_instance.orders" || f.Resource.Type != "aws_db_instance" {
			t.Fatalf("unexpected resource ref: %+v", f.Resource)
		}
		if f.Evidence.Declared == "" || f.Evidence.State == "" || f.Evidence.Live == "" {
			t.Fatalf("expected declared/state/live evidence populated: %+v", f.Evidence)
		}
		if f.MatchSGKey != "aws_security_group.db" || f.MatchWorkloadKey != "aws_db_instance.orders" || f.MatchPort != 5432 || f.MatchProtocol != "tcp" {
			t.Fatalf("unexpected correlation metadata: %+v", f)
		}
	})

	t.Run("live EC2 wildcard protocol all emits single CRITICAL Confirmed finding", func(t *testing.T) {
		live := makeBaseVPCSnapshot(model.LayerLive)
		live.SecurityGroups["sg-all"] = &model.SecurityGroup{
			LogicalKey:  "sg-all",
			CloudID:     "sg-all",
			VPCKey:      "vpc-1",
			OriginLayer: model.LayerLive,
			IngressRules: []model.IngressRule{{
				SGKey:           "sg-all",
				Protocol:        "all",
				FromPort:        0,
				ToPort:          65535,
				TargetType:      "cidr_v4",
				CanonicalTarget: "0.0.0.0/0",
				OriginLayer:     model.LayerLive,
			}},
		}
		live.Workloads["i-all"] = &model.Workload{
			LogicalKey:     "i-all",
			CloudID:        "i-all",
			Kind:           "ec2",
			VPCKey:         "vpc-1",
			SubnetKeys:     []string{"sub-pub"},
			AttachedSGKeys: []string{"sg-all"},
			PublicIP:       "198.51.100.10",
			OriginLayer:    model.LayerLive,
		}

		res, findings := NewTTNET001().Evaluate(&EvalContext{Live: live})
		if res.Status != model.CheckCompleted {
			t.Fatalf("expected completed, got %+v", res)
		}
		if len(findings) != 1 {
			t.Fatalf("expected exactly 1 wildcard finding, got %d: %+v", len(findings), findings)
		}
		f := findings[0]
		if f.Severity != model.SeverityCritical || f.VerificationStatus != model.VerificationConfirmed {
			t.Fatalf("expected critical/confirmed, got %s/%s", f.Severity, f.VerificationStatus)
		}
		if f.MatchProtocol != "all" || f.MatchPort != 0 {
			t.Fatalf("expected MatchProtocol=all MatchPort=0, got %s/%d", f.MatchProtocol, f.MatchPort)
		}
	})

	t.Run("no workloads returns not-applicable", func(t *testing.T) {
		live := makeBaseVPCSnapshot(model.LayerLive)
		res, findings := NewTTNET001().Evaluate(&EvalContext{Live: live})
		if res.Status != model.CheckNotApplicable || len(findings) != 0 {
			t.Fatalf("expected not-applicable with 0 findings, got %+v %+v", res, findings)
		}
	})

	t.Run("mixed Tier 1 and Tier 2 range tcp 22-5432 emits both tiers with exact severities", func(t *testing.T) {
		live := makeBaseVPCSnapshot(model.LayerLive)
		live.SecurityGroups["sg-range"] = &model.SecurityGroup{
			LogicalKey:  "sg-range",
			CloudID:     "sg-range",
			VPCKey:      "vpc-1",
			OriginLayer: model.LayerLive,
			IngressRules: []model.IngressRule{{
				SGKey:           "sg-range",
				Protocol:        "tcp",
				FromPort:        22,
				ToPort:          5432,
				TargetType:      "cidr_v4",
				CanonicalTarget: "0.0.0.0/0",
				OriginLayer:     model.LayerLive,
			}},
		}
		live.Workloads["i-range"] = &model.Workload{
			LogicalKey:     "i-range",
			CloudID:        "i-range",
			Kind:           "ec2",
			VPCKey:         "vpc-1",
			SubnetKeys:     []string{"sub-pub"},
			AttachedSGKeys: []string{"sg-range"},
			PublicIP:       "198.51.100.20",
			OriginLayer:    model.LayerLive,
		}

		res, findings := NewTTNET001().Evaluate(&EvalContext{Live: live})
		if res.Status != model.CheckCompleted {
			t.Fatalf("expected completed, got %+v", res)
		}
		got := make(map[int]model.Severity, len(findings))
		for _, f := range findings {
			if f.MatchProtocol != "tcp" {
				t.Fatalf("expected tcp protocol, got %+v", f)
			}
			got[f.MatchPort] = f.Severity
		}
		want := map[int]model.Severity{
			22:   model.SeverityHigh,
			23:   model.SeverityCritical,
			445:  model.SeverityHigh,
			1433: model.SeverityCritical,
			1521: model.SeverityCritical,
			2049: model.SeverityHigh,
			2375: model.SeverityCritical,
			3306: model.SeverityCritical,
			3389: model.SeverityCritical,
			5432: model.SeverityCritical,
		}
		if len(got) != len(want) {
			t.Fatalf("expected %d ports, got %d: %+v", len(want), len(got), got)
		}
		for port, wantSev := range want {
			if got[port] != wantSev {
				t.Fatalf("port %d: expected %s, got %s", port, wantSev, got[port])
			}
		}
	})

	t.Run("tcp wildcard does not drop udp 2049 and all wildcard takes precedence over tcp wildcard", func(t *testing.T) {
		live := makeBaseVPCSnapshot(model.LayerLive)
		live.SecurityGroups["sg-1"] = &model.SecurityGroup{
			LogicalKey:  "sg-1",
			CloudID:     "sg-1",
			VPCKey:      "vpc-1",
			OriginLayer: model.LayerLive,
			IngressRules: []model.IngressRule{{
				SGKey:           "sg-1",
				Protocol:        "tcp",
				FromPort:        0,
				ToPort:          65535,
				TargetType:      "cidr_v4",
				CanonicalTarget: "0.0.0.0/0",
				OriginLayer:     model.LayerLive,
			}},
		}
		live.SecurityGroups["sg-2"] = &model.SecurityGroup{
			LogicalKey:  "sg-2",
			CloudID:     "sg-2",
			VPCKey:      "vpc-1",
			OriginLayer: model.LayerLive,
			IngressRules: []model.IngressRule{{
				SGKey:           "sg-2",
				Protocol:        "udp",
				FromPort:        2049,
				ToPort:          2049,
				TargetType:      "cidr_v4",
				CanonicalTarget: "0.0.0.0/0",
				OriginLayer:     model.LayerLive,
			}},
		}
		live.Workloads["i-multi"] = &model.Workload{
			LogicalKey:     "i-multi",
			CloudID:        "i-multi",
			Kind:           "ec2",
			VPCKey:         "vpc-1",
			SubnetKeys:     []string{"sub-pub"},
			AttachedSGKeys: []string{"sg-1", "sg-2"},
			PublicIP:       "198.51.100.30",
			OriginLayer:    model.LayerLive,
		}

		res, findings := NewTTNET001().Evaluate(&EvalContext{Live: live})
		if res.Status != model.CheckCompleted || len(findings) != 2 {
			t.Fatalf("expected 2 findings (tcp/0-65535 and udp/2049), got res=%+v findings=%+v", res, findings)
		}
		byKey := map[string]model.Finding{}
		for _, f := range findings {
			byKey[f.MatchProtocol+":"+f.MatchSGKey] = f
		}
		if f, ok := byKey["tcp:sg-1"]; !ok || f.MatchPort != 0 || f.Severity != model.SeverityCritical {
			t.Fatalf("missing tcp wildcard finding on sg-1: %+v", findings)
		}
		if f, ok := byKey["udp:sg-2"]; !ok || f.MatchPort != 2049 || f.Severity != model.SeverityHigh {
			t.Fatalf("missing udp/2049 finding on sg-2: %+v", findings)
		}

		// Adding all:0-65535 on sg-b collapses to sg-b's all rule (not sg-a's tcp rule).
		live.SecurityGroups["sg-a"] = live.SecurityGroups["sg-1"]
		delete(live.SecurityGroups, "sg-1")
		live.SecurityGroups["sg-a"].LogicalKey = "sg-a"
		live.SecurityGroups["sg-a"].CloudID = "sg-a"
		live.SecurityGroups["sg-a"].IngressRules[0].SGKey = "sg-a"
		live.SecurityGroups["sg-b"] = &model.SecurityGroup{
			LogicalKey:  "sg-b",
			CloudID:     "sg-b",
			VPCKey:      "vpc-1",
			OriginLayer: model.LayerLive,
			IngressRules: []model.IngressRule{{
				SGKey:           "sg-b",
				Protocol:        "all",
				FromPort:        0,
				ToPort:          65535,
				TargetType:      "cidr_v4",
				CanonicalTarget: "0.0.0.0/0",
				OriginLayer:     model.LayerLive,
			}},
		}
		live.Workloads["i-multi"].AttachedSGKeys = []string{"sg-a", "sg-b"}
		_, findings = NewTTNET001().Evaluate(&EvalContext{Live: live})
		if len(findings) != 1 || findings[0].MatchProtocol != "all" || findings[0].MatchPort != 0 || findings[0].MatchSGKey != "sg-b" {
			t.Fatalf("expected single all/0 finding attributed to sg-b, got %+v", findings)
		}
	})
}

func TestTTNET002_TopologyMitigated(t *testing.T) {
	t.Run("private EC2 SG 5432 is LOW and 22 is INFO", func(t *testing.T) {
		declared := makeBaseVPCSnapshot(model.LayerDeclared)
		declared.SecurityGroups["sg-priv"] = &model.SecurityGroup{
			LogicalKey:  "sg-priv",
			CloudID:     "sg-priv",
			VPCKey:      "vpc-1",
			OriginLayer: model.LayerDeclared,
			IngressRules: []model.IngressRule{
				{SGKey: "sg-priv", Protocol: "tcp", FromPort: 5432, ToPort: 5432, TargetType: "cidr_v4", CanonicalTarget: "0.0.0.0/0", OriginLayer: model.LayerDeclared},
				{SGKey: "sg-priv", Protocol: "tcp", FromPort: 22, ToPort: 22, TargetType: "cidr_v4", CanonicalTarget: "0.0.0.0/0", OriginLayer: model.LayerDeclared},
			},
		}
		declared.Workloads["i-priv"] = &model.Workload{
			LogicalKey:     "i-priv",
			CloudID:        "i-priv",
			Kind:           "ec2",
			VPCKey:         "vpc-1",
			SubnetKeys:     []string{"sub-priv"},
			AttachedSGKeys: []string{"sg-priv"},
			OriginLayer:    model.LayerDeclared,
		}

		res, findings := NewTTNET002().Evaluate(&EvalContext{Declared: declared})
		if res.ID != "TT-NET-002" || res.Status != model.CheckCompleted {
			t.Fatalf("unexpected check result: %+v", res)
		}
		if len(findings) != 2 {
			t.Fatalf("expected 2 findings, got %d: %+v", len(findings), findings)
		}
		byRule := map[string]model.Finding{}
		for _, f := range findings {
			byRule[f.MatchRuleKey] = f
			if f.VerificationStatus != model.VerificationInferred {
				t.Fatalf("expected inferred, got %s", f.VerificationStatus)
			}
			if f.MatchSGKey != "sg-priv" || f.MatchResourceKey != "sg-priv" || f.Resource.Type != "aws_security_group" {
				t.Fatalf("unexpected SG ref/match fields: %+v", f)
			}
		}
		if byRule["tcp:5432-5432:cidr_v4:0.0.0.0/0"].Severity != model.SeverityLow {
			t.Fatalf("expected LOW for 5432, got %+v", byRule["tcp:5432-5432:cidr_v4:0.0.0.0/0"])
		}
		if byRule["tcp:22-22:cidr_v4:0.0.0.0/0"].Severity != model.SeverityInfo {
			t.Fatalf("expected INFO for 22, got %+v", byRule["tcp:22-22:cidr_v4:0.0.0.0/0"])
		}
	})

	t.Run("SG attached to 1 public and 1 private workload does not fire", func(t *testing.T) {
		live := makeBaseVPCSnapshot(model.LayerLive)
		live.SecurityGroups["sg-shared"] = &model.SecurityGroup{
			LogicalKey:  "sg-shared",
			CloudID:     "sg-shared",
			VPCKey:      "vpc-1",
			OriginLayer: model.LayerLive,
			IngressRules: []model.IngressRule{
				{SGKey: "sg-shared", Protocol: "tcp", FromPort: 5432, ToPort: 5432, TargetType: "cidr_v4", CanonicalTarget: "0.0.0.0/0", OriginLayer: model.LayerLive},
			},
		}
		live.Workloads["i-pub"] = &model.Workload{
			LogicalKey:     "i-pub",
			CloudID:        "i-pub",
			Kind:           "ec2",
			VPCKey:         "vpc-1",
			SubnetKeys:     []string{"sub-pub"},
			AttachedSGKeys: []string{"sg-shared"},
			PublicIP:       "203.0.113.10",
			OriginLayer:    model.LayerLive,
		}
		live.Workloads["i-priv"] = &model.Workload{
			LogicalKey:     "i-priv",
			CloudID:        "i-priv",
			Kind:           "ec2",
			VPCKey:         "vpc-1",
			SubnetKeys:     []string{"sub-priv"},
			AttachedSGKeys: []string{"sg-shared"},
			OriginLayer:    model.LayerLive,
		}

		res, findings := NewTTNET002().Evaluate(&EvalContext{Live: live})
		if res.Status != model.CheckCompleted || len(findings) != 0 {
			t.Fatalf("expected completed with 0 findings, got %+v %+v", res, findings)
		}
	})

	t.Run("only unattached SG returns not-applicable", func(t *testing.T) {
		live := makeBaseVPCSnapshot(model.LayerLive)
		live.SecurityGroups["sg-orphan"] = &model.SecurityGroup{
			LogicalKey:  "sg-orphan",
			CloudID:     "sg-orphan",
			VPCKey:      "vpc-1",
			OriginLayer: model.LayerLive,
			IngressRules: []model.IngressRule{
				{SGKey: "sg-orphan", Protocol: "tcp", FromPort: 5432, ToPort: 5432, TargetType: "cidr_v4", CanonicalTarget: "0.0.0.0/0", OriginLayer: model.LayerLive},
			},
		}
		res, findings := NewTTNET002().Evaluate(&EvalContext{Live: live})
		if res.Status != model.CheckNotApplicable || len(findings) != 0 {
			t.Fatalf("expected not-applicable with 0 findings, got %+v %+v", res, findings)
		}
	})
}

func TestTTNET003_ActiveExternalTrafficAndAmbiguousRDS(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	createdOld := now.Add(-30 * 24 * time.Hour)
	window := model.TimeWindow{Start: now.Add(-7 * 24 * time.Hour), End: now}

	activeVPCFlowLog := model.FlowLogCoverage{
		ResourceID:       "vpc-1",
		ResourceType:     "vpc",
		Active:           true,
		TrafficType:      "ALL",
		CreatedAt:        &createdOld,
		HasFlowDirection: true,
		HasTCPFlags:      true,
	}

	makeExposedRDSSnap := func(confidence string, enis []model.ENI, proto string, from, to int) *model.LayerSnapshot {
		live := makeBaseVPCSnapshot(model.LayerLive)
		live.SecurityGroups["sg-db"] = &model.SecurityGroup{
			LogicalKey:  "sg-db",
			CloudID:     "sg-db",
			VPCKey:      "vpc-1",
			OriginLayer: model.LayerLive,
			IngressRules: []model.IngressRule{{
				SGKey:           "sg-db",
				Protocol:        proto,
				FromPort:        from,
				ToPort:          to,
				TargetType:      "cidr_v4",
				CanonicalTarget: "0.0.0.0/0",
				OriginLayer:     model.LayerLive,
			}},
		}
		live.Workloads["orders-db"] = &model.Workload{
			LogicalKey:         "orders-db",
			CloudID:            "orders-db",
			TerraformAddress:   "aws_db_instance.orders",
			Kind:               "rds",
			VPCKey:             "vpc-1",
			SubnetKeys:         []string{"sub-pub"},
			AttachedSGKeys:     []string{"sg-db"},
			PubliclyAccessible: true,
			ENIMatchConfidence: confidence,
			ResolvedENIs:       enis,
			OriginLayer:        model.LayerLive,
		}
		return live
	}

	t.Run("ACCEPT ingress from public CIDR on tcp/5432 is CRITICAL Confirmed", func(t *testing.T) {
		live := makeExposedRDSSnap("exact", []model.ENI{{ID: "eni-db-1", SubnetID: "sub-pub"}}, "tcp", 5432, 5432)
		live.FlowLogCoverages = []model.FlowLogCoverage{activeVPCFlowLog}
		rt := &model.RuntimeEvidence{
			SchemaVersion: "v1",
			Window:        window,
			Observations: []model.FlowObservation{{
				InterfaceID:      "eni-db-1",
				DstPort:          5432,
				Protocol:         "tcp",
				Direction:        "ingress",
				SrcIsPublic:      true,
				ObservedSrcCIDRs: []string{"198.51.100.0/24"},
				Action:           "ACCEPT",
				PacketCount:      142,
				ByteCount:        28400,
			}},
		}
		res, findings := NewTTNET003().Evaluate(&EvalContext{Live: live, Runtime: rt})
		if res.ID != "TT-NET-003" || res.Status != model.CheckCompleted || len(findings) != 1 {
			t.Fatalf("unexpected res=%+v findings=%+v", res, findings)
		}
		f := findings[0]
		if f.Severity != model.SeverityCritical || f.VerificationStatus != model.VerificationConfirmed {
			t.Fatalf("expected critical/confirmed, got %s/%s", f.Severity, f.VerificationStatus)
		}
		if !strings.Contains(f.Evidence.Runtime, "142") || !strings.Contains(f.Evidence.Runtime, "198.51.100.0/24") {
			t.Fatalf("expected packet/CIDR details in runtime evidence, got %q", f.Evidence.Runtime)
		}
		if f.MatchWorkloadKey != "aws_db_instance.orders" || f.MatchProtocol != "tcp" || f.MatchPort != 5432 {
			t.Fatalf("unexpected match fields: %+v", f)
		}
	})

	t.Run("egress direction and v2 unknown ephemeral return traffic produce no finding", func(t *testing.T) {
		live := makeExposedRDSSnap("exact", []model.ENI{{ID: "eni-db-1", SubnetID: "sub-pub"}}, "all", 0, 65535)
		rt := &model.RuntimeEvidence{
			SchemaVersion:   "v1",
			Window:          window,
			FlowLogCoverage: []model.FlowLogCoverage{activeVPCFlowLog},
			Observations: []model.FlowObservation{
				{
					InterfaceID:      "eni-db-1",
					DstPort:          5432,
					Protocol:         "tcp",
					Direction:        "egress",
					SrcIsPublic:      true,
					ObservedSrcCIDRs: []string{"198.51.100.10/32"},
					Action:           "ACCEPT",
					PacketCount:      50,
				},
				{
					InterfaceID:      "eni-db-1",
					DstPort:          49152,
					Protocol:         "tcp",
					Direction:        "unknown",
					SrcIsPublic:      true,
					ObservedSrcCIDRs: []string{"198.51.100.10/32"},
					Action:           "ACCEPT",
					PacketCount:      80,
				},
			},
		}
		res, findings := NewTTNET003().Evaluate(&EvalContext{Live: live, Runtime: rt})
		if res.Status != model.CheckCompleted || len(findings) != 0 {
			t.Fatalf("expected 0 findings for egress/ephemeral return traffic, got res=%+v findings=%+v", res, findings)
		}
	})

	t.Run("ambiguous RDS ENI without workload_hint emits Not Verified", func(t *testing.T) {
		live := makeExposedRDSSnap("ambiguous", []model.ENI{{ID: "eni-amb-1", SubnetID: "sub-pub"}}, "tcp", 5432, 5432)
		rt := &model.RuntimeEvidence{
			SchemaVersion:   "v1",
			Window:          window,
			FlowLogCoverage: []model.FlowLogCoverage{activeVPCFlowLog},
			Observations: []model.FlowObservation{{
				InterfaceID:      "eni-amb-1",
				DstPort:          5432,
				Protocol:         "tcp",
				Direction:        "ingress",
				SrcIsPublic:      true,
				ObservedSrcCIDRs: []string{"198.51.100.5/32"},
				Action:           "ACCEPT",
				PacketCount:      10,
			}},
		}
		res, findings := NewTTNET003().Evaluate(&EvalContext{Live: live, Runtime: rt})
		if res.Status != model.CheckCompleted || len(findings) != 1 {
			t.Fatalf("expected 1 finding, got res=%+v findings=%+v", res, findings)
		}
		f := findings[0]
		if f.Severity != model.SeverityCritical || f.VerificationStatus != model.VerificationNotVerified {
			t.Fatalf("expected critical/not_verified, got %s/%s", f.Severity, f.VerificationStatus)
		}
		if !strings.Contains(strings.ToLower(f.Evidence.Runtime), "ambiguous") {
			t.Fatalf("expected ambiguous ENI reason in runtime evidence, got %q", f.Evidence.Runtime)
		}
	})

	t.Run("ambiguous RDS matched via WorkloadHint confirms offline fixture", func(t *testing.T) {
		live := makeExposedRDSSnap("ambiguous", nil, "tcp", 5432, 5432)
		rt := &model.RuntimeEvidence{
			SchemaVersion:   "v1",
			Window:          window,
			FlowLogCoverage: []model.FlowLogCoverage{activeVPCFlowLog},
			Observations: []model.FlowObservation{{
				WorkloadHint:     "orders-db",
				DstPort:          5432,
				Protocol:         "tcp",
				Direction:        "ingress",
				SrcIsPublic:      false,
				ObservedSrcCIDRs: []string{"203.0.113.42/32"},
				Action:           "ACCEPT",
				PacketCount:      7,
				ByteCount:        700,
			}},
		}
		res, findings := NewTTNET003().Evaluate(&EvalContext{Live: live, Runtime: rt})
		if res.Status != model.CheckCompleted || len(findings) != 1 {
			t.Fatalf("expected 1 finding, got res=%+v findings=%+v", res, findings)
		}
		if findings[0].VerificationStatus != model.VerificationConfirmed {
			t.Fatalf("expected confirmed via workload_hint, got %s (%q)", findings[0].VerificationStatus, findings[0].Evidence.Runtime)
		}
	})

	for _, kind := range []string{"ec2", "rds"} {
		t.Run("live "+kind+" with unresolved ENIs emits Not Verified", func(t *testing.T) {
			live := makeBaseVPCSnapshot(model.LayerLive)
			live.SecurityGroups["sg-open"] = &model.SecurityGroup{
				LogicalKey:  "sg-open",
				CloudID:     "sg-open",
				VPCKey:      "vpc-1",
				OriginLayer: model.LayerLive,
				IngressRules: []model.IngressRule{{
					SGKey:           "sg-open",
					Protocol:        "tcp",
					FromPort:        5432,
					ToPort:          5432,
					TargetType:      "cidr_v4",
					CanonicalTarget: "0.0.0.0/0",
					OriginLayer:     model.LayerLive,
				}},
			}
			w := &model.Workload{
				LogicalKey:         "w-unresolved",
				CloudID:            "w-unresolved",
				Kind:               kind,
				VPCKey:             "vpc-1",
				SubnetKeys:         []string{"sub-pub"},
				AttachedSGKeys:     []string{"sg-open"},
				ENIMatchConfidence: "none",
				ResolvedENIs:       nil,
				OriginLayer:        model.LayerLive,
			}
			if kind == "rds" {
				w.PubliclyAccessible = true
			} else {
				w.PublicIP = "198.51.100.77"
			}
			live.Workloads[w.LogicalKey] = w
			rt := &model.RuntimeEvidence{
				SchemaVersion:   "v1",
				Window:          window,
				FlowLogCoverage: []model.FlowLogCoverage{activeVPCFlowLog},
			}
			res, findings := NewTTNET003().Evaluate(&EvalContext{Live: live, Runtime: rt})
			if res.Status != model.CheckCompleted || len(findings) != 1 {
				t.Fatalf("expected 1 finding, got res=%+v findings=%+v", res, findings)
			}
			if findings[0].VerificationStatus != model.VerificationNotVerified {
				t.Fatalf("expected not_verified for live %s with no ENIs, got %s", kind, findings[0].VerificationStatus)
			}
			if !strings.Contains(strings.ToLower(findings[0].Evidence.Runtime), "no enis resolved") {
				t.Fatalf("expected diagnostic mentioning no ENIs resolved, got %q", findings[0].Evidence.Runtime)
			}
		})
	}

	t.Run("disabled Flow Logs emits Not Verified", func(t *testing.T) {
		live := makeExposedRDSSnap("exact", []model.ENI{{ID: "eni-db-1", SubnetID: "sub-pub"}}, "tcp", 5432, 5432)
		rt := &model.RuntimeEvidence{
			SchemaVersion: "v1",
			Window:        window,
			FlowLogCoverage: []model.FlowLogCoverage{{
				ResourceID:   "vpc-1",
				ResourceType: "vpc",
				Active:       false,
				TrafficType:  "ALL",
			}},
		}
		res, findings := NewTTNET003().Evaluate(&EvalContext{Live: live, Runtime: rt})
		if res.Status != model.CheckCompleted || len(findings) != 1 {
			t.Fatalf("expected 1 finding, got res=%+v findings=%+v", res, findings)
		}
		if findings[0].Severity != model.SeverityCritical || findings[0].VerificationStatus != model.VerificationNotVerified {
			t.Fatalf("expected critical/not_verified, got %s/%s", findings[0].Severity, findings[0].VerificationStatus)
		}
	})

	t.Run("wildcard exposed rule matches sensitive port and emits all/0 key", func(t *testing.T) {
		live := makeExposedRDSSnap("exact", []model.ENI{{ID: "eni-db-1", SubnetID: "sub-pub"}}, "all", 0, 65535)
		rt := &model.RuntimeEvidence{
			SchemaVersion:   "v1",
			Window:          window,
			FlowLogCoverage: []model.FlowLogCoverage{activeVPCFlowLog},
			Observations: []model.FlowObservation{{
				InterfaceID:      "eni-db-1",
				DstPort:          5432,
				Protocol:         "tcp",
				Direction:        "unknown",
				SrcIsPublic:      true,
				ObservedSrcCIDRs: []string{"198.51.100.1/32"},
				Action:           "ACCEPT",
				PacketCount:      12,
				ByteCount:        1200,
			}},
		}
		res, findings := NewTTNET003().Evaluate(&EvalContext{Live: live, Runtime: rt})
		if res.Status != model.CheckCompleted || len(findings) != 1 {
			t.Fatalf("expected 1 wildcard finding, got res=%+v findings=%+v", res, findings)
		}
		if findings[0].VerificationStatus != model.VerificationConfirmed || findings[0].MatchProtocol != "all" || findings[0].MatchPort != 0 {
			t.Fatalf("unexpected wildcard finding: %+v", findings[0])
		}
	})

	t.Run("no runtime evidence returns skipped", func(t *testing.T) {
		live := makeExposedRDSSnap("exact", nil, "tcp", 5432, 5432)
		res, findings := NewTTNET003().Evaluate(&EvalContext{Live: live})
		if res.Status != model.CheckSkipped || len(findings) != 0 {
			t.Fatalf("expected skipped, got %+v %+v", res, findings)
		}
	})

	t.Run("tcp wildcard does not suppress udp 2049 traffic", func(t *testing.T) {
		live := makeBaseVPCSnapshot(model.LayerLive)
		live.SecurityGroups["sg-1"] = &model.SecurityGroup{
			LogicalKey:  "sg-1",
			CloudID:     "sg-1",
			VPCKey:      "vpc-1",
			OriginLayer: model.LayerLive,
			IngressRules: []model.IngressRule{{
				SGKey:           "sg-1",
				Protocol:        "tcp",
				FromPort:        0,
				ToPort:          65535,
				TargetType:      "cidr_v4",
				CanonicalTarget: "0.0.0.0/0",
				OriginLayer:     model.LayerLive,
			}},
		}
		live.SecurityGroups["sg-2"] = &model.SecurityGroup{
			LogicalKey:  "sg-2",
			CloudID:     "sg-2",
			VPCKey:      "vpc-1",
			OriginLayer: model.LayerLive,
			IngressRules: []model.IngressRule{{
				SGKey:           "sg-2",
				Protocol:        "udp",
				FromPort:        2049,
				ToPort:          2049,
				TargetType:      "cidr_v4",
				CanonicalTarget: "0.0.0.0/0",
				OriginLayer:     model.LayerLive,
			}},
		}
		live.Workloads["i-nfs"] = &model.Workload{
			LogicalKey:         "i-nfs",
			CloudID:            "i-nfs",
			Kind:               "ec2",
			VPCKey:             "vpc-1",
			SubnetKeys:         []string{"sub-pub"},
			AttachedSGKeys:     []string{"sg-1", "sg-2"},
			PublicIP:           "198.51.100.40",
			ENIMatchConfidence: "exact",
			ResolvedENIs:       []model.ENI{{ID: "eni-nfs-1", SubnetID: "sub-pub"}},
			OriginLayer:        model.LayerLive,
		}
		rt := &model.RuntimeEvidence{
			SchemaVersion:   "v1",
			Window:          window,
			FlowLogCoverage: []model.FlowLogCoverage{activeVPCFlowLog},
			Observations: []model.FlowObservation{{
				InterfaceID:      "eni-nfs-1",
				DstPort:          2049,
				Protocol:         "udp",
				Direction:        "ingress",
				SrcIsPublic:      true,
				ObservedSrcCIDRs: []string{"203.0.113.5/32"},
				Action:           "ACCEPT",
				PacketCount:      15,
				ByteCount:        3000,
			}},
		}
		res, findings := NewTTNET003().Evaluate(&EvalContext{Live: live, Runtime: rt})
		if res.Status != model.CheckCompleted || len(findings) != 1 {
			t.Fatalf("expected 1 finding for udp/2049, got res=%+v findings=%+v", res, findings)
		}
		f := findings[0]
		if f.VerificationStatus != model.VerificationConfirmed || f.MatchProtocol != "udp" || f.MatchPort != 2049 ||
			f.MatchSGKey != "sg-2" || f.MatchRuleKey != "udp:2049-2049:cidr_v4:0.0.0.0/0" {
			t.Fatalf("unexpected udp/2049 finding: %+v", f)
		}
	})

	t.Run("sg-a tcp wildcard and sg-b all wildcard attributes udp 5432 to sg-b", func(t *testing.T) {
		live := makeBaseVPCSnapshot(model.LayerLive)
		live.SecurityGroups["sg-a"] = &model.SecurityGroup{
			LogicalKey:  "sg-a",
			CloudID:     "sg-a",
			VPCKey:      "vpc-1",
			OriginLayer: model.LayerLive,
			IngressRules: []model.IngressRule{{
				SGKey:           "sg-a",
				Protocol:        "tcp",
				FromPort:        0,
				ToPort:          65535,
				TargetType:      "cidr_v4",
				CanonicalTarget: "0.0.0.0/0",
				OriginLayer:     model.LayerLive,
			}},
		}
		live.SecurityGroups["sg-b"] = &model.SecurityGroup{
			LogicalKey:  "sg-b",
			CloudID:     "sg-b",
			VPCKey:      "vpc-1",
			OriginLayer: model.LayerLive,
			IngressRules: []model.IngressRule{{
				SGKey:           "sg-b",
				Protocol:        "all",
				FromPort:        0,
				ToPort:          65535,
				TargetType:      "cidr_v4",
				CanonicalTarget: "0.0.0.0/0",
				OriginLayer:     model.LayerLive,
			}},
		}
		live.Workloads["i-wc"] = &model.Workload{
			LogicalKey:         "i-wc",
			CloudID:            "i-wc",
			Kind:               "ec2",
			VPCKey:             "vpc-1",
			SubnetKeys:         []string{"sub-pub"},
			AttachedSGKeys:     []string{"sg-a", "sg-b"},
			PublicIP:           "198.51.100.41",
			ENIMatchConfidence: "exact",
			ResolvedENIs:       []model.ENI{{ID: "eni-wc-1", SubnetID: "sub-pub"}},
			OriginLayer:        model.LayerLive,
		}
		rt := &model.RuntimeEvidence{
			SchemaVersion:   "v1",
			Window:          window,
			FlowLogCoverage: []model.FlowLogCoverage{activeVPCFlowLog},
			Observations: []model.FlowObservation{{
				InterfaceID:      "eni-wc-1",
				DstPort:          5432,
				Protocol:         "udp",
				Direction:        "ingress",
				SrcIsPublic:      true,
				ObservedSrcCIDRs: []string{"198.51.100.9/32"},
				Action:           "ACCEPT",
				PacketCount:      9,
				ByteCount:        900,
			}},
		}
		res, findings := NewTTNET003().Evaluate(&EvalContext{Live: live, Runtime: rt})
		if res.Status != model.CheckCompleted || len(findings) != 1 {
			t.Fatalf("expected 1 finding attributed to sg-b, got res=%+v findings=%+v", res, findings)
		}
		f := findings[0]
		if f.VerificationStatus != model.VerificationConfirmed || f.MatchProtocol != "all" || f.MatchPort != 0 ||
			f.MatchSGKey != "sg-b" || f.MatchRuleKey != "all:0-65535:cidr_v4:0.0.0.0/0" {
			t.Fatalf("unexpected attribution for udp/5432: %+v", f)
		}
	})

	t.Run("mixed Tier 1 and Tier 2 range tcp 22-5432 catches external traffic on both ports", func(t *testing.T) {
		live := makeBaseVPCSnapshot(model.LayerLive)
		live.SecurityGroups["sg-range"] = &model.SecurityGroup{
			LogicalKey:  "sg-range",
			CloudID:     "sg-range",
			VPCKey:      "vpc-1",
			OriginLayer: model.LayerLive,
			IngressRules: []model.IngressRule{{
				SGKey:           "sg-range",
				Protocol:        "tcp",
				FromPort:        22,
				ToPort:          5432,
				TargetType:      "cidr_v4",
				CanonicalTarget: "0.0.0.0/0",
				OriginLayer:     model.LayerLive,
			}},
		}
		live.Workloads["i-range"] = &model.Workload{
			LogicalKey:         "i-range",
			CloudID:            "i-range",
			Kind:               "ec2",
			VPCKey:             "vpc-1",
			SubnetKeys:         []string{"sub-pub"},
			AttachedSGKeys:     []string{"sg-range"},
			PublicIP:           "198.51.100.42",
			ENIMatchConfidence: "exact",
			ResolvedENIs:       []model.ENI{{ID: "eni-range-1", SubnetID: "sub-pub"}},
			OriginLayer:        model.LayerLive,
		}
		rt := &model.RuntimeEvidence{
			SchemaVersion:   "v1",
			Window:          window,
			FlowLogCoverage: []model.FlowLogCoverage{activeVPCFlowLog},
			Observations: []model.FlowObservation{
				{
					InterfaceID:      "eni-range-1",
					DstPort:          22,
					Protocol:         "tcp",
					Direction:        "ingress",
					SrcIsPublic:      true,
					ObservedSrcCIDRs: []string{"198.51.100.11/32"},
					Action:           "ACCEPT",
					PacketCount:      4,
					ByteCount:        400,
				},
				{
					InterfaceID:      "eni-range-1",
					DstPort:          5432,
					Protocol:         "tcp",
					Direction:        "ingress",
					SrcIsPublic:      true,
					ObservedSrcCIDRs: []string{"198.51.100.12/32"},
					Action:           "ACCEPT",
					PacketCount:      6,
					ByteCount:        600,
				},
			},
		}
		res, findings := NewTTNET003().Evaluate(&EvalContext{Live: live, Runtime: rt})
		if res.Status != model.CheckCompleted || len(findings) != 2 {
			t.Fatalf("expected 2 findings (tcp/22 and tcp/5432), got res=%+v findings=%+v", res, findings)
		}
		ports := map[int]model.VerificationStatus{}
		for _, f := range findings {
			if f.Severity != model.SeverityCritical || f.MatchProtocol != "tcp" {
				t.Fatalf("unexpected finding: %+v", f)
			}
			ports[f.MatchPort] = f.VerificationStatus
		}
		if ports[22] != model.VerificationConfirmed || ports[5432] != model.VerificationConfirmed {
			t.Fatalf("expected both 22 and 5432 confirmed, got %+v", ports)
		}
	})
}

func TestTTNET004_UnusedRuleOverlappingAndYoungFlowLog(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	oldCreated := now.Add(-30 * 24 * time.Hour)
	youngCreated := now.Add(-2 * 24 * time.Hour)
	window7d := model.TimeWindow{Start: now.Add(-7 * 24 * time.Hour), End: now}

	makeSnapWithSG := func(rules []model.IngressRule, confidence string) *model.LayerSnapshot {
		live := makeBaseVPCSnapshot(model.LayerLive)
		live.SecurityGroups["sg-app"] = &model.SecurityGroup{
			LogicalKey:       "sg-app",
			CloudID:          "sg-app",
			TerraformAddress: "aws_security_group.app",
			VPCKey:           "vpc-1",
			IngressRules:     rules,
			OriginLayer:      model.LayerLive,
		}
		live.Workloads["i-app"] = &model.Workload{
			LogicalKey:         "i-app",
			CloudID:            "i-app",
			Kind:               "ec2",
			VPCKey:             "vpc-1",
			SubnetKeys:         []string{"sub-priv"},
			AttachedSGKeys:     []string{"sg-app"},
			ENIMatchConfidence: confidence,
			ResolvedENIs:       []model.ENI{{ID: "eni-app-1", SubnetID: "sub-priv"}},
			OriginLayer:        model.LayerLive,
		}
		return live
	}

	broad5432 := model.IngressRule{
		SGKey:           "sg-app",
		Protocol:        "tcp",
		FromPort:        5432,
		ToPort:          5432,
		TargetType:      "cidr_v4",
		CanonicalTarget: "0.0.0.0/0",
		OriginLayer:     model.LayerLive,
	}
	narrow5432 := model.IngressRule{
		SGKey:           "sg-app",
		Protocol:        "tcp",
		FromPort:        5432,
		ToPort:          5432,
		TargetType:      "cidr_v4",
		CanonicalTarget: "10.0.1.0/24",
		OriginLayer:     model.LayerLive,
	}

	t.Run("unused broad rule over 7d with 30d flow log is MEDIUM Confirmed", func(t *testing.T) {
		live := makeSnapWithSG([]model.IngressRule{broad5432}, "exact")
		rt := &model.RuntimeEvidence{
			SchemaVersion: "v1",
			Window:        window7d,
			FlowLogCoverage: []model.FlowLogCoverage{{
				ResourceID:   "vpc-1",
				ResourceType: "vpc",
				Active:       true,
				TrafficType:  "ALL",
				CreatedAt:    &oldCreated,
			}},
		}
		res, findings := NewTTNET004().Evaluate(&EvalContext{Live: live, Runtime: rt, RuntimeMinWindow: 7 * 24 * time.Hour})
		if res.ID != "TT-NET-004" || res.Status != model.CheckCompleted || len(findings) != 1 {
			t.Fatalf("unexpected res=%+v findings=%+v", res, findings)
		}
		f := findings[0]
		if f.Severity != model.SeverityMedium || f.VerificationStatus != model.VerificationConfirmed {
			t.Fatalf("expected medium/confirmed, got %s/%s (%q)", f.Severity, f.VerificationStatus, f.Evidence.Runtime)
		}
		if f.MatchSGKey != "aws_security_group.app" || f.MatchResourceKey != "aws_security_group.app" || f.MatchRuleKey != broad5432.CanonicalKey() {
			t.Fatalf("unexpected match fields: %+v", f)
		}
	})

	t.Run("overlapping narrower rule traffic does not mask unused broad rule", func(t *testing.T) {
		live := makeSnapWithSG([]model.IngressRule{broad5432, narrow5432}, "exact")
		rt := &model.RuntimeEvidence{
			SchemaVersion: "v1",
			Window:        window7d,
			FlowLogCoverage: []model.FlowLogCoverage{{
				ResourceID:   "vpc-1",
				ResourceType: "vpc",
				Active:       true,
				TrafficType:  "ALL",
				CreatedAt:    &oldCreated,
			}},
			Observations: []model.FlowObservation{{
				InterfaceID:      "eni-app-1",
				DstPort:          5432,
				Protocol:         "tcp",
				Direction:        "ingress",
				SrcIsPublic:      false,
				ObservedSrcCIDRs: []string{"10.0.1.50/32"},
				Action:           "ACCEPT",
				PacketCount:      200,
			}},
		}
		res, findings := NewTTNET004().Evaluate(&EvalContext{Live: live, Runtime: rt})
		if res.Status != model.CheckCompleted || len(findings) != 1 {
			t.Fatalf("expected broad rule finding despite narrow rule traffic, got res=%+v findings=%+v", res, findings)
		}
		if findings[0].MatchRuleKey != broad5432.CanonicalKey() || findings[0].VerificationStatus != model.VerificationConfirmed {
			t.Fatalf("unexpected finding: %+v", findings[0])
		}
	})

	t.Run("external traffic outside narrower rule marks broad rule as used", func(t *testing.T) {
		live := makeSnapWithSG([]model.IngressRule{broad5432, narrow5432}, "exact")
		rt := &model.RuntimeEvidence{
			SchemaVersion: "v1",
			Window:        window7d,
			FlowLogCoverage: []model.FlowLogCoverage{{
				ResourceID:   "vpc-1",
				ResourceType: "vpc",
				Active:       true,
				TrafficType:  "ALL",
				CreatedAt:    &oldCreated,
			}},
			Observations: []model.FlowObservation{{
				InterfaceID:      "eni-app-1",
				DstPort:          5432,
				Protocol:         "tcp",
				Direction:        "ingress",
				SrcIsPublic:      true,
				ObservedSrcCIDRs: []string{"198.51.100.5/32"},
				Action:           "ACCEPT",
				PacketCount:      5,
			}},
		}
		res, findings := NewTTNET004().Evaluate(&EvalContext{Live: live, Runtime: rt})
		if res.Status != model.CheckCompleted || len(findings) != 0 {
			t.Fatalf("expected 0 findings when broad rule is exercised, got res=%+v findings=%+v", res, findings)
		}
	})

	t.Run("cross-SG narrower rule on same workload still isolates broad rule", func(t *testing.T) {
		live := makeSnapWithSG([]model.IngressRule{broad5432}, "exact")
		live.SecurityGroups["sg-narrow"] = &model.SecurityGroup{
			LogicalKey:  "sg-narrow",
			CloudID:     "sg-narrow",
			VPCKey:      "vpc-1",
			OriginLayer: model.LayerLive,
			IngressRules: []model.IngressRule{{
				SGKey:           "sg-narrow",
				Protocol:        "tcp",
				FromPort:        5432,
				ToPort:          5432,
				TargetType:      "cidr_v4",
				CanonicalTarget: "10.0.1.0/24",
				OriginLayer:     model.LayerLive,
			}},
		}
		live.Workloads["i-app"].AttachedSGKeys = []string{"sg-app", "sg-narrow"}
		rt := &model.RuntimeEvidence{
			SchemaVersion: "v1",
			Window:        window7d,
			FlowLogCoverage: []model.FlowLogCoverage{{
				ResourceID:   "vpc-1",
				ResourceType: "vpc",
				Active:       true,
				TrafficType:  "ALL",
				CreatedAt:    &oldCreated,
			}},
			Observations: []model.FlowObservation{{
				InterfaceID:      "eni-app-1",
				DstPort:          5432,
				Protocol:         "tcp",
				Direction:        "ingress",
				ObservedSrcCIDRs: []string{"10.0.1.50/32"},
				Action:           "ACCEPT",
				PacketCount:      10,
			}},
		}
		res, findings := NewTTNET004().Evaluate(&EvalContext{Live: live, Runtime: rt})
		if res.Status != model.CheckCompleted || len(findings) != 1 || findings[0].MatchSGKey != "aws_security_group.app" {
			t.Fatalf("expected broad SG rule to stay unused, got res=%+v findings=%+v", res, findings)
		}
	})

	t.Run("empty ObservedSrcCIDRs with SrcIsPublic exercises 0.0.0.0/0 unless narrower public rule exists", func(t *testing.T) {
		live := makeSnapWithSG([]model.IngressRule{broad5432}, "exact")
		rt := &model.RuntimeEvidence{
			SchemaVersion: "v1",
			Window:        window7d,
			FlowLogCoverage: []model.FlowLogCoverage{{
				ResourceID:   "vpc-1",
				ResourceType: "vpc",
				Active:       true,
				TrafficType:  "ALL",
				CreatedAt:    &oldCreated,
			}},
			Observations: []model.FlowObservation{{
				InterfaceID: "eni-app-1",
				DstPort:     5432,
				Protocol:    "tcp",
				Direction:   "ingress",
				SrcIsPublic: true,
				Action:      "ACCEPT",
				PacketCount: 3,
			}},
		}
		_, findings := NewTTNET004().Evaluate(&EvalContext{Live: live, Runtime: rt})
		if len(findings) != 0 {
			t.Fatalf("expected broad rule used when SrcIsPublic and no narrower public rule, got %+v", findings)
		}

		live.SecurityGroups["sg-app"].IngressRules = append(live.SecurityGroups["sg-app"].IngressRules, model.IngressRule{
			SGKey:           "sg-app",
			Protocol:        "tcp",
			FromPort:        5432,
			ToPort:          5432,
			TargetType:      "cidr_v4",
			CanonicalTarget: "198.51.100.0/24",
			OriginLayer:     model.LayerLive,
		})
		_, findings = NewTTNET004().Evaluate(&EvalContext{Live: live, Runtime: rt})
		if len(findings) != 1 {
			t.Fatalf("expected broad rule still flagged when narrower public rule exists, got %+v", findings)
		}
	})

	t.Run("young flow log created 2d ago emits Not Verified", func(t *testing.T) {
		live := makeSnapWithSG([]model.IngressRule{broad5432}, "exact")
		live.FlowLogCoverages = []model.FlowLogCoverage{{
			ResourceID:   "vpc-1",
			ResourceType: "vpc",
			Active:       true,
			TrafficType:  "ALL",
			CreatedAt:    &youngCreated,
		}}
		rt := &model.RuntimeEvidence{
			SchemaVersion: "v1",
			Window:        window7d,
			FlowLogCoverage: []model.FlowLogCoverage{{
				ResourceID:   "vpc-1",
				ResourceType: "vpc",
				Active:       true,
				TrafficType:  "ALL",
				CreatedAt:    nil, // must not shadow Live CreatedAt
			}},
		}
		res, findings := NewTTNET004().Evaluate(&EvalContext{Live: live, Runtime: rt, RuntimeMinWindow: 7 * 24 * time.Hour})
		if res.Status != model.CheckCompleted || len(findings) != 1 {
			t.Fatalf("expected 1 finding, got res=%+v findings=%+v", res, findings)
		}
		if findings[0].VerificationStatus != model.VerificationNotVerified {
			t.Fatalf("expected not_verified for young flow log, got %s (%q)", findings[0].VerificationStatus, findings[0].Evidence.Runtime)
		}
	})

	t.Run("short runtime window emits Not Verified even with old flow log", func(t *testing.T) {
		live := makeSnapWithSG([]model.IngressRule{broad5432}, "exact")
		rt := &model.RuntimeEvidence{
			SchemaVersion: "v1",
			Window:        model.TimeWindow{Start: now.Add(-3 * 24 * time.Hour), End: now},
			FlowLogCoverage: []model.FlowLogCoverage{{
				ResourceID:   "vpc-1",
				ResourceType: "vpc",
				Active:       true,
				TrafficType:  "ALL",
				CreatedAt:    &oldCreated,
			}},
		}
		res, findings := NewTTNET004().Evaluate(&EvalContext{Live: live, Runtime: rt, RuntimeMinWindow: 7 * 24 * time.Hour})
		if res.Status != model.CheckCompleted || len(findings) != 1 {
			t.Fatalf("expected 1 finding, got res=%+v findings=%+v", res, findings)
		}
		if findings[0].VerificationStatus != model.VerificationNotVerified {
			t.Fatalf("expected not_verified for short window, got %s", findings[0].VerificationStatus)
		}
	})

	t.Run("unattached SG returns not-applicable", func(t *testing.T) {
		live := makeBaseVPCSnapshot(model.LayerLive)
		live.SecurityGroups["sg-unattached"] = &model.SecurityGroup{
			LogicalKey:   "sg-unattached",
			CloudID:      "sg-unattached",
			VPCKey:       "vpc-1",
			IngressRules: []model.IngressRule{broad5432},
			OriginLayer:  model.LayerLive,
		}
		rt := &model.RuntimeEvidence{SchemaVersion: "v1", Window: window7d}
		res, findings := NewTTNET004().Evaluate(&EvalContext{Live: live, Runtime: rt})
		if res.Status != model.CheckNotApplicable || len(findings) != 0 {
			t.Fatalf("expected not-applicable with 0 findings, got res=%+v findings=%+v", res, findings)
		}
	})

	t.Run("broad 0-65535 rule ignores v2 unknown ephemeral return traffic unless tcp_syn_only", func(t *testing.T) {
		broadAll := model.IngressRule{
			SGKey:           "sg-app",
			Protocol:        "all",
			FromPort:        0,
			ToPort:          65535,
			TargetType:      "cidr_v4",
			CanonicalTarget: "0.0.0.0/0",
			OriginLayer:     model.LayerLive,
		}
		live := makeSnapWithSG([]model.IngressRule{broadAll}, "exact")
		rt := &model.RuntimeEvidence{
			SchemaVersion: "v1",
			Window:        window7d,
			FlowLogCoverage: []model.FlowLogCoverage{{
				ResourceID:   "vpc-1",
				ResourceType: "vpc",
				Active:       true,
				TrafficType:  "ALL",
				CreatedAt:    &oldCreated,
			}},
			Observations: []model.FlowObservation{{
				InterfaceID:      "eni-app-1",
				DstPort:          51234,
				Protocol:         "tcp",
				Direction:        "unknown",
				SrcIsPublic:      true,
				ObservedSrcCIDRs: []string{"198.51.100.1/32"},
				Action:           "ACCEPT",
				PacketCount:      100,
			}},
		}
		res, findings := NewTTNET004().Evaluate(&EvalContext{Live: live, Runtime: rt})
		if res.Status != model.CheckCompleted || len(findings) != 1 {
			t.Fatalf("expected broad all rule flagged unused, got res=%+v findings=%+v", res, findings)
		}
		if !strings.Contains(strings.ToLower(findings[0].Evidence.Runtime), "return") {
			t.Fatalf("expected return-traffic filtering note in evidence, got %q", findings[0].Evidence.Runtime)
		}

		// With tcp_syn_only=true, ephemeral destination port counts as inbound initiation.
		rt.Observations[0].TCPSynOnly = boolPtr(true)
		_, findings = NewTTNET004().Evaluate(&EvalContext{Live: live, Runtime: rt})
		if len(findings) != 0 {
			t.Fatalf("expected tcp_syn_only=true to count as exercising rule, got %+v", findings)
		}
	})

	t.Run("ambiguous RDS attached to SG emits Not Verified", func(t *testing.T) {
		live := makeSnapWithSG([]model.IngressRule{broad5432}, "ambiguous")
		live.Workloads["i-app"].Kind = "rds"
		rt := &model.RuntimeEvidence{
			SchemaVersion: "v1",
			Window:        window7d,
			FlowLogCoverage: []model.FlowLogCoverage{{
				ResourceID:   "vpc-1",
				ResourceType: "vpc",
				Active:       true,
				TrafficType:  "ALL",
				CreatedAt:    &oldCreated,
			}},
		}
		res, findings := NewTTNET004().Evaluate(&EvalContext{Live: live, Runtime: rt})
		if res.Status != model.CheckCompleted || len(findings) != 1 || findings[0].VerificationStatus != model.VerificationNotVerified {
			t.Fatalf("expected not_verified for ambiguous RDS, got res=%+v findings=%+v", res, findings)
		}
	})

	for _, kind := range []string{"ec2", "rds"} {
		t.Run("live "+kind+" with unresolved ENIs emits Not Verified in TT-NET-004", func(t *testing.T) {
			live := makeSnapWithSG([]model.IngressRule{broad5432}, "none")
			live.Workloads["i-app"].Kind = kind
			live.Workloads["i-app"].ResolvedENIs = nil
			rt := &model.RuntimeEvidence{
				SchemaVersion: "v1",
				Window:        window7d,
				FlowLogCoverage: []model.FlowLogCoverage{{
					ResourceID:   "vpc-1",
					ResourceType: "vpc",
					Active:       true,
					TrafficType:  "ALL",
					CreatedAt:    &oldCreated,
				}},
			}
			res, findings := NewTTNET004().Evaluate(&EvalContext{Live: live, Runtime: rt})
			if res.Status != model.CheckCompleted || len(findings) != 1 {
				t.Fatalf("expected 1 finding, got res=%+v findings=%+v", res, findings)
			}
			if findings[0].VerificationStatus != model.VerificationNotVerified {
				t.Fatalf("expected not_verified for live %s with no ENIs, got %s (%q)", kind, findings[0].VerificationStatus, findings[0].Evidence.Runtime)
			}
			if !strings.Contains(strings.ToLower(findings[0].Evidence.Runtime), "no enis resolved") {
				t.Fatalf("expected diagnostic mentioning no ENIs resolved, got %q", findings[0].Evidence.Runtime)
			}
		})
	}

	t.Run("offline declared workload with empty ResolvedENIs stays Confirmed", func(t *testing.T) {
		declared := makeBaseVPCSnapshot(model.LayerDeclared)
		declared.SecurityGroups["sg-app"] = &model.SecurityGroup{
			LogicalKey:   "sg-app",
			CloudID:      "sg-app",
			VPCKey:       "vpc-1",
			IngressRules: []model.IngressRule{broad5432},
			OriginLayer:  model.LayerDeclared,
		}
		declared.Workloads["i-app"] = &model.Workload{
			LogicalKey:     "i-app",
			CloudID:        "i-app",
			Kind:           "ec2",
			VPCKey:         "vpc-1",
			SubnetKeys:     []string{"sub-priv"},
			AttachedSGKeys: []string{"sg-app"},
			OriginLayer:    model.LayerDeclared,
		}
		rt := &model.RuntimeEvidence{
			SchemaVersion: "v1",
			Window:        window7d,
			FlowLogCoverage: []model.FlowLogCoverage{{
				ResourceID:   "vpc-1",
				ResourceType: "vpc",
				Active:       true,
				TrafficType:  "ALL",
				CreatedAt:    &oldCreated,
			}},
		}
		res, findings := NewTTNET004().Evaluate(&EvalContext{Declared: declared, Runtime: rt})
		if res.Status != model.CheckCompleted || len(findings) != 1 || findings[0].VerificationStatus != model.VerificationConfirmed {
			t.Fatalf("expected offline declared workload to stay confirmed, got res=%+v findings=%+v", res, findings)
		}
	})

	t.Run("determinism check across repeated runs", func(t *testing.T) {
		live := makeSnapWithSG([]model.IngressRule{broad5432}, "exact")
		rt := &model.RuntimeEvidence{
			SchemaVersion: "v1",
			Window:        window7d,
			FlowLogCoverage: []model.FlowLogCoverage{{
				ResourceID:   "vpc-1",
				ResourceType: "vpc",
				Active:       true,
				TrafficType:  "ALL",
				CreatedAt:    &oldCreated,
			}},
		}
		_, f1 := NewTTNET004().Evaluate(&EvalContext{Live: live, Runtime: rt})
		_, f2 := NewTTNET004().Evaluate(&EvalContext{Live: live, Runtime: rt})
		if !slices.EqualFunc(f1, f2, func(a, b model.Finding) bool {
			return a.ID == b.ID && a.Title == b.Title && a.MatchRuleKey == b.MatchRuleKey && a.Evidence.Runtime == b.Evidence.Runtime
		}) {
			t.Fatalf("non-deterministic findings: %+v vs %+v", f1, f2)
		}
	})
}

func TestV020_NACLMitigation(t *testing.T) {
	t.Run("NACL denying tcp/5432 suppresses TT-NET-001 and emits NACL-mitigated TT-NET-002 while allowing tcp/22", func(t *testing.T) {
		live := makeBaseVPCSnapshot(model.LayerLive)
		live.NetworkACLs["nacl-pub"] = &model.NetworkACL{
			LogicalKey:  "nacl-pub",
			CloudID:     "acl-pub",
			VPCKey:      "vpc-1",
			SubnetKeys:  []string{"sub-pub"},
			OriginLayer: model.LayerLive,
			IngressRules: []model.NACLRule{
				{RuleNumber: 50, Protocol: "tcp", FromPort: 5432, ToPort: 5432, CIDR: "0.0.0.0/0", Action: "deny"},
				{RuleNumber: 100, Protocol: "all", FromPort: 0, ToPort: 65535, CIDR: "0.0.0.0/0", Action: "allow"},
			},
			EgressRules: []model.NACLRule{
				{RuleNumber: 100, Protocol: "all", FromPort: 0, ToPort: 65535, CIDR: "0.0.0.0/0", Action: "allow", Egress: true},
			},
		}
		live.SecurityGroups["sg-pub"] = &model.SecurityGroup{
			LogicalKey:       "sg-pub",
			CloudID:          "sg-pub",
			TerraformAddress: "aws_security_group.pub",
			VPCKey:           "vpc-1",
			OriginLayer:      model.LayerLive,
			IngressRules: []model.IngressRule{
				{SGKey: "sg-pub", Protocol: "tcp", FromPort: 5432, ToPort: 5432, TargetType: "cidr_v4", CanonicalTarget: "0.0.0.0/0", OriginLayer: model.LayerLive},
				{SGKey: "sg-pub", Protocol: "tcp", FromPort: 22, ToPort: 22, TargetType: "cidr_v4", CanonicalTarget: "0.0.0.0/0", OriginLayer: model.LayerLive},
			},
		}
		live.Workloads["i-pub"] = &model.Workload{
			LogicalKey:       "i-pub",
			CloudID:          "i-pub",
			TerraformAddress: "aws_instance.pub",
			Kind:             "ec2",
			VPCKey:           "vpc-1",
			SubnetKeys:       []string{"sub-pub"},
			AttachedSGKeys:   []string{"sg-pub"},
			PublicIP:         "198.51.100.10",
			OriginLayer:      model.LayerLive,
		}

		ctx := &EvalContext{Live: live}
		res1, f1 := NewTTNET001().Evaluate(ctx)
		if res1.Status != model.CheckCompleted || len(f1) != 1 {
			t.Fatalf("expected 1 TT-NET-001 finding (tcp/22 only), got res=%+v findings=%+v", res1, f1)
		}
		if f1[0].MatchProtocol != "tcp" || f1[0].MatchPort != 22 || f1[0].Severity != model.SeverityHigh {
			t.Fatalf("unexpected TT-NET-001 finding: %+v", f1[0])
		}

		res2, f2 := NewTTNET002().Evaluate(ctx)
		if res2.Status != model.CheckCompleted || len(f2) != 1 {
			t.Fatalf("expected 1 NACL-mitigated TT-NET-002 finding (tcp/5432 only), got res=%+v findings=%+v", res2, f2)
		}
		if f2[0].MatchRuleKey != "tcp:5432-5432:cidr_v4:0.0.0.0/0" || f2[0].Severity != model.SeverityLow {
			t.Fatalf("unexpected TT-NET-002 finding: %+v", f2[0])
		}
		if !strings.Contains(f2[0].Evidence.Live, "mitigated by NACL nacl-pub") {
			t.Fatalf("expected NACL mitigation note in TT-NET-002 live evidence, got %q", f2[0].Evidence.Live)
		}
	})

	t.Run("NACL denying wildcard rule suppresses TT-NET-001 and emits NACL-mitigated TT-NET-002", func(t *testing.T) {
		live := makeBaseVPCSnapshot(model.LayerLive)
		live.NetworkACLs["nacl-deny"] = &model.NetworkACL{
			LogicalKey:  "nacl-deny",
			CloudID:     "acl-deny",
			VPCKey:      "vpc-1",
			SubnetKeys:  []string{"sub-pub"},
			OriginLayer: model.LayerLive,
			IngressRules: []model.NACLRule{
				{RuleNumber: 100, Protocol: "tcp", FromPort: 443, ToPort: 443, CIDR: "0.0.0.0/0", Action: "allow"},
			},
			EgressRules: []model.NACLRule{
				{RuleNumber: 100, Protocol: "all", FromPort: 0, ToPort: 65535, CIDR: "0.0.0.0/0", Action: "allow", Egress: true},
			},
		}
		live.SecurityGroups["sg-wc"] = &model.SecurityGroup{
			LogicalKey:  "sg-wc",
			CloudID:     "sg-wc",
			VPCKey:      "vpc-1",
			OriginLayer: model.LayerLive,
			IngressRules: []model.IngressRule{
				{SGKey: "sg-wc", Protocol: "tcp", FromPort: 0, ToPort: 65535, TargetType: "cidr_v4", CanonicalTarget: "0.0.0.0/0", OriginLayer: model.LayerLive},
			},
		}
		live.Workloads["i-pub"] = &model.Workload{
			LogicalKey:     "i-pub",
			CloudID:        "i-pub",
			Kind:           "ec2",
			VPCKey:         "vpc-1",
			SubnetKeys:     []string{"sub-pub"},
			AttachedSGKeys: []string{"sg-wc"},
			PublicIP:       "198.51.100.11",
			OriginLayer:    model.LayerLive,
		}

		ctx := &EvalContext{Live: live}
		_, f1 := NewTTNET001().Evaluate(ctx)
		if len(f1) != 0 {
			t.Fatalf("expected 0 TT-NET-001 findings when NACL allows only 443, got %+v", f1)
		}
		_, f2 := NewTTNET002().Evaluate(ctx)
		if len(f2) != 1 || !strings.Contains(f2[0].Evidence.Live, "mitigated by NACL nacl-deny") {
			t.Fatalf("expected 1 NACL-mitigated TT-NET-002 finding, got %+v", f2)
		}
	})
}

func TestV020_ManagedPrefixListExpansion(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	oldCreated := now.Add(-30 * 24 * time.Hour)
	window7d := model.TimeWindow{Start: now.Add(-7 * 24 * time.Hour), End: now}

	t.Run("public CIDR from Managed Prefix List triggers TT-NET-001 with via prefix list evidence", func(t *testing.T) {
		live := makeBaseVPCSnapshot(model.LayerLive)
		live.ManagedPrefixLists["pl-partner"] = &model.ManagedPrefixList{
			LogicalKey:    "pl-partner",
			CloudID:       "pl-0abc1234",
			Name:          "partner-cidrs",
			AddressFamily: "IPv4",
			CIDRs:         []string{"10.20.0.0/16", "198.51.100.0/24"},
			OriginLayer:   model.LayerLive,
		}
		live.SecurityGroups["sg-db"] = &model.SecurityGroup{
			LogicalKey:       "sg-db",
			CloudID:          "sg-db",
			TerraformAddress: "aws_security_group.db",
			VPCKey:           "vpc-1",
			OriginLayer:      model.LayerLive,
			IngressRules: []model.IngressRule{{
				SGKey:           "sg-db",
				Protocol:        "tcp",
				FromPort:        5432,
				ToPort:          5432,
				TargetType:      "prefix_list",
				CanonicalTarget: "pl-0abc1234",
				OriginLayer:     model.LayerLive,
			}},
		}
		live.Workloads["i-db"] = &model.Workload{
			LogicalKey:       "i-db",
			CloudID:          "i-db",
			TerraformAddress: "aws_instance.db",
			Kind:             "ec2",
			VPCKey:           "vpc-1",
			SubnetKeys:       []string{"sub-pub"},
			AttachedSGKeys:   []string{"sg-db"},
			PublicIP:         "203.0.113.50",
			OriginLayer:      model.LayerLive,
		}

		res, findings := NewTTNET001().Evaluate(&EvalContext{Live: live})
		if res.Status != model.CheckCompleted || len(findings) != 1 {
			t.Fatalf("expected 1 TT-NET-001 finding, got res=%+v findings=%+v", res, findings)
		}
		f := findings[0]
		if f.Severity != model.SeverityCritical || f.MatchPort != 5432 || f.MatchProtocol != "tcp" {
			t.Fatalf("unexpected finding: %+v", f)
		}
		if !strings.Contains(f.Evidence.Live, "via prefix list pl-0abc1234") {
			t.Fatalf("expected prefix list provenance in live evidence, got %q", f.Evidence.Live)
		}
	})

	t.Run("broad CIDR from Managed Prefix List triggers TT-NET-004 when unused", func(t *testing.T) {
		live := makeBaseVPCSnapshot(model.LayerLive)
		live.ManagedPrefixLists["pl-broad"] = &model.ManagedPrefixList{
			LogicalKey:    "pl-broad",
			CloudID:       "pl-broad999",
			Name:          "broad-corp",
			AddressFamily: "IPv4",
			CIDRs:         []string{"10.0.0.0/8"},
			OriginLayer:   model.LayerLive,
		}
		live.SecurityGroups["sg-app"] = &model.SecurityGroup{
			LogicalKey:       "sg-app",
			CloudID:          "sg-app",
			TerraformAddress: "aws_security_group.app",
			VPCKey:           "vpc-1",
			OriginLayer:      model.LayerLive,
			IngressRules: []model.IngressRule{{
				SGKey:           "sg-app",
				Protocol:        "tcp",
				FromPort:        5432,
				ToPort:          5432,
				TargetType:      "prefix_list",
				CanonicalTarget: "pl-broad999",
				OriginLayer:     model.LayerLive,
			}},
		}
		live.Workloads["i-app"] = &model.Workload{
			LogicalKey:         "i-app",
			CloudID:            "i-app",
			Kind:               "ec2",
			VPCKey:             "vpc-1",
			SubnetKeys:         []string{"sub-priv"},
			AttachedSGKeys:     []string{"sg-app"},
			ENIMatchConfidence: "exact",
			ResolvedENIs:       []model.ENI{{ID: "eni-app-1", SubnetID: "sub-priv"}},
			OriginLayer:        model.LayerLive,
		}
		rt := &model.RuntimeEvidence{
			SchemaVersion: "v1",
			Window:        window7d,
			FlowLogCoverage: []model.FlowLogCoverage{{
				ResourceID:   "vpc-1",
				ResourceType: "vpc",
				Active:       true,
				TrafficType:  "ALL",
				CreatedAt:    &oldCreated,
			}},
		}

		res, findings := NewTTNET004().Evaluate(&EvalContext{Live: live, Runtime: rt})
		if res.Status != model.CheckCompleted || len(findings) != 1 {
			t.Fatalf("expected 1 TT-NET-004 finding for unused broad prefix list CIDR, got res=%+v findings=%+v", res, findings)
		}
		f := findings[0]
		if f.VerificationStatus != model.VerificationConfirmed || f.MatchRuleKey != "tcp:5432-5432:cidr_v4:10.0.0.0/8" {
			t.Fatalf("unexpected finding: %+v", f)
		}
		if !strings.Contains(f.Evidence.Live, "via prefix list pl-broad999") {
			t.Fatalf("expected prefix list provenance in TT-NET-004 evidence, got %q", f.Evidence.Live)
		}
	})
}

func TestV020_LoadBalancerAndEKSExposure(t *testing.T) {
	t.Run("internet-facing ALB exposing private ECS service on sensitive port triggers TT-NET-001 with LB hop evidence", func(t *testing.T) {
		live := makeBaseVPCSnapshot(model.LayerLive)
		live.SecurityGroups["sg-alb"] = &model.SecurityGroup{
			LogicalKey:  "sg-alb",
			CloudID:     "sg-alb",
			VPCKey:      "vpc-1",
			OriginLayer: model.LayerLive,
			IngressRules: []model.IngressRule{{
				SGKey:           "sg-alb",
				Protocol:        "tcp",
				FromPort:        443,
				ToPort:          443,
				TargetType:      "cidr_v4",
				CanonicalTarget: "0.0.0.0/0",
				OriginLayer:     model.LayerLive,
			}},
		}
		live.SecurityGroups["sg-ecs"] = &model.SecurityGroup{
			LogicalKey:  "sg-ecs",
			CloudID:     "sg-ecs",
			VPCKey:      "vpc-1",
			OriginLayer: model.LayerLive,
			IngressRules: []model.IngressRule{{
				SGKey:           "sg-ecs",
				Protocol:        "tcp",
				FromPort:        9200,
				ToPort:          9200,
				TargetType:      "source_sg",
				CanonicalTarget: "sg-alb",
				OriginLayer:     model.LayerLive,
			}},
		}
		live.TargetGroups["tg-es"] = &model.TargetGroup{
			LogicalKey:  "tg-es",
			CloudID:     "arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/es/1",
			Name:        "es-tg",
			VPCKey:      "vpc-1",
			Port:        9200,
			Protocol:    "HTTP",
			TargetType:  "ip",
			OriginLayer: model.LayerLive,
		}
		live.LoadBalancers["alb-prod"] = &model.LoadBalancer{
			LogicalKey:        "alb-prod",
			CloudID:           "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/prod-alb/1",
			Name:              "prod-alb",
			Type:              "application",
			Scheme:            "internet-facing",
			VPCKey:            "vpc-1",
			SubnetKeys:        []string{"sub-pub"},
			SecurityGroupKeys: []string{"sg-alb"},
			Listeners: []model.LBListener{{
				LogicalKey:             "listener-443",
				Port:                   443,
				Protocol:               "HTTPS",
				DefaultTargetGroupKeys: []string{"tg-es"},
			}},
			OriginLayer: model.LayerLive,
		}
		live.Workloads["ecs-search"] = &model.Workload{
			LogicalKey:       "ecs-search",
			CloudID:          "arn:aws:ecs:us-east-1:123456789012:service/prod/search",
			TerraformAddress: "aws_ecs_service.search",
			Kind:             "ecs",
			VPCKey:           "vpc-1",
			SubnetKeys:       []string{"sub-priv"},
			AttachedSGKeys:   []string{"sg-ecs"},
			TargetGroupKeys:  []string{"tg-es"},
			ContainerPorts:   []int{9200},
			OriginLayer:      model.LayerLive,
		}

		res, findings := NewTTNET001().Evaluate(&EvalContext{Live: live})
		if res.Status != model.CheckCompleted || len(findings) != 1 {
			t.Fatalf("expected 1 LB TT-NET-001 finding, got res=%+v findings=%+v", res, findings)
		}
		f := findings[0]
		if f.Severity != model.SeverityCritical || f.Resource.Type != "aws_ecs_service" {
			t.Fatalf("expected CRITICAL aws_ecs_service finding, got %+v", f)
		}
		if f.MatchProtocol != "tcp" || f.MatchPort != 9200 || f.MatchSGKey != "" || f.MatchRuleKey != "" {
			t.Fatalf("unexpected LB finding correlation fields: %+v", f)
		}
		if !strings.Contains(f.Evidence.Live, "ALB prod-alb") || !strings.Contains(f.Evidence.Live, "listener tcp/443 -> target group tg-es:9200") {
			t.Fatalf("expected full LB hop in live evidence, got %q", f.Evidence.Live)
		}
		if !strings.Contains(f.Remediation, "prod-alb") {
			t.Fatalf("expected tailored LB remediation, got %q", f.Remediation)
		}
	})

	t.Run("internet-facing NLB exposing private EC2 on tcp/5432 triggers TT-NET-001 and TT-NET-003 handles nil SG cleanly", func(t *testing.T) {
		now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
		oldCreated := now.Add(-30 * 24 * time.Hour)
		window := model.TimeWindow{Start: now.Add(-7 * 24 * time.Hour), End: now}

		live := makeBaseVPCSnapshot(model.LayerLive)
		live.SecurityGroups["sg-priv-db"] = &model.SecurityGroup{
			LogicalKey:  "sg-priv-db",
			CloudID:     "sg-priv-db",
			VPCKey:      "vpc-1",
			OriginLayer: model.LayerLive,
			IngressRules: []model.IngressRule{{
				SGKey:           "sg-priv-db",
				Protocol:        "tcp",
				FromPort:        5432,
				ToPort:          5432,
				TargetType:      "cidr_v4",
				CanonicalTarget: "10.0.1.0/24",
				OriginLayer:     model.LayerLive,
			}},
		}
		live.TargetGroups["tg-pg"] = &model.TargetGroup{
			LogicalKey:  "tg-pg",
			CloudID:     "tg-pg",
			Name:        "pg-tg",
			VPCKey:      "vpc-1",
			Port:        5432,
			Protocol:    "TCP",
			TargetType:  "instance",
			Targets:     []model.LBTarget{{ID: "i-db-priv", Port: 5432}},
			OriginLayer: model.LayerLive,
		}
		live.LoadBalancers["nlb-db"] = &model.LoadBalancer{
			LogicalKey: "nlb-db",
			CloudID:    "nlb-db",
			Name:       "db-nlb",
			Type:       "network",
			Scheme:     "internet-facing",
			VPCKey:     "vpc-1",
			SubnetKeys: []string{"sub-pub"},
			Listeners: []model.LBListener{{
				LogicalKey:             "nlb-l-5432",
				Port:                   5432,
				Protocol:               "TCP",
				DefaultTargetGroupKeys: []string{"tg-pg"},
			}},
			OriginLayer: model.LayerLive,
		}
		live.Workloads["i-db-priv"] = &model.Workload{
			LogicalKey:         "i-db-priv",
			CloudID:            "i-db-priv",
			TerraformAddress:   "aws_instance.db",
			Kind:               "ec2",
			VPCKey:             "vpc-1",
			SubnetKeys:         []string{"sub-priv"},
			AttachedSGKeys:     []string{"sg-priv-db"},
			ENIMatchConfidence: "exact",
			ResolvedENIs:       []model.ENI{{ID: "eni-db-priv", SubnetID: "sub-priv", PrivateIP: "10.0.2.20"}},
			OriginLayer:        model.LayerLive,
		}
		live.FlowLogCoverages = []model.FlowLogCoverage{{
			ResourceID:   "vpc-1",
			ResourceType: "vpc",
			Active:       true,
			TrafficType:  "ALL",
			CreatedAt:    &oldCreated,
		}}

		rt := &model.RuntimeEvidence{
			SchemaVersion:   "v1",
			Window:          window,
			FlowLogCoverage: live.FlowLogCoverages,
			Observations: []model.FlowObservation{{
				InterfaceID:      "eni-db-priv",
				DstPort:          5432,
				Protocol:         "tcp",
				Direction:        "ingress",
				SrcIsPublic:      true,
				ObservedSrcCIDRs: []string{"198.51.100.8/32"},
				Action:           "ACCEPT",
				PacketCount:      44,
				ByteCount:        8800,
			}},
		}

		ctx := &EvalContext{Live: live, Runtime: rt}
		res1, f1 := NewTTNET001().Evaluate(ctx)
		if res1.Status != model.CheckCompleted || len(f1) != 1 {
			t.Fatalf("expected 1 NLB TT-NET-001 finding, got res=%+v findings=%+v", res1, f1)
		}
		if !strings.Contains(f1[0].Evidence.Live, "NLB db-nlb") {
			t.Fatalf("expected NLB hop in evidence, got %q", f1[0].Evidence.Live)
		}

		res3, f3 := NewTTNET003().Evaluate(ctx)
		if res3.Status != model.CheckCompleted || len(f3) != 1 {
			t.Fatalf("expected 1 TT-NET-003 finding for NLB target, got res=%+v findings=%+v", res3, f3)
		}
		if f3[0].VerificationStatus != model.VerificationConfirmed || f3[0].MatchSGKey != "" || f3[0].MatchRuleKey != "" {
			t.Fatalf("unexpected TT-NET-003 finding for LB target: %+v", f3[0])
		}
	})

	t.Run("EKS public endpoint 0.0.0.0/0 triggers TT-NET-001 on tcp/6443 and private EKS does not", func(t *testing.T) {
		live := makeBaseVPCSnapshot(model.LayerLive)
		live.Workloads["eks:prod"] = &model.Workload{
			LogicalKey:           "eks:prod",
			CloudID:              "prod",
			TerraformAddress:     "aws_eks_cluster.prod",
			Kind:                 "eks",
			VPCKey:               "vpc-1",
			SubnetKeys:           []string{"sub-priv"},
			Port:                 6443,
			ClusterName:          "prod",
			EndpointPublicAccess: true,
			PublicAccessCIDRs:    []string{"0.0.0.0/0"},
			OriginLayer:          model.LayerLive,
		}
		live.Workloads["eks:private"] = &model.Workload{
			LogicalKey:           "eks:private",
			CloudID:              "private",
			TerraformAddress:     "aws_eks_cluster.private",
			Kind:                 "eks",
			VPCKey:               "vpc-1",
			SubnetKeys:           []string{"sub-priv"},
			Port:                 6443,
			ClusterName:          "private",
			EndpointPublicAccess: false,
			OriginLayer:          model.LayerLive,
		}

		res, findings := NewTTNET001().Evaluate(&EvalContext{Live: live})
		if res.Status != model.CheckCompleted || len(findings) != 1 {
			t.Fatalf("expected 1 EKS TT-NET-001 finding, got res=%+v findings=%+v", res, findings)
		}
		f := findings[0]
		if f.Severity != model.SeverityHigh || f.Resource.Type != "aws_eks_cluster" || f.Resource.TerraformAddress != "aws_eks_cluster.prod" {
			t.Fatalf("unexpected EKS finding: %+v", f)
		}
		if f.MatchProtocol != "tcp" || f.MatchPort != 6443 || f.MatchSGKey != "" || f.MatchRuleKey != "" {
			t.Fatalf("unexpected EKS match fields: %+v", f)
		}
		if !strings.Contains(f.Evidence.Live, "endpoint_public_access=true") || !strings.Contains(f.Evidence.Live, "0.0.0.0/0") {
			t.Fatalf("expected EKS endpoint evidence, got %q", f.Evidence.Live)
		}
		wantRem := "Set endpoint_public_access = false or restrict public_access_cidrs to trusted corporate CIDRs."
		if f.Remediation != wantRem {
			t.Fatalf("unexpected EKS remediation:\n got: %q\nwant: %q", f.Remediation, wantRem)
		}
	})
}

func TestV020_CustomPortPolicy(t *testing.T) {
	policy, err := model.NewPortPolicy("merge", []int{9092}, nil, []int{22})
	if err != nil {
		t.Fatalf("NewPortPolicy error: %v", err)
	}

	live := makeBaseVPCSnapshot(model.LayerLive)
	live.SecurityGroups["sg-custom"] = &model.SecurityGroup{
		LogicalKey:  "sg-custom",
		CloudID:     "sg-custom",
		VPCKey:      "vpc-1",
		OriginLayer: model.LayerLive,
		IngressRules: []model.IngressRule{
			{SGKey: "sg-custom", Protocol: "tcp", FromPort: 9092, ToPort: 9092, TargetType: "cidr_v4", CanonicalTarget: "0.0.0.0/0", OriginLayer: model.LayerLive},
			{SGKey: "sg-custom", Protocol: "tcp", FromPort: 22, ToPort: 22, TargetType: "cidr_v4", CanonicalTarget: "0.0.0.0/0", OriginLayer: model.LayerLive},
		},
	}
	live.Workloads["i-kafka"] = &model.Workload{
		LogicalKey:     "i-kafka",
		CloudID:        "i-kafka",
		Kind:           "ec2",
		VPCKey:         "vpc-1",
		SubnetKeys:     []string{"sub-pub"},
		AttachedSGKeys: []string{"sg-custom"},
		PublicIP:       "198.51.100.90",
		OriginLayer:    model.LayerLive,
	}

	res, findings := NewTTNET001().Evaluate(&EvalContext{Live: live, PortPolicy: &policy})
	if res.Status != model.CheckCompleted || len(findings) != 1 {
		t.Fatalf("expected 1 finding for custom Tier1 port 9092 with port 22 excluded, got res=%+v findings=%+v", res, findings)
	}
	if findings[0].MatchPort != 9092 || findings[0].Severity != model.SeverityCritical {
		t.Fatalf("expected CRITICAL finding on port 9092, got %+v", findings[0])
	}

	// Verify TT-NET-002 also respects custom PortPolicy on private workloads.
	live.Workloads["i-kafka"].SubnetKeys = []string{"sub-priv"}
	live.Workloads["i-kafka"].PublicIP = ""
	res2, f2 := NewTTNET002().Evaluate(&EvalContext{Live: live, PortPolicy: &policy})
	if res2.Status != model.CheckCompleted || len(f2) != 1 {
		t.Fatalf("expected 1 TT-NET-002 finding for custom port 9092 only, got res=%+v findings=%+v", res2, f2)
	}
	if f2[0].MatchRuleKey != "tcp:9092-9092:cidr_v4:0.0.0.0/0" || f2[0].Severity != model.SeverityLow {
		t.Fatalf("unexpected TT-NET-002 finding: %+v", f2[0])
	}
}
