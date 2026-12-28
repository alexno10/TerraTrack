package engine_test

import (
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/alexno10/TerraTrack/internal/config"
	"github.com/alexno10/TerraTrack/internal/engine"
	"github.com/alexno10/TerraTrack/internal/ingest/aws"
	"github.com/alexno10/TerraTrack/internal/ingest/runtime"
	"github.com/alexno10/TerraTrack/internal/ingest/tfplan"
	"github.com/alexno10/TerraTrack/internal/ingest/tfstate"
	"github.com/alexno10/TerraTrack/internal/model"
)

func boolPtr(v bool) *bool { return &v }

func fixedNow() time.Time {
	return time.Date(2026, 12, 24, 14, 0, 0, 0, time.UTC)
}

func newPublicEC2Snapshot(layer model.Layer, instanceID, tfAddr, sgID, sgAddr string) *model.LayerSnapshot {
	snap := model.NewLayerSnapshot(layer)
	snap.VPCs["vpc-1"] = &model.VPC{
		LogicalKey:  "vpc-1",
		CloudID:     "vpc-1",
		CIDRBlock:   "10.0.0.0/16",
		OriginLayer: layer,
	}
	snap.Subnets["subnet-pub"] = &model.Subnet{
		LogicalKey:  "subnet-pub",
		CloudID:     "subnet-pub",
		VPCKey:      "vpc-1",
		CIDRBlock:   "10.0.1.0/24",
		OriginLayer: layer,
	}
	snap.InternetGateways["igw-1"] = &model.InternetGateway{
		LogicalKey:  "igw-1",
		CloudID:     "igw-1",
		VPCKey:      "vpc-1",
		OriginLayer: layer,
	}
	snap.RouteTables["rt-pub"] = &model.RouteTable{
		LogicalKey:  "rt-pub",
		CloudID:     "rt-pub",
		VPCKey:      "vpc-1",
		SubnetKeys:  []string{"subnet-pub"},
		Routes:      []model.Route{{DestinationCIDR: "0.0.0.0/0", GatewayID: "igw-1", State: "active"}},
		OriginLayer: layer,
	}
	snap.SecurityGroups[sgID] = &model.SecurityGroup{
		LogicalKey:       sgID,
		CloudID:          sgID,
		TerraformAddress: sgAddr,
		Name:             "web-sg",
		VPCKey:           "vpc-1",
		IngressRules: []model.IngressRule{
			{
				SGKey:           sgID,
				Protocol:        "tcp",
				FromPort:        5432,
				ToPort:          5432,
				TargetType:      "cidr_v4",
				CanonicalTarget: "0.0.0.0/0",
				OriginLayer:     layer,
			},
		},
		OriginLayer: layer,
	}
	snap.Workloads[instanceID] = &model.Workload{
		LogicalKey:         instanceID,
		TerraformAddress:   tfAddr,
		CloudID:            instanceID,
		Kind:               "ec2",
		VPCKey:             "vpc-1",
		SubnetKeys:         []string{"subnet-pub"},
		AttachedSGKeys:     []string{sgID},
		AssociatePublicIP:  boolPtr(true),
		PublicIP:           "203.0.113.10",
		ENIMatchConfidence: "exact",
		ResolvedENIs: []model.ENI{
			{
				ID:               "eni-1",
				SubnetID:         "subnet-pub",
				PublicIP:         "203.0.113.10",
				SecurityGroupIDs: []string{sgID},
			},
		},
		PublicAddressing: model.PublicAddressing{HasPublic: true, Reasons: []string{"public_ip"}},
		OriginLayer:      layer,
	}
	return snap
}

func newExposedRDSScenario() (*tfplan.PlanBundle, *tfstate.StateBundle, *aws.CollectResult, *model.RuntimeEvidence) {
	planSnap := model.NewLayerSnapshot(model.LayerDeclared)
	planSnap.VPCs["vpc-1"] = &model.VPC{LogicalKey: "vpc-1", CloudID: "vpc-1", TerraformAddress: "aws_vpc.main", CIDRBlock: "10.0.0.0/16", OriginLayer: model.LayerDeclared}
	planSnap.Subnets["subnet-pub"] = &model.Subnet{LogicalKey: "subnet-pub", CloudID: "subnet-pub", TerraformAddress: "aws_subnet.pub", VPCKey: "vpc-1", CIDRBlock: "10.0.1.0/24", OriginLayer: model.LayerDeclared}
	planSnap.InternetGateways["igw-1"] = &model.InternetGateway{LogicalKey: "igw-1", CloudID: "igw-1", TerraformAddress: "aws_internet_gateway.main", VPCKey: "vpc-1", OriginLayer: model.LayerDeclared}
	planSnap.RouteTables["rt-pub"] = &model.RouteTable{LogicalKey: "rt-pub", CloudID: "rt-pub", TerraformAddress: "aws_route_table.pub", VPCKey: "vpc-1", SubnetKeys: []string{"subnet-pub"}, Routes: []model.Route{{DestinationCIDR: "0.0.0.0/0", GatewayID: "igw-1", State: "active"}}, OriginLayer: model.LayerDeclared}
	planSnap.DBSubnetGroups["orders-subnets"] = &model.DBSubnetGroup{LogicalKey: "orders-subnets", Name: "orders-subnets", TerraformAddress: "aws_db_subnet_group.orders", VPCKey: "vpc-1", SubnetKeys: []string{"subnet-pub"}, OriginLayer: model.LayerDeclared}
	planSnap.SecurityGroups["sg-orders"] = &model.SecurityGroup{
		LogicalKey:       "sg-orders",
		CloudID:          "sg-orders",
		TerraformAddress: "aws_security_group.orders",
		Name:             "orders-sg",
		VPCKey:           "vpc-1",
		IngressRules:     []model.IngressRule{},
		OriginLayer:      model.LayerDeclared,
	}
	planSnap.Workloads["orders-db"] = &model.Workload{
		LogicalKey:         "orders-db",
		TerraformAddress:   "aws_db_instance.orders",
		CloudID:            "orders-db",
		Kind:               "rds",
		VPCKey:             "vpc-1",
		DBSubnetGroupName:  "orders-subnets",
		SubnetKeys:         []string{"subnet-pub"},
		AttachedSGKeys:     []string{"sg-orders"},
		PubliclyAccessible: true,
		Port:               5432,
		OriginLayer:        model.LayerDeclared,
	}

	stateSnap := model.NewLayerSnapshot(model.LayerState)
	stateSnap.VPCs["vpc-1"] = &model.VPC{LogicalKey: "vpc-1", CloudID: "vpc-1", TerraformAddress: "aws_vpc.main", CIDRBlock: "10.0.0.0/16", OriginLayer: model.LayerState}
	stateSnap.Subnets["subnet-pub"] = &model.Subnet{LogicalKey: "subnet-pub", CloudID: "subnet-pub", TerraformAddress: "aws_subnet.pub", VPCKey: "vpc-1", CIDRBlock: "10.0.1.0/24", OriginLayer: model.LayerState}
	stateSnap.InternetGateways["igw-1"] = &model.InternetGateway{LogicalKey: "igw-1", CloudID: "igw-1", TerraformAddress: "aws_internet_gateway.main", VPCKey: "vpc-1", OriginLayer: model.LayerState}
	stateSnap.RouteTables["rt-pub"] = &model.RouteTable{LogicalKey: "rt-pub", CloudID: "rt-pub", TerraformAddress: "aws_route_table.pub", VPCKey: "vpc-1", SubnetKeys: []string{"subnet-pub"}, Routes: []model.Route{{DestinationCIDR: "0.0.0.0/0", GatewayID: "igw-1", State: "active"}}, OriginLayer: model.LayerState}
	stateSnap.DBSubnetGroups["orders-subnets"] = &model.DBSubnetGroup{LogicalKey: "orders-subnets", Name: "orders-subnets", TerraformAddress: "aws_db_subnet_group.orders", VPCKey: "vpc-1", SubnetKeys: []string{"subnet-pub"}, OriginLayer: model.LayerState}
	stateSnap.SecurityGroups["sg-orders"] = &model.SecurityGroup{
		LogicalKey:       "sg-orders",
		CloudID:          "sg-orders",
		TerraformAddress: "aws_security_group.orders",
		Name:             "orders-sg",
		VPCKey:           "vpc-1",
		IngressRules:     []model.IngressRule{},
		OriginLayer:      model.LayerState,
	}
	stateSnap.Workloads["orders-db"] = &model.Workload{
		LogicalKey:         "orders-db",
		TerraformAddress:   "aws_db_instance.orders",
		CloudID:            "orders-db",
		Kind:               "rds",
		VPCKey:             "vpc-1",
		DBSubnetGroupName:  "orders-subnets",
		SubnetKeys:         []string{"subnet-pub"},
		AttachedSGKeys:     []string{"sg-orders"},
		PubliclyAccessible: true,
		Port:               5432,
		OriginLayer:        model.LayerState,
	}

	created := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	liveSnap := model.NewLayerSnapshot(model.LayerLive)
	liveSnap.VPCs["vpc-1"] = &model.VPC{LogicalKey: "vpc-1", CloudID: "vpc-1", CIDRBlock: "10.0.0.0/16", OriginLayer: model.LayerLive}
	liveSnap.Subnets["subnet-pub"] = &model.Subnet{LogicalKey: "subnet-pub", CloudID: "subnet-pub", VPCKey: "vpc-1", CIDRBlock: "10.0.1.0/24", OriginLayer: model.LayerLive}
	liveSnap.InternetGateways["igw-1"] = &model.InternetGateway{LogicalKey: "igw-1", CloudID: "igw-1", VPCKey: "vpc-1", OriginLayer: model.LayerLive}
	liveSnap.RouteTables["rt-pub"] = &model.RouteTable{LogicalKey: "rt-pub", CloudID: "rt-pub", VPCKey: "vpc-1", SubnetKeys: []string{"subnet-pub"}, Routes: []model.Route{{DestinationCIDR: "0.0.0.0/0", GatewayID: "igw-1", State: "active"}}, OriginLayer: model.LayerLive}
	liveSnap.DBSubnetGroups["orders-subnets"] = &model.DBSubnetGroup{LogicalKey: "orders-subnets", Name: "orders-subnets", VPCKey: "vpc-1", SubnetKeys: []string{"subnet-pub"}, OriginLayer: model.LayerLive}
	liveSnap.SecurityGroups["sg-orders"] = &model.SecurityGroup{
		LogicalKey: "sg-orders",
		CloudID:    "sg-orders",
		Name:       "orders-sg",
		VPCKey:     "vpc-1",
		IngressRules: []model.IngressRule{
			{
				SGKey:           "sg-orders",
				Protocol:        "tcp",
				FromPort:        5432,
				ToPort:          5432,
				TargetType:      "cidr_v4",
				CanonicalTarget: "0.0.0.0/0",
				OriginLayer:     model.LayerLive,
			},
		},
		OriginLayer: model.LayerLive,
	}
	liveSnap.Workloads["orders-db"] = &model.Workload{
		LogicalKey:         "orders-db",
		CloudID:            "orders-db",
		Kind:               "rds",
		VPCKey:             "vpc-1",
		DBSubnetGroupName:  "orders-subnets",
		SubnetKeys:         []string{"subnet-pub"},
		AttachedSGKeys:     []string{"sg-orders"},
		PubliclyAccessible: true,
		Port:               5432,
		ENIMatchConfidence: "exact",
		ResolvedENIs: []model.ENI{
			{
				ID:               "eni-orders",
				SubnetID:         "subnet-pub",
				SecurityGroupIDs: []string{"sg-orders"},
				Description:      "RDSNetworkInterface",
			},
		},
		PublicAddressing: model.PublicAddressing{HasPublic: true, Reasons: []string{"publicly_accessible"}},
		OriginLayer:      model.LayerLive,
	}
	liveSnap.FlowLogCoverages = []model.FlowLogCoverage{
		{
			ResourceID:       "vpc-1",
			ResourceType:     "vpc",
			Active:           true,
			TrafficType:      "ALL",
			CreatedAt:        &created,
			HasFlowDirection: true,
			HasTCPFlags:      true,
		},
	}

	plan := &tfplan.PlanBundle{
		Declared:         planSnap,
		AccountID:        "123456789012",
		Region:           "us-east-1",
		AddressByCloudID: map[string]string{"sg-orders": "aws_security_group.orders", "orders-db": "aws_db_instance.orders"},
		CloudIDByAddress: map[string]string{"aws_security_group.orders": "sg-orders", "aws_db_instance.orders": "orders-db"},
	}
	state := &tfstate.StateBundle{
		Snapshot:         stateSnap,
		AccountID:        "123456789012",
		Region:           "us-east-1",
		AddressByCloudID: map[string]string{"sg-orders": "aws_security_group.orders", "orders-db": "aws_db_instance.orders", "vpc-1": "aws_vpc.main"},
		CloudIDByAddress: map[string]string{"aws_security_group.orders": "sg-orders", "aws_db_instance.orders": "orders-db", "aws_vpc.main": "vpc-1"},
	}
	live := &aws.CollectResult{
		Snapshot:  liveSnap,
		AccountID: "123456789012",
		Region:    "us-east-1",
	}
	rt := &model.RuntimeEvidence{
		SchemaVersion: "v1",
		Source:        "file",
		AccountID:     "123456789012",
		Region:        "us-east-1",
		Window: model.TimeWindow{
			Start: time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC),
			End:   time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC),
		},
		FlowLogCoverage: liveSnap.FlowLogCoverages,
		Observations: []model.FlowObservation{
			{
				InterfaceID:      "eni-orders",
				DstAddr:          "10.0.1.25",
				DstPort:          5432,
				Protocol:         "tcp",
				Direction:        "ingress",
				TCPSynOnly:       boolPtr(true),
				SrcIsPublic:      true,
				ObservedSrcCIDRs: []string{"198.51.100.0/24"},
				Action:           "ACCEPT",
				PacketCount:      142,
				ByteCount:        28400,
			},
		},
	}
	return plan, state, live, rt
}

func checkByID(rep *model.Report, id string) (model.CheckResult, bool) {
	for _, c := range rep.Checks {
		if c.ID == id {
			return c, true
		}
	}
	return model.CheckResult{}, false
}

func TestRequiredChecksMatrix(t *testing.T) {
	emptyPlan := &tfplan.PlanBundle{Declared: model.NewLayerSnapshot(model.LayerDeclared)}
	emptyState := &tfstate.StateBundle{Snapshot: model.NewLayerSnapshot(model.LayerState)}
	emptyLive := &aws.CollectResult{Snapshot: model.NewLayerSnapshot(model.LayerLive)}
	emptyRT := &model.RuntimeEvidence{SchemaVersion: "v1"}

	tests := []struct {
		name string
		opts engine.RunOptions
		want map[string]bool
	}{
		{
			name: "scan",
			opts: engine.RunOptions{Mode: engine.ModeScan, Plan: emptyPlan},
			want: map[string]bool{
				"TT-NET-001": true, "TT-NET-002": true, "TT-NET-003": false, "TT-NET-004": false,
				"TT-DRIFT-001": false, "TT-DRIFT-002": false, "TT-DRIFT-003": false, "TT-OBS-001": false,
			},
		},
		{
			name: "compare local",
			opts: engine.RunOptions{Mode: engine.ModeCompare, Plan: emptyPlan, State: emptyState},
			want: map[string]bool{
				"TT-NET-001": true, "TT-NET-002": true, "TT-NET-003": false, "TT-NET-004": false,
				"TT-DRIFT-001": true, "TT-DRIFT-002": false, "TT-DRIFT-003": false, "TT-OBS-001": false,
			},
		},
		{
			name: "compare local with runtime",
			opts: engine.RunOptions{Mode: engine.ModeCompare, Plan: emptyPlan, State: emptyState, Runtime: emptyRT},
			want: map[string]bool{
				"TT-NET-001": true, "TT-NET-002": true, "TT-NET-003": true, "TT-NET-004": true,
				"TT-DRIFT-001": true, "TT-DRIFT-002": false, "TT-DRIFT-003": false, "TT-OBS-001": true,
			},
		},
		{
			name: "compare local with runtime error stays required",
			opts: engine.RunOptions{Mode: engine.ModeCompare, Plan: emptyPlan, RuntimeErr: &runtime.ValidationError{Msg: "bad"}},
			want: map[string]bool{
				"TT-NET-001": true, "TT-NET-002": true, "TT-NET-003": true, "TT-NET-004": true,
				"TT-DRIFT-001": true, "TT-DRIFT-002": false, "TT-DRIFT-003": false, "TT-OBS-001": true,
			},
		},
		{
			name: "compare live",
			opts: engine.RunOptions{Mode: engine.ModeCompare, Plan: emptyPlan, Live: emptyLive},
			want: map[string]bool{
				"TT-NET-001": true, "TT-NET-002": true, "TT-NET-003": false, "TT-NET-004": false,
				"TT-DRIFT-001": true, "TT-DRIFT-002": true, "TT-DRIFT-003": true, "TT-OBS-001": true,
			},
		},
		{
			name: "compare live with runtime",
			opts: engine.RunOptions{Mode: engine.ModeCompare, Plan: emptyPlan, Live: emptyLive, Runtime: emptyRT},
			want: map[string]bool{
				"TT-NET-001": true, "TT-NET-002": true, "TT-NET-003": true, "TT-NET-004": true,
				"TT-DRIFT-001": true, "TT-DRIFT-002": true, "TT-DRIFT-003": true, "TT-OBS-001": true,
			},
		},
		{
			name: "analyze live only",
			opts: engine.RunOptions{Mode: engine.ModeAnalyze, Live: emptyLive},
			want: map[string]bool{
				"TT-NET-001": true, "TT-NET-002": true, "TT-NET-003": false, "TT-NET-004": false,
				"TT-DRIFT-001": false, "TT-DRIFT-002": false, "TT-DRIFT-003": false, "TT-OBS-001": true,
			},
		},
		{
			name: "analyze live with runtime",
			opts: engine.RunOptions{Mode: engine.ModeAnalyze, Live: emptyLive, Runtime: emptyRT},
			want: map[string]bool{
				"TT-NET-001": true, "TT-NET-002": true, "TT-NET-003": true, "TT-NET-004": true,
				"TT-DRIFT-001": false, "TT-DRIFT-002": false, "TT-DRIFT-003": false, "TT-OBS-001": true,
			},
		},
		{
			name: "analyze live with plan",
			opts: engine.RunOptions{Mode: engine.ModeAnalyze, Live: emptyLive, Plan: emptyPlan},
			want: map[string]bool{
				"TT-NET-001": true, "TT-NET-002": true, "TT-NET-003": false, "TT-NET-004": false,
				"TT-DRIFT-001": true, "TT-DRIFT-002": true, "TT-DRIFT-003": true, "TT-OBS-001": true,
			},
		},
		{
			name: "analyze live with state only",
			opts: engine.RunOptions{Mode: engine.ModeAnalyze, Live: emptyLive, State: emptyState},
			want: map[string]bool{
				"TT-NET-001": true, "TT-NET-002": true, "TT-NET-003": false, "TT-NET-004": false,
				"TT-DRIFT-001": false, "TT-DRIFT-002": true, "TT-DRIFT-003": false, "TT-OBS-001": true,
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := engine.RequiredChecks(tc.opts)
			if !maps.Equal(got, tc.want) {
				t.Fatalf("RequiredChecks(%s) mismatch:\n got: %v\nwant: %v", tc.name, got, tc.want)
			}
		})
	}
}

func TestAccountRegionAlignmentGuard(t *testing.T) {
	tests := []struct {
		name        string
		opts        engine.RunOptions
		wantErr     bool
		wantExpAcct string
		wantActAcct string
		wantExpReg  string
		wantActReg  string
	}{
		{
			name: "state account mismatch",
			opts: engine.RunOptions{
				Mode:  engine.ModeCompare,
				State: &tfstate.StateBundle{Snapshot: model.NewLayerSnapshot(model.LayerState), AccountID: "111111111111", Region: "us-east-1"},
				Live:  &aws.CollectResult{Snapshot: model.NewLayerSnapshot(model.LayerLive), AccountID: "222222222222", Region: "us-east-1"},
			},
			wantErr:     true,
			wantExpAcct: "111111111111",
			wantActAcct: "222222222222",
		},
		{
			name: "state region mismatch",
			opts: engine.RunOptions{
				Mode:  engine.ModeCompare,
				State: &tfstate.StateBundle{Snapshot: model.NewLayerSnapshot(model.LayerState), AccountID: "111111111111", Region: "eu-west-1"},
				Live:  &aws.CollectResult{Snapshot: model.NewLayerSnapshot(model.LayerLive), AccountID: "111111111111", Region: "us-east-1"},
			},
			wantErr:    true,
			wantExpReg: "eu-west-1",
			wantActReg: "us-east-1",
		},
		{
			name: "plan fallback both mismatch",
			opts: engine.RunOptions{
				Mode: engine.ModeCompare,
				Plan: &tfplan.PlanBundle{Declared: model.NewLayerSnapshot(model.LayerDeclared), AccountID: "111111111111", Region: "eu-west-1"},
				Live: &aws.CollectResult{Snapshot: model.NewLayerSnapshot(model.LayerLive), AccountID: "222222222222", Region: "us-east-1"},
			},
			wantErr:     true,
			wantExpAcct: "111111111111",
			wantActAcct: "222222222222",
			wantExpReg:  "eu-west-1",
			wantActReg:  "us-east-1",
		},
		{
			name: "matching account and region passes",
			opts: engine.RunOptions{
				Mode:  engine.ModeCompare,
				Plan:  &tfplan.PlanBundle{Declared: model.NewLayerSnapshot(model.LayerDeclared), AccountID: "111111111111", Region: "us-east-1"},
				State: &tfstate.StateBundle{Snapshot: model.NewLayerSnapshot(model.LayerState), AccountID: "111111111111", Region: "us-east-1"},
				Live:  &aws.CollectResult{Snapshot: model.NewLayerSnapshot(model.LayerLive), AccountID: "111111111111", Region: "us-east-1"},
			},
			wantErr: false,
		},
		{
			name: "missing metadata skips comparison",
			opts: engine.RunOptions{
				Mode:  engine.ModeCompare,
				State: &tfstate.StateBundle{Snapshot: model.NewLayerSnapshot(model.LayerState)},
				Live:  &aws.CollectResult{Snapshot: model.NewLayerSnapshot(model.LayerLive), AccountID: "222222222222", Region: "us-east-1"},
			},
			wantErr: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rep, exitCode, err := engine.Run(tc.opts)
			if !tc.wantErr {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				if rep == nil {
					t.Fatalf("expected non-nil report")
				}
				return
			}
			if err == nil {
				t.Fatalf("expected AlignmentError, got nil")
			}
			var alignErr *engine.AlignmentError
			if !errors.As(err, &alignErr) {
				t.Fatalf("expected *engine.AlignmentError, got %T: %v", err, err)
			}
			if exitCode != model.ExitInvalidInput {
				t.Fatalf("expected exit code %d, got %d", model.ExitInvalidInput, exitCode)
			}
			if rep != nil {
				t.Fatalf("expected nil report on alignment failure, got %+v", rep)
			}
			if alignErr.ExpectedAccount != tc.wantExpAcct || alignErr.ActualAccount != tc.wantActAcct {
				t.Fatalf("account mismatch fields: got (%q, %q), want (%q, %q)",
					alignErr.ExpectedAccount, alignErr.ActualAccount, tc.wantExpAcct, tc.wantActAcct)
			}
			if alignErr.ExpectedRegion != tc.wantExpReg || alignErr.ActualRegion != tc.wantActReg {
				t.Fatalf("region mismatch fields: got (%q, %q), want (%q, %q)",
					alignErr.ExpectedRegion, alignErr.ActualRegion, tc.wantExpReg, tc.wantActReg)
			}
		})
	}
}

func TestDeduplicationSupersedesAndRelatedFindings(t *testing.T) {
	plan, state, live, rt := newExposedRDSScenario()

	rep, exitCode, err := engine.Run(engine.RunOptions{
		Mode:          engine.ModeCompare,
		PlanPath:      "plan.json",
		StatePath:     "terraform.tfstate",
		Plan:          plan,
		State:         state,
		Live:          live,
		Runtime:       rt,
		RuntimeSource: "file",
		FailOn:        model.SeverityMedium,
		ToolVersion:   "0.1.0",
		Now:           fixedNow,
	})
	if err != nil {
		t.Fatalf("Run error: %v", err)
	}
	if exitCode != model.ExitPolicyFailed {
		t.Fatalf("expected exit code %d, got %d", model.ExitPolicyFailed, exitCode)
	}

	var net001Count int
	var net003 *model.Finding
	var drift002 *model.Finding
	for i := range rep.Findings {
		f := &rep.Findings[i]
		switch f.ID {
		case "TT-NET-001":
			net001Count++
		case "TT-NET-003":
			net003 = f
		case "TT-DRIFT-002":
			drift002 = f
		}
	}

	if net001Count != 0 {
		t.Fatalf("expected TT-NET-001 to be suppressed by confirmed TT-NET-003, found %d", net001Count)
	}
	if net003 == nil {
		t.Fatalf("expected TT-NET-003 finding, got %+v", rep.Findings)
	}
	if !slices.Equal(net003.Supersedes, []string{"TT-NET-001"}) {
		t.Fatalf("expected TT-NET-003 supersedes [TT-NET-001], got %v", net003.Supersedes)
	}
	if drift002 == nil {
		t.Fatalf("expected TT-DRIFT-002 finding, got %+v", rep.Findings)
	}
	if !slices.Contains(net003.RelatedFindings, "TT-DRIFT-002") {
		t.Fatalf("expected TT-NET-003 related_findings to contain TT-DRIFT-002, got %v", net003.RelatedFindings)
	}
	if !slices.Contains(drift002.RelatedFindings, "TT-NET-003") {
		t.Fatalf("expected TT-DRIFT-002 related_findings to contain TT-NET-003, got %v", drift002.RelatedFindings)
	}
	if rep.Summary.FindingsTotal != len(rep.Findings) {
		t.Fatalf("summary.findings_total (%d) != len(findings) (%d)", rep.Summary.FindingsTotal, len(rep.Findings))
	}
	if rep.Summary.FindingsTotal != 2 {
		t.Fatalf("expected exactly 2 findings (TT-NET-003 and TT-DRIFT-002), got %d: %+v", rep.Summary.FindingsTotal, rep.Findings)
	}
	if rep.Summary.BySeverity.Critical != 2 || rep.Summary.ByVerification.Confirmed != 2 {
		t.Fatalf("unexpected summary breakdown: %+v", rep.Summary)
	}
	if rep.SchemaVersion != "v1" || rep.Tool.Name != "terratrack" || rep.Tool.Version != "0.1.0" {
		t.Fatalf("unexpected report header: %+v", rep)
	}
	if rep.Timestamp != "2026-12-24T14:00:00Z" {
		t.Fatalf("unexpected timestamp: %q", rep.Timestamp)
	}
	if rep.Inputs.RuntimeEvidence.WindowHours != 336 || !rep.Inputs.RuntimeEvidence.Enabled || rep.Inputs.RuntimeEvidence.Source != "file" {
		t.Fatalf("unexpected runtime metadata: %+v", rep.Inputs.RuntimeEvidence)
	}
}

func TestNotVerifiedTTNET003DoesNotSuppressTTNET001(t *testing.T) {
	plan, state, live, rt := newExposedRDSScenario()
	live.Snapshot.FlowLogCoverages = nil
	rt.FlowLogCoverage = nil

	rep, exitCode, err := engine.Run(engine.RunOptions{
		Mode:          engine.ModeCompare,
		Plan:          plan,
		State:         state,
		Live:          live,
		Runtime:       rt,
		RuntimeSource: "file",
		FailOn:        model.SeverityNone,
		Now:           fixedNow,
	})
	if err != nil {
		t.Fatalf("Run error: %v", err)
	}
	if exitCode != model.ExitClean {
		t.Fatalf("expected exit 0 with fail-on none and no failed checks, got %d", exitCode)
	}

	var found001 bool
	var found003 *model.Finding
	for i := range rep.Findings {
		switch rep.Findings[i].ID {
		case "TT-NET-001":
			found001 = true
		case "TT-NET-003":
			found003 = &rep.Findings[i]
		}
	}
	if !found001 {
		t.Fatalf("expected TT-NET-001 to remain when TT-NET-003 is not_verified; findings=%+v", rep.Findings)
	}
	if found003 == nil || found003.VerificationStatus != model.VerificationNotVerified {
		t.Fatalf("expected not_verified TT-NET-003, got %+v", found003)
	}
	if len(found003.Supersedes) != 0 {
		t.Fatalf("not_verified TT-NET-003 must not supersede TT-NET-001, got %v", found003.Supersedes)
	}
}

func TestPartialAccessDeniedAndCriticalFindingExits4(t *testing.T) {
	liveSnap := newPublicEC2Snapshot(model.LayerLive, "i-web", "", "sg-web", "")
	planSnap := newPublicEC2Snapshot(model.LayerDeclared, "i-web", "aws_instance.web", "sg-web", "aws_security_group.web")

	rep, exitCode, err := engine.Run(engine.RunOptions{
		Mode: engine.ModeCompare,
		Plan: &tfplan.PlanBundle{
			Declared:         planSnap,
			AccountID:        "123456789012",
			Region:           "us-east-1",
			AddressByCloudID: map[string]string{"i-web": "aws_instance.web", "sg-web": "aws_security_group.web"},
		},
		Live: &aws.CollectResult{
			Snapshot:  liveSnap,
			AccountID: "123456789012",
			Region:    "us-east-1",
			Errors: []aws.CollectorError{
				{
					Service:      "ec2",
					Action:       "ec2:DescribeFlowLogs",
					AccessDenied: true,
					Err:          errors.New("UnauthorizedOperation"),
				},
			},
		},
		FailOn:      model.SeverityNone,
		ToolVersion: "0.1.0",
		Now:         fixedNow,
	})
	if err != nil {
		t.Fatalf("Run error: %v", err)
	}
	if exitCode != model.ExitAssuranceIncomplete {
		t.Fatalf("expected exit code %d, got %d", model.ExitAssuranceIncomplete, exitCode)
	}

	var hasCriticalNet001, hasObs001Finding bool
	for _, f := range rep.Findings {
		if f.ID == "TT-NET-001" && f.Severity == model.SeverityCritical {
			hasCriticalNet001 = true
		}
		if f.ID == "TT-OBS-001" {
			hasObs001Finding = true
		}
	}
	if !hasCriticalNet001 {
		t.Fatalf("expected healthy CRITICAL TT-NET-001 finding to be preserved, got %+v", rep.Findings)
	}
	if hasObs001Finding {
		t.Fatalf("must not emit false Confirmed TT-OBS-001 finding when ec2:DescribeFlowLogs failed")
	}

	obsCheck, ok := checkByID(rep, "TT-OBS-001")
	if !ok || obsCheck.Status != model.CheckFailed {
		t.Fatalf("expected TT-OBS-001 check failed, got %+v (ok=%v)", obsCheck, ok)
	}
	if !strings.Contains(obsCheck.Message, "ec2:DescribeFlowLogs") {
		t.Fatalf("expected TT-OBS-001 failure message to name ec2:DescribeFlowLogs, got %q", obsCheck.Message)
	}
	if rep.Summary.Checks.Failed != 1 {
		t.Fatalf("expected summary.checks.failed == 1, got %+v", rep.Summary.Checks)
	}
}

func TestPartialRDSAccessDeniedPreservesEC2AndMarksAffectedChecksFailed(t *testing.T) {
	liveSnap := newPublicEC2Snapshot(model.LayerLive, "i-web", "", "sg-web", "")
	rep, exitCode, err := engine.Run(engine.RunOptions{
		Mode: engine.ModeAnalyze,
		Live: &aws.CollectResult{
			Snapshot:  liveSnap,
			AccountID: "123456789012",
			Region:    "us-east-1",
			Errors: []aws.CollectorError{
				{
					Service:      "rds",
					Action:       "rds:DescribeDBInstances",
					AccessDenied: true,
					Err:          errors.New("AccessDenied"),
				},
			},
		},
		FailOn: model.SeverityNone,
		Now:    fixedNow,
	})
	if err != nil {
		t.Fatalf("Run error: %v", err)
	}
	if exitCode != model.ExitAssuranceIncomplete {
		t.Fatalf("expected exit 4, got %d", exitCode)
	}

	var hasCriticalEC2 bool
	for _, f := range rep.Findings {
		if f.ID == "TT-NET-001" && f.Severity == model.SeverityCritical {
			hasCriticalEC2 = true
		}
	}
	if !hasCriticalEC2 {
		t.Fatalf("expected EC2 CRITICAL TT-NET-001 finding, got %+v", rep.Findings)
	}
	for _, id := range []string{"TT-NET-001", "TT-NET-002", "TT-OBS-001"} {
		c, ok := checkByID(rep, id)
		if !ok || c.Status != model.CheckFailed {
			t.Fatalf("expected required check %s failed, got %+v", id, c)
		}
		if !strings.Contains(c.Message, "rds:DescribeDBInstances") {
			t.Fatalf("expected %s message to name rds:DescribeDBInstances, got %q", id, c.Message)
		}
	}
	for _, id := range []string{"TT-NET-003", "TT-NET-004", "TT-DRIFT-001", "TT-DRIFT-002", "TT-DRIFT-003"} {
		c, ok := checkByID(rep, id)
		if !ok || c.Status != model.CheckSkipped {
			t.Fatalf("expected non-required check %s skipped, got %+v", id, c)
		}
	}
}

func TestDescribeFlowLogsFailureWithOfflineCoverageKeepsRuntimeChecksHealthy(t *testing.T) {
	plan, state, live, rt := newExposedRDSScenario()
	live.Errors = []aws.CollectorError{
		{
			Service:      "ec2",
			Action:       "ec2:DescribeFlowLogs",
			AccessDenied: true,
			Err:          errors.New("AccessDenied"),
		},
	}

	rep, exitCode, err := engine.Run(engine.RunOptions{
		Mode:          engine.ModeCompare,
		Plan:          plan,
		State:         state,
		Live:          live,
		Runtime:       rt,
		RuntimeSource: "file",
		FailOn:        model.SeverityNone,
		Now:           fixedNow,
	})
	if err != nil {
		t.Fatalf("Run error: %v", err)
	}
	if exitCode != model.ExitAssuranceIncomplete {
		t.Fatalf("expected exit 4, got %d", exitCode)
	}
	obs, _ := checkByID(rep, "TT-OBS-001")
	if obs.Status != model.CheckFailed {
		t.Fatalf("expected TT-OBS-001 failed, got %+v", obs)
	}
	for _, id := range []string{"TT-NET-003", "TT-NET-004"} {
		c, _ := checkByID(rep, id)
		if c.Status == model.CheckFailed {
			t.Fatalf("expected %s not failed when offline FlowLogCoverage is present, got %+v", id, c)
		}
	}
}

func TestMalformedRuntimeEvidenceMarksChecksFailedAndExits4(t *testing.T) {
	planSnap := newPublicEC2Snapshot(model.LayerDeclared, "i-web", "aws_instance.web", "sg-web", "aws_security_group.web")

	rep, exitCode, err := engine.Run(engine.RunOptions{
		Mode:          engine.ModeCompare,
		Plan:          &tfplan.PlanBundle{Declared: planSnap},
		RuntimeErr:    &runtime.ValidationError{Msg: "bad schema"},
		RuntimeSource: "file",
		FailOn:        model.SeverityNone,
		Now:           fixedNow,
	})
	if err != nil {
		t.Fatalf("Run error: %v", err)
	}
	if exitCode != model.ExitAssuranceIncomplete {
		t.Fatalf("expected exit code %d, got %d", model.ExitAssuranceIncomplete, exitCode)
	}

	for _, id := range []string{"TT-NET-003", "TT-NET-004", "TT-OBS-001"} {
		c, ok := checkByID(rep, id)
		if !ok || c.Status != model.CheckFailed {
			t.Fatalf("expected %s check failed, got %+v", id, c)
		}
		if !strings.Contains(c.Message, "bad schema") {
			t.Fatalf("expected %s failure message to contain error text, got %q", id, c.Message)
		}
	}

	var foundStaticNet001 bool
	for _, f := range rep.Findings {
		if f.ID == "TT-NET-001" && f.VerificationStatus == model.VerificationInferred {
			foundStaticNet001 = true
		}
	}
	if !foundStaticNet001 {
		t.Fatalf("expected static inferred TT-NET-001 finding, got %+v", rep.Findings)
	}
	if !rep.Inputs.RuntimeEvidence.Enabled || rep.Inputs.RuntimeEvidence.Source != "file" {
		t.Fatalf("expected runtime metadata enabled, got %+v", rep.Inputs.RuntimeEvidence)
	}
}

func TestStatePrecedence(t *testing.T) {
	planSnap := model.NewLayerSnapshot(model.LayerDeclared)
	planSnap.SecurityGroups["sg-1"] = &model.SecurityGroup{
		LogicalKey:       "sg-1",
		CloudID:          "sg-1",
		TerraformAddress: "aws_security_group.app",
		OriginLayer:      model.LayerDeclared,
	}

	priorSnap := model.NewLayerSnapshot(model.LayerState)
	priorSnap.SecurityGroups["sg-1"] = &model.SecurityGroup{
		LogicalKey:       "sg-1",
		CloudID:          "sg-1",
		TerraformAddress: "aws_security_group.app",
		IngressRules: []model.IngressRule{
			{SGKey: "sg-1", Protocol: "tcp", FromPort: 5432, ToPort: 5432, TargetType: "cidr_v4", CanonicalTarget: "0.0.0.0/0", OriginLayer: model.LayerState},
		},
		OriginLayer: model.LayerState,
	}

	explicitSnap := model.NewLayerSnapshot(model.LayerState)
	explicitSnap.SecurityGroups["sg-1"] = &model.SecurityGroup{
		LogicalKey:       "sg-1",
		CloudID:          "sg-1",
		TerraformAddress: "aws_security_group.app",
		OriginLayer:      model.LayerState,
	}

	plan := &tfplan.PlanBundle{
		Declared:         planSnap,
		PriorState:       priorSnap,
		AddressByCloudID: map[string]string{"sg-1": "aws_security_group.from_plan"},
		CloudIDByAddress: map[string]string{"aws_security_group.from_plan": "sg-1"},
	}

	t.Run("explicit state overrides prior_state", func(t *testing.T) {
		rep, exitCode, err := engine.Run(engine.RunOptions{
			Mode:      engine.ModeCompare,
			PlanPath:  "plan.json",
			StatePath: "terraform.tfstate",
			Plan:      plan,
			State: &tfstate.StateBundle{
				Snapshot:         explicitSnap,
				AddressByCloudID: map[string]string{"sg-1": "aws_security_group.from_state"},
				CloudIDByAddress: map[string]string{"aws_security_group.from_state": "sg-1"},
			},
			FailOn: model.SeverityMedium,
			Now:    fixedNow,
		})
		if err != nil {
			t.Fatalf("Run error: %v", err)
		}
		if exitCode != model.ExitClean {
			t.Fatalf("expected clean exit 0 when explicit clean state overrides prior_state, got %d (findings=%+v)", exitCode, rep.Findings)
		}
		if rep.Inputs.StateSource != "file" {
			t.Fatalf("expected state_source 'file', got %q", rep.Inputs.StateSource)
		}
		if rep.Inputs.State != "terraform.tfstate" {
			t.Fatalf("expected inputs.state 'terraform.tfstate', got %q", rep.Inputs.State)
		}
	})

	t.Run("omitted state falls back to plan prior_state", func(t *testing.T) {
		rep, exitCode, err := engine.Run(engine.RunOptions{
			Mode:     engine.ModeCompare,
			PlanPath: "plan.json",
			Plan:     plan,
			FailOn:   model.SeverityMedium,
			Now:      fixedNow,
		})
		if err != nil {
			t.Fatalf("Run error: %v", err)
		}
		if exitCode != model.ExitPolicyFailed {
			t.Fatalf("expected exit 1 from prior_state TT-DRIFT-001 finding, got %d", exitCode)
		}
		if rep.Inputs.StateSource != "plan_prior_state" {
			t.Fatalf("expected state_source 'plan_prior_state', got %q", rep.Inputs.StateSource)
		}
		if len(rep.Findings) != 1 || rep.Findings[0].ID != "TT-DRIFT-001" {
			t.Fatalf("expected single TT-DRIFT-001 finding, got %+v", rep.Findings)
		}
	})
}

func TestDeterministicReportOutput(t *testing.T) {
	plan, state, live, rt := newExposedRDSScenario()
	opts := engine.RunOptions{
		Mode:          engine.ModeCompare,
		Plan:          plan,
		State:         state,
		Live:          live,
		Runtime:       rt,
		RuntimeSource: "file",
		FailOn:        model.SeverityMedium,
		ToolVersion:   "0.1.0",
		Now:           fixedNow,
	}

	r1, _, err := engine.Run(opts)
	if err != nil {
		t.Fatalf("run 1 error: %v", err)
	}
	r2, _, err := engine.Run(opts)
	if err != nil {
		t.Fatalf("run 2 error: %v", err)
	}
	b1, err := json.Marshal(r1)
	if err != nil {
		t.Fatalf("marshal 1: %v", err)
	}
	b2, err := json.Marshal(r2)
	if err != nil {
		t.Fatalf("marshal 2: %v", err)
	}
	if string(b1) != string(b2) {
		t.Fatalf("expected byte-identical JSON output:\nrun1: %s\nrun2: %s", b1, b2)
	}
}

func TestTopologyAndWorkloadCollectorFailuresPropagateToDriftAndNet004(t *testing.T) {
	t.Run("route table and vpc failures mark TT-DRIFT-001 and TT-NET-004 failed while keeping healthy TT-DRIFT-002 finding", func(t *testing.T) {
		for _, action := range []string{"ec2:DescribeRouteTables", "ec2:DescribeVpcs"} {
			t.Run(action, func(t *testing.T) {
				plan, state, live, rt := newExposedRDSScenario()
				live.Errors = []aws.CollectorError{
					{
						Service:      "ec2",
						Action:       action,
						AccessDenied: true,
						Err:          errors.New("AccessDenied"),
					},
				}

				rep, exitCode, err := engine.Run(engine.RunOptions{
					Mode:          engine.ModeCompare,
					Plan:          plan,
					State:         state,
					Live:          live,
					Runtime:       rt,
					RuntimeSource: "file",
					FailOn:        model.SeverityNone,
					Now:           fixedNow,
				})
				if err != nil {
					t.Fatalf("Run error: %v", err)
				}
				if exitCode != model.ExitAssuranceIncomplete {
					t.Fatalf("expected exit 4, got %d", exitCode)
				}

				for _, id := range []string{"TT-NET-001", "TT-NET-002", "TT-NET-003", "TT-NET-004", "TT-DRIFT-001", "TT-DRIFT-003", "TT-OBS-001"} {
					c, ok := checkByID(rep, id)
					if !ok || c.Status != model.CheckFailed {
						t.Fatalf("expected %s check failed for %s, got %+v (ok=%v)", id, action, c, ok)
					}
					if !strings.Contains(c.Message, action) {
						t.Fatalf("expected %s message to name %s, got %q", id, action, c.Message)
					}
				}

				drift002, ok := checkByID(rep, "TT-DRIFT-002")
				if !ok || drift002.Status != model.CheckCompleted {
					t.Fatalf("expected TT-DRIFT-002 completed for %s, got %+v (ok=%v)", action, drift002, ok)
				}

				var hasHealthyShadow bool
				for _, f := range rep.Findings {
					if f.ID == "TT-DRIFT-002" {
						hasHealthyShadow = true
					}
				}
				if !hasHealthyShadow {
					t.Fatalf("expected healthy TT-DRIFT-002 finding to be preserved, got %+v", rep.Findings)
				}
			})
		}
	})

	t.Run("rds and ec2 workload failures mark TT-DRIFT-002 failed while keeping healthy shadow finding", func(t *testing.T) {
		for _, action := range []string{"rds:DescribeDBInstances", "ec2:DescribeInstances"} {
			t.Run(action, func(t *testing.T) {
				plan, state, live, rt := newExposedRDSScenario()
				service := "ec2"
				if strings.HasPrefix(action, "rds:") {
					service = "rds"
				}
				live.Errors = []aws.CollectorError{
					{
						Service:      service,
						Action:       action,
						AccessDenied: true,
						Err:          errors.New("AccessDenied"),
					},
				}

				rep, exitCode, err := engine.Run(engine.RunOptions{
					Mode:          engine.ModeCompare,
					Plan:          plan,
					State:         state,
					Live:          live,
					Runtime:       rt,
					RuntimeSource: "file",
					FailOn:        model.SeverityNone,
					Now:           fixedNow,
				})
				if err != nil {
					t.Fatalf("Run error: %v", err)
				}
				if exitCode != model.ExitAssuranceIncomplete {
					t.Fatalf("expected exit 4, got %d", exitCode)
				}

				drift002, ok := checkByID(rep, "TT-DRIFT-002")
				if !ok || drift002.Status != model.CheckFailed {
					t.Fatalf("expected TT-DRIFT-002 check failed for %s, got %+v (ok=%v)", action, drift002, ok)
				}
				if !strings.Contains(drift002.Message, action) {
					t.Fatalf("expected TT-DRIFT-002 message to name %s, got %q", action, drift002.Message)
				}

				var hasHealthyShadow bool
				for _, f := range rep.Findings {
					if f.ID == "TT-DRIFT-002" {
						hasHealthyShadow = true
					}
				}
				if !hasHealthyShadow {
					t.Fatalf("expected healthy TT-DRIFT-002 finding to be preserved, got %+v", rep.Findings)
				}
			})
		}
	})
}

func TestCollectorFailureDowngradesDependentFindings(t *testing.T) {
	newMixedEC2AndMitigatedSG := func() (*aws.CollectResult, *model.RuntimeEvidence) {
		now := fixedNow()
		createdOld := now.Add(-30 * 24 * time.Hour)
		liveSnap := newPublicEC2Snapshot(model.LayerLive, "i-web", "", "sg-web", "")
		// Add a private EC2 workload with an open SG so TT-NET-002 emits a finding,
		// and a broad rule on sg-web so TT-NET-004 emits a finding with zero traffic.
		liveSnap.Subnets["subnet-priv"] = &model.Subnet{
			LogicalKey:  "subnet-priv",
			CloudID:     "subnet-priv",
			VPCKey:      "vpc-1",
			CIDRBlock:   "10.0.2.0/24",
			OriginLayer: model.LayerLive,
		}
		liveSnap.RouteTables["rt-priv"] = &model.RouteTable{
			LogicalKey:  "rt-priv",
			CloudID:     "rt-priv",
			VPCKey:      "vpc-1",
			SubnetKeys:  []string{"subnet-priv"},
			Routes:      []model.Route{{DestinationCIDR: "10.0.0.0/16", GatewayID: "local", State: "active"}},
			OriginLayer: model.LayerLive,
		}
		liveSnap.SecurityGroups["sg-priv"] = &model.SecurityGroup{
			LogicalKey: "sg-priv",
			CloudID:    "sg-priv",
			Name:       "priv-sg",
			VPCKey:     "vpc-1",
			IngressRules: []model.IngressRule{
				{
					SGKey:           "sg-priv",
					Protocol:        "tcp",
					FromPort:        5432,
					ToPort:          5432,
					TargetType:      "cidr_v4",
					CanonicalTarget: "0.0.0.0/0",
					OriginLayer:     model.LayerLive,
				},
			},
			OriginLayer: model.LayerLive,
		}
		liveSnap.Workloads["i-priv"] = &model.Workload{
			LogicalKey:         "i-priv",
			CloudID:            "i-priv",
			Kind:               "ec2",
			VPCKey:             "vpc-1",
			SubnetKeys:         []string{"subnet-priv"},
			AttachedSGKeys:     []string{"sg-priv"},
			ENIMatchConfidence: "exact",
			ResolvedENIs: []model.ENI{
				{
					ID:               "eni-priv",
					SubnetID:         "subnet-priv",
					SecurityGroupIDs: []string{"sg-priv"},
				},
			},
			OriginLayer: model.LayerLive,
		}
		liveSnap.FlowLogCoverages = []model.FlowLogCoverage{
			{
				ResourceID:       "vpc-1",
				ResourceType:     "vpc",
				Active:           true,
				TrafficType:      "ALL",
				CreatedAt:        &createdOld,
				HasFlowDirection: true,
				HasTCPFlags:      true,
			},
		}
		rt := &model.RuntimeEvidence{
			SchemaVersion:   "v1",
			Source:          "file",
			AccountID:       "123456789012",
			Region:          "us-east-1",
			Window:          model.TimeWindow{Start: now.Add(-14 * 24 * time.Hour), End: now},
			FlowLogCoverage: liveSnap.FlowLogCoverages,
		}
		return &aws.CollectResult{
			Snapshot:  liveSnap,
			AccountID: "123456789012",
			Region:    "us-east-1",
		}, rt
	}

	t.Run("ec2:DescribeRouteTables AccessDenied downgrades TT-NET-002 to not_verified and exits 4", func(t *testing.T) {
		live, rt := newMixedEC2AndMitigatedSG()
		live.Errors = []aws.CollectorError{{
			Service:      "ec2",
			Action:       "ec2:DescribeRouteTables",
			AccessDenied: true,
			Err:          errors.New("AccessDenied"),
		}}

		rep, exitCode, err := engine.Run(engine.RunOptions{
			Mode:          engine.ModeAnalyze,
			Live:          live,
			Runtime:       rt,
			RuntimeSource: "file",
			FailOn:        model.SeverityNone,
			Now:           fixedNow,
		})
		if err != nil {
			t.Fatalf("Run error: %v", err)
		}
		if exitCode != model.ExitAssuranceIncomplete {
			t.Fatalf("expected exit 4, got %d", exitCode)
		}
		chk, ok := checkByID(rep, "TT-NET-002")
		if !ok || chk.Status != model.CheckFailed {
			t.Fatalf("expected TT-NET-002 check failed, got %+v", chk)
		}
		var found002 *model.Finding
		for i := range rep.Findings {
			if rep.Findings[i].ID == "TT-NET-002" {
				found002 = &rep.Findings[i]
			}
		}
		if found002 == nil {
			t.Fatalf("expected TT-NET-002 finding, got %+v", rep.Findings)
		}
		if found002.VerificationStatus != model.VerificationNotVerified {
			t.Fatalf("expected TT-NET-002 not_verified, got %s", found002.VerificationStatus)
		}
		if !strings.Contains(found002.Evidence.Live, "ec2:DescribeRouteTables") {
			t.Fatalf("expected ec2:DescribeRouteTables in TT-NET-002 Evidence.Live, got %q", found002.Evidence.Live)
		}
	})

	for _, tc := range []struct {
		service string
		action  string
	}{
		{service: "ec2", action: "ec2:DescribeNetworkInterfaces"},
		{service: "rds", action: "rds:DescribeDBInstances"},
	} {
		t.Run(tc.action+" AccessDenied downgrades TT-NET-002 and TT-NET-004 while healthy EC2 TT-NET-001 stays confirmed", func(t *testing.T) {
			live, rt := newMixedEC2AndMitigatedSG()
			live.Errors = []aws.CollectorError{{
				Service:      tc.service,
				Action:       tc.action,
				AccessDenied: true,
				Err:          errors.New("AccessDenied"),
			}}

			rep, exitCode, err := engine.Run(engine.RunOptions{
				Mode:          engine.ModeAnalyze,
				Live:          live,
				Runtime:       rt,
				RuntimeSource: "file",
				FailOn:        model.SeverityNone,
				Now:           fixedNow,
			})
			if err != nil {
				t.Fatalf("Run error: %v", err)
			}
			if exitCode != model.ExitAssuranceIncomplete {
				t.Fatalf("expected exit 4, got %d", exitCode)
			}

			var net001, net002, net004 *model.Finding
			for i := range rep.Findings {
				switch rep.Findings[i].ID {
				case "TT-NET-001":
					net001 = &rep.Findings[i]
				case "TT-NET-002":
					net002 = &rep.Findings[i]
				case "TT-NET-004":
					net004 = &rep.Findings[i]
				}
			}
			if net001 == nil || net001.VerificationStatus != model.VerificationConfirmed {
				t.Fatalf("expected healthy EC2 TT-NET-001 confirmed, got %+v", net001)
			}
			if net002 == nil || net002.VerificationStatus != model.VerificationNotVerified {
				t.Fatalf("expected TT-NET-002 not_verified, got %+v", net002)
			}
			if !strings.Contains(net002.Evidence.Live, tc.action) {
				t.Fatalf("expected %s in TT-NET-002 Evidence.Live, got %q", tc.action, net002.Evidence.Live)
			}
			if net004 == nil || net004.VerificationStatus != model.VerificationNotVerified {
				t.Fatalf("expected TT-NET-004 not_verified, got %+v", net004)
			}
			if !strings.Contains(net004.Evidence.Runtime, tc.action) {
				t.Fatalf("expected %s in TT-NET-004 Evidence.Runtime, got %q", tc.action, net004.Evidence.Runtime)
			}
		})
	}
}

func TestConfigSuppressionsOverridesAndPortPolicy(t *testing.T) {
	t.Run("active suppression moves finding to SuppressedFindings and exits 0", func(t *testing.T) {
		planSnap := newPublicEC2Snapshot(model.LayerDeclared, "i-web", "aws_instance.web", "sg-web", "aws_security_group.web")
		cfg, err := config.Parse(strings.NewReader(`
version: 1
suppressions:
  - rule_id: TT-NET-001
    resource: "aws_instance.*"
    reason: "temporary bastion maintenance"
    expires: "2027-01-15"
`))
		if err != nil {
			t.Fatalf("config.Parse: %v", err)
		}

		rep, exitCode, err := engine.Run(engine.RunOptions{
			Mode:       engine.ModeScan,
			PlanPath:   "plan.json",
			ConfigPath: ".terratrack.yaml",
			Config:     cfg,
			Plan:       &tfplan.PlanBundle{Declared: planSnap},
			FailOn:     model.SeverityMedium,
			Now:        fixedNow,
		})
		if err != nil {
			t.Fatalf("Run error: %v", err)
		}
		if exitCode != model.ExitClean {
			t.Fatalf("expected exit 0 when all findings suppressed, got %d (findings=%+v)", exitCode, rep.Findings)
		}
		if len(rep.Findings) != 0 || rep.Summary.FindingsTotal != 0 {
			t.Fatalf("expected 0 active findings, got %+v (summary=%+v)", rep.Findings, rep.Summary)
		}
		if len(rep.SuppressedFindings) != 1 || rep.Summary.SuppressedTotal != 1 {
			t.Fatalf("expected 1 suppressed finding, got %+v (summary=%+v)", rep.SuppressedFindings, rep.Summary)
		}
		sf := rep.SuppressedFindings[0]
		if sf.RuleID != "TT-NET-001" || sf.Pattern != "aws_instance.*" || sf.Reason != "temporary bastion maintenance" || sf.Expires != "2027-01-15" {
			t.Fatalf("unexpected suppressed entry: %+v", sf)
		}
		if rep.Inputs.Config != ".terratrack.yaml" {
			t.Fatalf("expected inputs.config '.terratrack.yaml', got %q", rep.Inputs.Config)
		}
		if len(rep.Warnings) != 0 {
			t.Fatalf("expected no warnings for active suppression, got %v", rep.Warnings)
		}
	})

	t.Run("expired suppression does not suppress, emits warning, and exits 1", func(t *testing.T) {
		planSnap := newPublicEC2Snapshot(model.LayerDeclared, "i-web", "aws_instance.web", "sg-web", "aws_security_group.web")
		cfg, err := config.Parse(strings.NewReader(`
version: 1
suppressions:
  - rule_id: TT-NET-001
    resource: "aws_instance.web"
    reason: "old exception"
    expires: "2026-12-01"
`))
		if err != nil {
			t.Fatalf("config.Parse: %v", err)
		}

		rep, exitCode, err := engine.Run(engine.RunOptions{
			Mode:   engine.ModeScan,
			Config: cfg,
			Plan:   &tfplan.PlanBundle{Declared: planSnap},
			FailOn: model.SeverityMedium,
			Now:    fixedNow,
		})
		if err != nil {
			t.Fatalf("Run error: %v", err)
		}
		if exitCode != model.ExitPolicyFailed {
			t.Fatalf("expected exit 1 on expired suppression, got %d", exitCode)
		}
		if len(rep.Findings) != 1 || len(rep.SuppressedFindings) != 0 || rep.Summary.SuppressedTotal != 0 {
			t.Fatalf("expected 1 active and 0 suppressed findings, got active=%+v suppressed=%+v", rep.Findings, rep.SuppressedFindings)
		}
		if len(rep.Warnings) != 1 || !strings.Contains(rep.Warnings[0], "expired suppression") {
			t.Fatalf("expected expired suppression warning, got %v", rep.Warnings)
		}
	})

	t.Run("severity overrides downgrade TT-NET-001 and upgrade TT-NET-002", func(t *testing.T) {
		planSnap := newPublicEC2Snapshot(model.LayerDeclared, "i-web", "aws_instance.web", "sg-web", "aws_security_group.web")
		cfgDown, err := config.Parse(strings.NewReader(`
version: 1
severity:
  overrides:
    TT-NET-001: low
`))
		if err != nil {
			t.Fatalf("config.Parse: %v", err)
		}
		rep, exitCode, err := engine.Run(engine.RunOptions{
			Mode:   engine.ModeScan,
			Config: cfgDown,
			Plan:   &tfplan.PlanBundle{Declared: planSnap},
			FailOn: model.SeverityMedium,
			Now:    fixedNow,
		})
		if err != nil {
			t.Fatalf("Run error: %v", err)
		}
		if exitCode != model.ExitClean {
			t.Fatalf("expected exit 0 after downgrading TT-NET-001 to low, got %d", exitCode)
		}
		if len(rep.Findings) != 1 || rep.Findings[0].Severity != model.SeverityLow || rep.Summary.BySeverity.Low != 1 {
			t.Fatalf("expected 1 low finding, got findings=%+v summary=%+v", rep.Findings, rep.Summary)
		}

		// Upgrade TT-NET-002 on a private workload to high -> fails --fail-on high.
		privSnap := newPublicEC2Snapshot(model.LayerDeclared, "i-priv", "aws_instance.priv", "sg-priv", "aws_security_group.priv")
		privSnap.Workloads["i-priv"].PublicIP = ""
		privSnap.Workloads["i-priv"].AssociatePublicIP = boolPtr(false)
		privSnap.Workloads["i-priv"].ResolvedENIs = nil
		cfgUp, err := config.Parse(strings.NewReader(`
version: 1
severity:
  overrides:
    TT-NET-002: high
`))
		if err != nil {
			t.Fatalf("config.Parse: %v", err)
		}
		rep2, exitCode2, err := engine.Run(engine.RunOptions{
			Mode:   engine.ModeScan,
			Config: cfgUp,
			Plan:   &tfplan.PlanBundle{Declared: privSnap},
			FailOn: model.SeverityHigh,
			Now:    fixedNow,
		})
		if err != nil {
			t.Fatalf("Run error: %v", err)
		}
		if exitCode2 != model.ExitPolicyFailed {
			t.Fatalf("expected exit 1 after upgrading TT-NET-002 to high, got %d", exitCode2)
		}
		if len(rep2.Findings) != 1 || rep2.Findings[0].ID != "TT-NET-002" || rep2.Findings[0].Severity != model.SeverityHigh {
			t.Fatalf("expected 1 high TT-NET-002 finding, got %+v", rep2.Findings)
		}
	})

	t.Run("custom sensitive_ports via config triggers on custom port and excludes removed port", func(t *testing.T) {
		planSnap := newPublicEC2Snapshot(model.LayerDeclared, "i-kafka", "aws_instance.kafka", "sg-kafka", "aws_security_group.kafka")
		planSnap.SecurityGroups["sg-kafka"].IngressRules = []model.IngressRule{
			{SGKey: "sg-kafka", Protocol: "tcp", FromPort: 9092, ToPort: 9092, TargetType: "cidr_v4", CanonicalTarget: "0.0.0.0/0", OriginLayer: model.LayerDeclared},
			{SGKey: "sg-kafka", Protocol: "tcp", FromPort: 22, ToPort: 22, TargetType: "cidr_v4", CanonicalTarget: "0.0.0.0/0", OriginLayer: model.LayerDeclared},
		}
		cfg, err := config.Parse(strings.NewReader(`
version: 1
sensitive_ports:
  mode: merge
  tier1: [9092]
  exclude: [22]
`))
		if err != nil {
			t.Fatalf("config.Parse: %v", err)
		}

		rep, exitCode, err := engine.Run(engine.RunOptions{
			Mode:   engine.ModeScan,
			Config: cfg,
			Plan:   &tfplan.PlanBundle{Declared: planSnap},
			FailOn: model.SeverityCritical,
			Now:    fixedNow,
		})
		if err != nil {
			t.Fatalf("Run error: %v", err)
		}
		if exitCode != model.ExitPolicyFailed || len(rep.Findings) != 1 || rep.Findings[0].MatchPort != 9092 || rep.Findings[0].Severity != model.SeverityCritical {
			t.Fatalf("expected single CRITICAL finding on 9092 with exit 1, got exit=%d findings=%+v", exitCode, rep.Findings)
		}
	})

	t.Run("invalid port policy in Config returns ExitInvalidInput", func(t *testing.T) {
		badCfg := &config.Config{
			Version:        1,
			SensitivePorts: config.SensitivePortsConfig{Mode: "invalid-mode"},
		}
		rep, exitCode, err := engine.Run(engine.RunOptions{
			Mode:   engine.ModeScan,
			Config: badCfg,
			Plan:   &tfplan.PlanBundle{Declared: model.NewLayerSnapshot(model.LayerDeclared)},
			Now:    fixedNow,
		})
		if err == nil || exitCode != model.ExitInvalidInput || rep != nil {
			t.Fatalf("expected ExitInvalidInput error for invalid port policy, got rep=%+v exit=%d err=%v", rep, exitCode, err)
		}
	})
}

func TestV020CollectorFailureDowngradesAndFailClosed(t *testing.T) {
	t.Run("ec2:DescribeNetworkAcls failure downgrades EC2 TT-NET-001 and exits 4 even when finding is suppressed", func(t *testing.T) {
		liveSnap := newPublicEC2Snapshot(model.LayerLive, "i-web", "aws_instance.web", "sg-web", "aws_security_group.web")
		cfg, err := config.Parse(strings.NewReader(`
version: 1
suppressions:
  - rule_id: TT-NET-001
    resource: "aws_instance.web"
    reason: "accepted"
    expires: "2027-01-15"
`))
		if err != nil {
			t.Fatalf("config.Parse: %v", err)
		}

		rep, exitCode, err := engine.Run(engine.RunOptions{
			Mode:   engine.ModeAnalyze,
			Config: cfg,
			Live: &aws.CollectResult{
				Snapshot:  liveSnap,
				AccountID: "123456789012",
				Region:    "us-east-1",
				Errors: []aws.CollectorError{{
					Service:      "ec2",
					Action:       "ec2:DescribeNetworkAcls",
					AccessDenied: true,
					Err:          errors.New("AccessDenied"),
				}},
			},
			FailOn: model.SeverityNone,
			Now:    fixedNow,
		})
		if err != nil {
			t.Fatalf("Run error: %v", err)
		}
		if exitCode != model.ExitAssuranceIncomplete {
			t.Fatalf("expected fail-closed exit 4 even when suppressed, got %d", exitCode)
		}
		if len(rep.SuppressedFindings) != 1 || rep.SuppressedFindings[0].Finding.VerificationStatus != model.VerificationNotVerified {
			t.Fatalf("expected suppressed TT-NET-001 downgraded to not_verified, got %+v", rep.SuppressedFindings)
		}
		for _, id := range []string{"TT-NET-001", "TT-NET-002"} {
			c, ok := checkByID(rep, id)
			if !ok || c.Status != model.CheckFailed || !strings.Contains(c.Message, "ec2:DescribeNetworkAcls") {
				t.Fatalf("expected %s failed for ec2:DescribeNetworkAcls, got %+v", id, c)
			}
		}
	})

	t.Run("eks:DescribeCluster failure downgrades EKS TT-NET-001 while keeping EC2 TT-NET-001 confirmed", func(t *testing.T) {
		liveSnap := newPublicEC2Snapshot(model.LayerLive, "i-web", "aws_instance.web", "sg-web", "aws_security_group.web")
		liveSnap.Workloads["eks:prod"] = &model.Workload{
			LogicalKey:           "eks:prod",
			CloudID:              "prod",
			TerraformAddress:     "aws_eks_cluster.prod",
			Kind:                 "eks",
			VPCKey:               "vpc-1",
			SubnetKeys:           []string{"subnet-pub"},
			Port:                 6443,
			ClusterName:          "prod",
			EndpointPublicAccess: true,
			PublicAccessCIDRs:    []string{"0.0.0.0/0"},
			OriginLayer:          model.LayerLive,
		}

		rep, exitCode, err := engine.Run(engine.RunOptions{
			Mode: engine.ModeAnalyze,
			Live: &aws.CollectResult{
				Snapshot:  liveSnap,
				AccountID: "123456789012",
				Region:    "us-east-1",
				Errors: []aws.CollectorError{{
					Service:      "eks",
					Action:       "eks:DescribeCluster",
					AccessDenied: true,
					Err:          errors.New("AccessDenied"),
				}},
			},
			FailOn: model.SeverityNone,
			Now:    fixedNow,
		})
		if err != nil {
			t.Fatalf("Run error: %v", err)
		}
		if exitCode != model.ExitAssuranceIncomplete {
			t.Fatalf("expected exit 4, got %d", exitCode)
		}

		var ec2F, eksF *model.Finding
		for i := range rep.Findings {
			if rep.Findings[i].ID != "TT-NET-001" {
				continue
			}
			switch rep.Findings[i].Resource.Type {
			case "aws_instance":
				ec2F = &rep.Findings[i]
			case "aws_eks_cluster":
				eksF = &rep.Findings[i]
			}
		}
		if ec2F == nil || ec2F.VerificationStatus != model.VerificationConfirmed {
			t.Fatalf("expected EC2 TT-NET-001 to stay confirmed, got %+v", ec2F)
		}
		if eksF == nil || eksF.VerificationStatus != model.VerificationNotVerified || !strings.Contains(eksF.Evidence.Live, "eks:DescribeCluster") {
			t.Fatalf("expected EKS TT-NET-001 downgraded to not_verified, got %+v", eksF)
		}
		c2, _ := checkByID(rep, "TT-NET-002")
		if c2.Status == model.CheckFailed {
			t.Fatalf("eks:DescribeCluster must not mark TT-NET-002 failed, got %+v", c2)
		}
	})

	t.Run("elasticloadbalancing and ecs collector failures mark exact affected checks failed", func(t *testing.T) {
		for _, tc := range []struct {
			service       string
			action        string
			wantFailed    []string
			wantNotFailed []string
		}{
			{
				service:       "elasticloadbalancing",
				action:        "elasticloadbalancing:DescribeLoadBalancers",
				wantFailed:    []string{"TT-NET-001", "TT-NET-002", "TT-NET-003", "TT-DRIFT-003"},
				wantNotFailed: []string{"TT-NET-004", "TT-DRIFT-001", "TT-DRIFT-002", "TT-OBS-001"},
			},
			{
				service:       "ecs",
				action:        "ecs:DescribeServices",
				wantFailed:    []string{"TT-NET-001", "TT-NET-002", "TT-NET-003", "TT-NET-004", "TT-DRIFT-003", "TT-OBS-001"},
				wantNotFailed: []string{"TT-DRIFT-001", "TT-DRIFT-002"},
			},
			{
				service:       "ec2",
				action:        "ec2:GetManagedPrefixListEntries",
				wantFailed:    []string{"TT-NET-001", "TT-NET-002", "TT-NET-003", "TT-NET-004", "TT-DRIFT-002"},
				wantNotFailed: []string{"TT-DRIFT-001", "TT-DRIFT-003", "TT-OBS-001"},
			},
		} {
			t.Run(tc.action, func(t *testing.T) {
				plan, state, live, rt := newExposedRDSScenario()
				live.Errors = []aws.CollectorError{{
					Service:      tc.service,
					Action:       tc.action,
					AccessDenied: true,
					Err:          errors.New("AccessDenied"),
				}}
				rep, exitCode, err := engine.Run(engine.RunOptions{
					Mode:          engine.ModeCompare,
					Plan:          plan,
					State:         state,
					Live:          live,
					Runtime:       rt,
					RuntimeSource: "file",
					FailOn:        model.SeverityNone,
					Now:           fixedNow,
				})
				if err != nil {
					t.Fatalf("Run error: %v", err)
				}
				if exitCode != model.ExitAssuranceIncomplete {
					t.Fatalf("expected exit 4, got %d", exitCode)
				}
				for _, id := range tc.wantFailed {
					c, ok := checkByID(rep, id)
					if !ok || c.Status != model.CheckFailed || !strings.Contains(c.Message, tc.action) {
						t.Fatalf("expected %s failed for %s, got %+v", id, tc.action, c)
					}
				}
				for _, id := range tc.wantNotFailed {
					c, ok := checkByID(rep, id)
					if !ok || c.Status == model.CheckFailed {
						t.Fatalf("expected %s NOT failed for %s, got %+v", id, tc.action, c)
					}
				}
			})
		}
	})
}
