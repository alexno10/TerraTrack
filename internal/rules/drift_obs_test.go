package rules

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/alexno10/TerraTrack/internal/ingest/tfplan"
	"github.com/alexno10/TerraTrack/internal/model"
)

func TestTTDRIFT001_UnappliedSecurityFix(t *testing.T) {
	t.Run("plan closes 0.0.0.0/0:5432 while state still open returns HIGH Inferred", func(t *testing.T) {
		declared := makeBaseVPCSnapshot(model.LayerDeclared)
		state := makeBaseVPCSnapshot(model.LayerState)

		declared.SecurityGroups["sg-db"] = &model.SecurityGroup{
			LogicalKey:       "sg-db",
			CloudID:          "sg-db",
			TerraformAddress: "aws_security_group.db",
			VPCKey:           "vpc-1",
			OriginLayer:      model.LayerDeclared,
			IngressRules: []model.IngressRule{{
				SGKey:           "sg-db",
				Protocol:        "tcp",
				FromPort:        5432,
				ToPort:          5432,
				TargetType:      "cidr_v4",
				CanonicalTarget: "10.0.1.0/24",
				OriginLayer:     model.LayerDeclared,
			}},
		}
		state.SecurityGroups["sg-db"] = &model.SecurityGroup{
			LogicalKey:       "sg-db",
			CloudID:          "sg-db",
			TerraformAddress: "aws_security_group.db",
			VPCKey:           "vpc-1",
			OriginLayer:      model.LayerState,
			IngressRules: []model.IngressRule{{
				SGKey:           "sg-db",
				Protocol:        "tcp",
				FromPort:        5432,
				ToPort:          5432,
				TargetType:      "cidr_v4",
				CanonicalTarget: "0.0.0.0/0",
				OriginLayer:     model.LayerState,
			}},
		}

		res, findings := NewTTDRIFT001().Evaluate(&EvalContext{Declared: declared, State: state})
		if res.ID != "TT-DRIFT-001" || res.Status != model.CheckCompleted {
			t.Fatalf("unexpected check result: %+v", res)
		}
		if len(findings) != 1 {
			t.Fatalf("expected 1 finding, got %d: %+v", len(findings), findings)
		}
		f := findings[0]
		if f.Severity != model.SeverityHigh || f.VerificationStatus != model.VerificationInferred {
			t.Fatalf("expected high/inferred, got %s/%s", f.Severity, f.VerificationStatus)
		}
		if f.Evidence.Declared == "" || f.Evidence.State == "" || f.Evidence.Live != "" {
			t.Fatalf("unexpected evidence bundle: %+v", f.Evidence)
		}
		if f.Resource.Type != "aws_security_group" || f.Resource.TerraformAddress != "aws_security_group.db" || f.Resource.CloudID != "sg-db" {
			t.Fatalf("unexpected resource ref: %+v", f.Resource)
		}
		if f.MatchSGKey != "aws_security_group.db" || f.MatchResourceKey != "aws_security_group.db" ||
			f.MatchRuleKey != "tcp:5432-5432:cidr_v4:0.0.0.0/0" || f.MatchProtocol != "tcp" || f.MatchPort != 5432 {
			t.Fatalf("unexpected correlation metadata: %+v", f)
		}
		if f.Supersedes == nil || f.RelatedFindings == nil {
			t.Fatalf("expected non-nil Supersedes and RelatedFindings slices: %+v", f)
		}
	})

	t.Run("plan sets RDS publicly_accessible=false while state still true returns HIGH Inferred", func(t *testing.T) {
		declared := makeBaseVPCSnapshot(model.LayerDeclared)
		state := makeBaseVPCSnapshot(model.LayerState)

		declared.Workloads["orders-db"] = &model.Workload{
			LogicalKey:         "orders-db",
			CloudID:            "orders-db",
			TerraformAddress:   "aws_db_instance.orders",
			Kind:               "rds",
			VPCKey:             "vpc-1",
			SubnetKeys:         []string{"sub-pub"},
			PubliclyAccessible: false,
			OriginLayer:        model.LayerDeclared,
		}
		state.Workloads["orders-db"] = &model.Workload{
			LogicalKey:         "orders-db",
			CloudID:            "orders-db",
			TerraformAddress:   "aws_db_instance.orders",
			Kind:               "rds",
			VPCKey:             "vpc-1",
			SubnetKeys:         []string{"sub-pub"},
			PubliclyAccessible: true,
			OriginLayer:        model.LayerState,
		}

		res, findings := NewTTDRIFT001().Evaluate(&EvalContext{Declared: declared, State: state})
		if res.Status != model.CheckCompleted || len(findings) != 1 {
			t.Fatalf("unexpected res=%+v findings=%+v", res, findings)
		}
		f := findings[0]
		if f.Severity != model.SeverityHigh || f.VerificationStatus != model.VerificationInferred {
			t.Fatalf("expected high/inferred, got %s/%s", f.Severity, f.VerificationStatus)
		}
		if f.Evidence.Declared == "" || f.Evidence.State == "" {
			t.Fatalf("expected declared and state evidence: %+v", f.Evidence)
		}
		if f.MatchWorkloadKey != "aws_db_instance.orders" || f.MatchResourceKey != "aws_db_instance.orders" {
			t.Fatalf("unexpected correlation metadata: %+v", f)
		}
	})

	t.Run("plan sets RDS publicly_accessible=false while live still true returns CRITICAL Confirmed", func(t *testing.T) {
		declared := makeBaseVPCSnapshot(model.LayerDeclared)
		state := makeBaseVPCSnapshot(model.LayerState)
		live := makeBaseVPCSnapshot(model.LayerLive)

		declared.Workloads["orders-db"] = &model.Workload{
			LogicalKey:         "orders-db",
			CloudID:            "orders-db",
			TerraformAddress:   "aws_db_instance.orders",
			Kind:               "rds",
			VPCKey:             "vpc-1",
			SubnetKeys:         []string{"sub-pub"},
			PubliclyAccessible: false,
			OriginLayer:        model.LayerDeclared,
		}
		state.Workloads["orders-db"] = &model.Workload{
			LogicalKey:         "orders-db",
			CloudID:            "orders-db",
			TerraformAddress:   "aws_db_instance.orders",
			Kind:               "rds",
			VPCKey:             "vpc-1",
			SubnetKeys:         []string{"sub-pub"},
			PubliclyAccessible: true,
			OriginLayer:        model.LayerState,
		}
		live.Workloads["orders-db"] = &model.Workload{
			LogicalKey:         "orders-db",
			CloudID:            "orders-db",
			Kind:               "rds",
			VPCKey:             "vpc-1",
			SubnetKeys:         []string{"sub-pub"},
			PubliclyAccessible: true,
			OriginLayer:        model.LayerLive,
		}

		ctx := &EvalContext{
			Declared:         declared,
			State:            state,
			Live:             live,
			AddressByCloudID: map[string]string{"orders-db": "aws_db_instance.orders"},
			CloudIDByAddress: map[string]string{"aws_db_instance.orders": "orders-db"},
		}
		res, findings := NewTTDRIFT001().Evaluate(ctx)
		if res.Status != model.CheckCompleted || len(findings) != 1 {
			t.Fatalf("unexpected res=%+v findings=%+v", res, findings)
		}
		f := findings[0]
		if f.Severity != model.SeverityCritical || f.VerificationStatus != model.VerificationConfirmed {
			t.Fatalf("expected critical/confirmed, got %s/%s", f.Severity, f.VerificationStatus)
		}
		if f.Evidence.Declared == "" || f.Evidence.State == "" || f.Evidence.Live == "" {
			t.Fatalf("expected declared/state/live evidence populated: %+v", f.Evidence)
		}
		if f.Resource.TerraformAddress != "aws_db_instance.orders" || f.Resource.Type != "aws_db_instance" {
			t.Fatalf("unexpected resource ref: %+v", f.Resource)
		}
	})

	t.Run("live SG tier1 fix unapplied is CRITICAL and tier2 non-RDS is HIGH unless attached to live public RDS", func(t *testing.T) {
		declared := makeBaseVPCSnapshot(model.LayerDeclared)
		live := makeBaseVPCSnapshot(model.LayerLive)

		declared.SecurityGroups["sg-ec2"] = &model.SecurityGroup{
			LogicalKey:       "sg-ec2",
			CloudID:          "sg-ec2",
			TerraformAddress: "aws_security_group.ec2",
			VPCKey:           "vpc-1",
			OriginLayer:      model.LayerDeclared,
		}
		live.SecurityGroups["sg-ec2"] = &model.SecurityGroup{
			LogicalKey:  "sg-ec2",
			CloudID:     "sg-ec2",
			VPCKey:      "vpc-1",
			OriginLayer: model.LayerLive,
			IngressRules: []model.IngressRule{
				{SGKey: "sg-ec2", Protocol: "tcp", FromPort: 22, ToPort: 22, TargetType: "cidr_v4", CanonicalTarget: "0.0.0.0/0", OriginLayer: model.LayerLive},
				{SGKey: "sg-ec2", Protocol: "tcp", FromPort: 5432, ToPort: 5432, TargetType: "cidr_v4", CanonicalTarget: "0.0.0.0/0", OriginLayer: model.LayerLive},
			},
		}
		declared.SecurityGroups["sg-rds"] = &model.SecurityGroup{
			LogicalKey:       "sg-rds",
			CloudID:          "sg-rds",
			TerraformAddress: "aws_security_group.rds",
			VPCKey:           "vpc-1",
			OriginLayer:      model.LayerDeclared,
		}
		live.SecurityGroups["sg-rds"] = &model.SecurityGroup{
			LogicalKey:  "sg-rds",
			CloudID:     "sg-rds",
			VPCKey:      "vpc-1",
			OriginLayer: model.LayerLive,
			IngressRules: []model.IngressRule{
				{SGKey: "sg-rds", Protocol: "tcp", FromPort: 22, ToPort: 22, TargetType: "cidr_v4", CanonicalTarget: "0.0.0.0/0", OriginLayer: model.LayerLive},
			},
		}
		live.Workloads["db-pub"] = &model.Workload{
			LogicalKey:         "db-pub",
			CloudID:            "db-pub",
			Kind:               "rds",
			VPCKey:             "vpc-1",
			SubnetKeys:         []string{"sub-pub"},
			AttachedSGKeys:     []string{"sg-rds"},
			PubliclyAccessible: true,
			OriginLayer:        model.LayerLive,
		}

		ctx := &EvalContext{
			Declared: declared,
			Live:     live,
			AddressByCloudID: map[string]string{
				"sg-ec2": "aws_security_group.ec2",
				"sg-rds": "aws_security_group.rds",
			},
		}
		res, findings := NewTTDRIFT001().Evaluate(ctx)
		if res.Status != model.CheckCompleted || len(findings) != 3 {
			t.Fatalf("expected 3 findings, got res=%+v findings=%+v", res, findings)
		}
		byKey := map[string]model.Finding{}
		for _, f := range findings {
			byKey[f.MatchSGKey+"|"+f.MatchRuleKey] = f
		}
		if f := byKey["aws_security_group.ec2|tcp:22-22:cidr_v4:0.0.0.0/0"]; f.Severity != model.SeverityHigh || f.VerificationStatus != model.VerificationConfirmed {
			t.Fatalf("expected ec2 ssh HIGH/Confirmed, got %+v", f)
		}
		if f := byKey["aws_security_group.ec2|tcp:5432-5432:cidr_v4:0.0.0.0/0"]; f.Severity != model.SeverityCritical || f.VerificationStatus != model.VerificationConfirmed {
			t.Fatalf("expected ec2 5432 CRITICAL/Confirmed, got %+v", f)
		}
		if f := byKey["aws_security_group.rds|tcp:22-22:cidr_v4:0.0.0.0/0"]; f.Severity != model.SeverityCritical || f.VerificationStatus != model.VerificationConfirmed {
			t.Fatalf("expected rds-attached ssh CRITICAL/Confirmed, got %+v", f)
		}
	})

	t.Run("deleted public RDS and EC2 in plan changes still present in actual", func(t *testing.T) {
		declared := makeBaseVPCSnapshot(model.LayerDeclared)
		live := makeBaseVPCSnapshot(model.LayerLive)
		live.Workloads["legacy-db"] = &model.Workload{
			LogicalKey:         "legacy-db",
			CloudID:            "legacy-db",
			Kind:               "rds",
			VPCKey:             "vpc-1",
			SubnetKeys:         []string{"sub-pub"},
			PubliclyAccessible: true,
			OriginLayer:        model.LayerLive,
		}
		live.Workloads["i-legacy"] = &model.Workload{
			LogicalKey:  "i-legacy",
			CloudID:     "i-legacy",
			Kind:        "ec2",
			VPCKey:      "vpc-1",
			SubnetKeys:  []string{"sub-pub"},
			PublicIP:    "198.51.100.55",
			OriginLayer: model.LayerLive,
		}
		ctx := &EvalContext{
			Declared: declared,
			Live:     live,
			Changes: []tfplan.ResourceChange{
				{
					Address: "aws_db_instance.legacy",
					Type:    "aws_db_instance",
					Actions: []string{"delete"},
					Before:  map[string]any{"id": "legacy-db", "publicly_accessible": true},
				},
				{
					Address: "aws_instance.legacy",
					Type:    "aws_instance",
					Actions: []string{"delete"},
					Before:  map[string]any{"id": "i-legacy", "public_ip": "198.51.100.55"},
				},
			},
			AddressByCloudID: map[string]string{
				"legacy-db": "aws_db_instance.legacy",
				"i-legacy":  "aws_instance.legacy",
			},
		}

		res, findings := NewTTDRIFT001().Evaluate(ctx)
		if res.Status != model.CheckCompleted || len(findings) != 2 {
			t.Fatalf("expected 2 findings, got res=%+v findings=%+v", res, findings)
		}
		byKey := map[string]model.Finding{}
		for _, f := range findings {
			byKey[f.MatchWorkloadKey] = f
		}
		if f := byKey["aws_db_instance.legacy"]; f.Severity != model.SeverityCritical || f.VerificationStatus != model.VerificationConfirmed || f.Evidence.Live == "" {
			t.Fatalf("unexpected legacy RDS finding: %+v", f)
		}
		if f := byKey["aws_instance.legacy"]; f.Severity != model.SeverityHigh || f.VerificationStatus != model.VerificationConfirmed || f.Evidence.Live == "" {
			t.Fatalf("unexpected legacy EC2 finding: %+v", f)
		}
	})

	t.Run("ClickOps drift when state matches declared does not trigger TT-DRIFT-001", func(t *testing.T) {
		declared := makeBaseVPCSnapshot(model.LayerDeclared)
		state := makeBaseVPCSnapshot(model.LayerState)
		live := makeBaseVPCSnapshot(model.LayerLive)

		for _, s := range []*model.LayerSnapshot{declared, state, live} {
			s.SecurityGroups["sg-web"] = &model.SecurityGroup{
				LogicalKey:       "sg-web",
				CloudID:          "sg-web",
				TerraformAddress: "aws_security_group.web",
				VPCKey:           "vpc-1",
				OriginLayer:      s.Layer,
			}
			s.Workloads["db-1"] = &model.Workload{
				LogicalKey:         "db-1",
				CloudID:            "db-1",
				TerraformAddress:   "aws_db_instance.db1",
				Kind:               "rds",
				VPCKey:             "vpc-1",
				SubnetKeys:         []string{"sub-pub"},
				PubliclyAccessible: false,
				OriginLayer:        s.Layer,
			}
		}
		live.SecurityGroups["sg-web"].IngressRules = []model.IngressRule{{
			SGKey: "sg-web", Protocol: "tcp", FromPort: 22, ToPort: 22,
			TargetType: "cidr_v4", CanonicalTarget: "0.0.0.0/0", OriginLayer: model.LayerLive,
		}}
		live.Workloads["db-1"].PubliclyAccessible = true

		res, findings := NewTTDRIFT001().Evaluate(&EvalContext{Declared: declared, State: state, Live: live})
		if res.Status != model.CheckCompleted || len(findings) != 0 {
			t.Fatalf("expected 0 TT-DRIFT-001 findings on ClickOps drift, got res=%+v findings=%+v", res, findings)
		}
	})

	t.Run("live private-subnet RDS publicly_accessible=true stays HIGH not CRITICAL", func(t *testing.T) {
		declared := makeBaseVPCSnapshot(model.LayerDeclared)
		live := makeBaseVPCSnapshot(model.LayerLive)

		declared.Workloads["priv-db"] = &model.Workload{
			LogicalKey:         "priv-db",
			CloudID:            "priv-db",
			TerraformAddress:   "aws_db_instance.priv",
			Kind:               "rds",
			VPCKey:             "vpc-1",
			SubnetKeys:         []string{"sub-priv"},
			PubliclyAccessible: false,
			OriginLayer:        model.LayerDeclared,
		}
		live.Workloads["priv-db"] = &model.Workload{
			LogicalKey:         "priv-db",
			CloudID:            "priv-db",
			Kind:               "rds",
			VPCKey:             "vpc-1",
			SubnetKeys:         []string{"sub-priv"},
			PubliclyAccessible: true,
			OriginLayer:        model.LayerLive,
		}
		live.Workloads["priv-del-db"] = &model.Workload{
			LogicalKey:         "priv-del-db",
			CloudID:            "priv-del-db",
			Kind:               "rds",
			VPCKey:             "vpc-1",
			SubnetKeys:         []string{"sub-priv"},
			PubliclyAccessible: true,
			OriginLayer:        model.LayerLive,
		}
		ctx := &EvalContext{
			Declared: declared,
			Live:     live,
			Changes: []tfplan.ResourceChange{{
				Address: "aws_db_instance.priv_del",
				Type:    "aws_db_instance",
				Actions: []string{"delete"},
				Before:  map[string]any{"id": "priv-del-db", "publicly_accessible": true},
			}},
			AddressByCloudID: map[string]string{"priv-db": "aws_db_instance.priv"},
		}
		res, findings := NewTTDRIFT001().Evaluate(ctx)
		if res.Status != model.CheckCompleted || len(findings) != 2 {
			t.Fatalf("expected 2 findings, got res=%+v findings=%+v", res, findings)
		}
		for _, f := range findings {
			if f.Severity != model.SeverityHigh || f.VerificationStatus != model.VerificationConfirmed {
				t.Fatalf("expected private-subnet live RDS to stay HIGH/Confirmed, got %+v", f)
			}
		}
	})

	t.Run("deleted SG without AddressByCloudID uses ch.Address fallback", func(t *testing.T) {
		declared := makeBaseVPCSnapshot(model.LayerDeclared)
		live := makeBaseVPCSnapshot(model.LayerLive)
		live.SecurityGroups["sg-legacy"] = &model.SecurityGroup{
			LogicalKey:  "sg-legacy",
			CloudID:     "sg-legacy",
			VPCKey:      "vpc-1",
			OriginLayer: model.LayerLive,
			IngressRules: []model.IngressRule{{
				SGKey:           "sg-legacy",
				Protocol:        "tcp",
				FromPort:        5432,
				ToPort:          5432,
				TargetType:      "cidr_v4",
				CanonicalTarget: "0.0.0.0/0",
				OriginLayer:     model.LayerLive,
			}},
		}
		ctx := &EvalContext{
			Declared: declared,
			Live:     live,
			Changes: []tfplan.ResourceChange{{
				Address: "aws_security_group.legacy",
				Type:    "aws_security_group",
				Actions: []string{"delete"},
				Before:  map[string]any{"id": "sg-legacy"},
			}},
		}
		res, findings := NewTTDRIFT001().Evaluate(ctx)
		if res.Status != model.CheckCompleted || len(findings) != 1 {
			t.Fatalf("expected 1 finding, got res=%+v findings=%+v", res, findings)
		}
		f := findings[0]
		if f.Severity != model.SeverityCritical || f.VerificationStatus != model.VerificationConfirmed {
			t.Fatalf("expected critical/confirmed, got %s/%s", f.Severity, f.VerificationStatus)
		}
		if f.Resource.TerraformAddress != "aws_security_group.legacy" || f.Resource.CloudID != "sg-legacy" ||
			f.MatchSGKey != "aws_security_group.legacy" || f.MatchResourceKey != "aws_security_group.legacy" {
			t.Fatalf("expected ch.Address fallback in resource/match fields, got %+v", f)
		}
	})

	t.Run("missing layers skipped and empty scope not-applicable", func(t *testing.T) {
		res, findings := NewTTDRIFT001().Evaluate(&EvalContext{Declared: makeBaseVPCSnapshot(model.LayerDeclared)})
		if res.Status != model.CheckSkipped || len(findings) != 0 {
			t.Fatalf("expected skipped, got %+v %+v", res, findings)
		}
		res, findings = NewTTDRIFT001().Evaluate(&EvalContext{
			Declared: makeBaseVPCSnapshot(model.LayerDeclared),
			Live:     makeBaseVPCSnapshot(model.LayerLive),
		})
		if res.Status != model.CheckNotApplicable || len(findings) != 0 {
			t.Fatalf("expected not-applicable, got %+v %+v", res, findings)
		}
	})
}

func TestTTDRIFT002_ShadowClickOpsRuleAndRuntimeEscalation(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	window := model.TimeWindow{Start: now.Add(-7 * 24 * time.Hour), End: now}

	baseCtx := func() *EvalContext {
		declared := makeBaseVPCSnapshot(model.LayerDeclared)
		state := makeBaseVPCSnapshot(model.LayerState)
		live := makeBaseVPCSnapshot(model.LayerLive)

		for _, s := range []*model.LayerSnapshot{declared, state} {
			s.SecurityGroups["sg-app"] = &model.SecurityGroup{
				LogicalKey:       "sg-app",
				CloudID:          "sg-app",
				TerraformAddress: "aws_security_group.app",
				VPCKey:           "vpc-1",
				OriginLayer:      s.Layer,
				IngressRules: []model.IngressRule{
					{SGKey: "sg-app", Protocol: "tcp", FromPort: 443, ToPort: 443, TargetType: "cidr_v4", CanonicalTarget: "1.2.3.4/32", OriginLayer: s.Layer},
					{SGKey: "sg-app", Protocol: "tcp", FromPort: 443, ToPort: 443, TargetType: "cidr_v4", CanonicalTarget: "5.6.7.8/32", OriginLayer: s.Layer},
				},
			}
		}
		live.SecurityGroups["sg-app"] = &model.SecurityGroup{
			LogicalKey:  "sg-app",
			CloudID:     "sg-app",
			VPCKey:      "vpc-1",
			OriginLayer: model.LayerLive,
			IngressRules: []model.IngressRule{
				{SGKey: "sg-app", Protocol: "tcp", FromPort: 443, ToPort: 443, TargetType: "cidr_v4", CanonicalTarget: "1.2.3.4/32", OriginLayer: model.LayerLive},
				{SGKey: "sg-app", Protocol: "tcp", FromPort: 443, ToPort: 443, TargetType: "cidr_v4", CanonicalTarget: "5.6.7.8/32", OriginLayer: model.LayerLive},
				{SGKey: "sg-app", Protocol: "tcp", FromPort: 22, ToPort: 22, TargetType: "cidr_v4", CanonicalTarget: "0.0.0.0/0", OriginLayer: model.LayerLive},
				{SGKey: "sg-app", Protocol: "tcp", FromPort: 8080, ToPort: 8080, TargetType: "cidr_v4", CanonicalTarget: "1.2.3.4/32", OriginLayer: model.LayerLive},
			},
		}
		live.SecurityGroups["sg-unmanaged"] = &model.SecurityGroup{
			LogicalKey:  "sg-unmanaged",
			CloudID:     "sg-unmanaged",
			VPCKey:      "vpc-1",
			OriginLayer: model.LayerLive,
			IngressRules: []model.IngressRule{
				{SGKey: "sg-unmanaged", Protocol: "tcp", FromPort: 22, ToPort: 22, TargetType: "cidr_v4", CanonicalTarget: "0.0.0.0/0", OriginLayer: model.LayerLive},
			},
		}
		live.Workloads["i-app"] = &model.Workload{
			LogicalKey:         "i-app",
			CloudID:            "i-app",
			Kind:               "ec2",
			VPCKey:             "vpc-1",
			SubnetKeys:         []string{"sub-pub"},
			AttachedSGKeys:     []string{"sg-app"},
			ENIMatchConfidence: "exact",
			ResolvedENIs:       []model.ENI{{ID: "eni-app-1", SubnetID: "sub-pub"}},
			OriginLayer:        model.LayerLive,
		}
		return &EvalContext{
			Declared:         declared,
			State:            state,
			Live:             live,
			AddressByCloudID: map[string]string{"sg-app": "aws_security_group.app"},
		}
	}

	t.Run("shadow 0.0.0.0/0:22 returns HIGH Confirmed and split multi-CIDR rules do not false-drift", func(t *testing.T) {
		ctx := baseCtx()
		res, findings := NewTTDRIFT002().Evaluate(ctx)
		if res.ID != "TT-DRIFT-002" || res.Status != model.CheckCompleted {
			t.Fatalf("unexpected check result: %+v", res)
		}
		if len(findings) != 1 {
			t.Fatalf("expected 1 finding, got %d: %+v", len(findings), findings)
		}
		f := findings[0]
		if f.Severity != model.SeverityHigh || f.VerificationStatus != model.VerificationConfirmed {
			t.Fatalf("expected high/confirmed, got %s/%s", f.Severity, f.VerificationStatus)
		}
		if f.Resource.Type != "aws_security_group" || f.Resource.TerraformAddress != "aws_security_group.app" || f.Resource.CloudID != "sg-app" {
			t.Fatalf("unexpected resource ref: %+v", f.Resource)
		}
		if f.MatchSGKey != "aws_security_group.app" || f.MatchRuleKey != "tcp:22-22:cidr_v4:0.0.0.0/0" ||
			f.MatchResourceKey != "aws_security_group.app" || f.MatchProtocol != "tcp" || f.MatchPort != 22 {
			t.Fatalf("unexpected correlation metadata: %+v", f)
		}
		if f.Evidence.Declared == "" || f.Evidence.State == "" || f.Evidence.Live == "" {
			t.Fatalf("expected declared/state/live evidence: %+v", f.Evidence)
		}
		if f.Supersedes == nil || f.RelatedFindings == nil {
			t.Fatalf("expected non-nil slices: %+v", f)
		}
	})

	t.Run("matching ACCEPT ingress runtime evidence escalates to CRITICAL Confirmed", func(t *testing.T) {
		ctx := baseCtx()
		ctx.Runtime = &model.RuntimeEvidence{
			SchemaVersion: "v1",
			Window:        window,
			Observations: []model.FlowObservation{{
				InterfaceID:      "eni-app-1",
				DstPort:          22,
				Protocol:         "tcp",
				Direction:        "ingress",
				SrcIsPublic:      true,
				ObservedSrcCIDRs: []string{"198.51.100.7/32"},
				Action:           "ACCEPT",
				PacketCount:      33,
				ByteCount:        4400,
			}},
		}
		res, findings := NewTTDRIFT002().Evaluate(ctx)
		if res.Status != model.CheckCompleted || len(findings) != 1 {
			t.Fatalf("unexpected res=%+v findings=%+v", res, findings)
		}
		f := findings[0]
		if f.Severity != model.SeverityCritical || f.VerificationStatus != model.VerificationConfirmed {
			t.Fatalf("expected critical/confirmed, got %s/%s", f.Severity, f.VerificationStatus)
		}
		if !strings.Contains(f.Evidence.Runtime, "33") || !strings.Contains(f.Evidence.Runtime, "198.51.100.7/32") {
			t.Fatalf("expected runtime packet/CIDR details, got %q", f.Evidence.Runtime)
		}
	})

	t.Run("ephemeral return-traffic guard and CIDR containment on runtime escalation", func(t *testing.T) {
		ctx := baseCtx()
		ctx.Live.SecurityGroups["sg-app"].IngressRules = append(ctx.Live.SecurityGroups["sg-app"].IngressRules,
			model.IngressRule{SGKey: "sg-app", Protocol: "all", FromPort: 0, ToPort: 65535, TargetType: "cidr_v4", CanonicalTarget: "10.0.0.0/8", OriginLayer: model.LayerLive},
		)
		ctx.Runtime = &model.RuntimeEvidence{
			SchemaVersion: "v1",
			Window:        window,
			Observations: []model.FlowObservation{
				// Unknown direction ephemeral without tcp_syn_only -> ignored for wildcard rule.
				{
					InterfaceID:      "eni-app-1",
					DstPort:          49152,
					Protocol:         "tcp",
					Direction:        "unknown",
					ObservedSrcCIDRs: []string{"10.1.2.3/32"},
					Action:           "ACCEPT",
					PacketCount:      10,
				},
				// Outside 10.0.0.0/8 -> ignored for 10.0.0.0/8 rule.
				{
					InterfaceID:      "eni-app-1",
					DstPort:          5432,
					Protocol:         "tcp",
					Direction:        "ingress",
					ObservedSrcCIDRs: []string{"198.51.100.9/32"},
					Action:           "ACCEPT",
					PacketCount:      10,
				},
			},
		}
		_, findings := NewTTDRIFT002().Evaluate(ctx)
		byRule := map[string]model.Finding{}
		for _, f := range findings {
			byRule[f.MatchRuleKey] = f
		}
		if f := byRule["all:0-65535:cidr_v4:10.0.0.0/8"]; f.Severity != model.SeverityHigh {
			t.Fatalf("expected non-escalated HIGH for 10.0.0.0/8 wildcard rule, got %+v", f)
		}

		// Now add tcp_syn_only=true ephemeral observation from inside 10.0.0.0/8 -> escalates.
		ctx.Runtime.Observations = append(ctx.Runtime.Observations, model.FlowObservation{
			InterfaceID:      "eni-app-1",
			DstPort:          49152,
			Protocol:         "tcp",
			Direction:        "unknown",
			TCPSynOnly:       boolPtr(true),
			ObservedSrcCIDRs: []string{"10.2.3.4/32"},
			Action:           "ACCEPT",
			PacketCount:      4,
		})
		_, findings = NewTTDRIFT002().Evaluate(ctx)
		for _, f := range findings {
			if f.MatchRuleKey == "all:0-65535:cidr_v4:10.0.0.0/8" {
				if f.Severity != model.SeverityCritical || f.Evidence.Runtime == "" {
					t.Fatalf("expected CRITICAL escalation with tcp_syn_only=true, got %+v", f)
				}
			}
		}
	})

	t.Run("source_sg and prefix_list shadow rules are not escalated by unrelated public traffic", func(t *testing.T) {
		ctx := baseCtx()
		ctx.Live.SecurityGroups["sg-app"].IngressRules = append(ctx.Live.SecurityGroups["sg-app"].IngressRules,
			model.IngressRule{SGKey: "sg-app", Protocol: "tcp", FromPort: 5432, ToPort: 5432, TargetType: "cidr_v4", CanonicalTarget: "0.0.0.0/0", OriginLayer: model.LayerLive},
			model.IngressRule{SGKey: "sg-app", Protocol: "tcp", FromPort: 5432, ToPort: 5432, TargetType: "source_sg", CanonicalTarget: "sg-peer", OriginLayer: model.LayerLive},
			model.IngressRule{SGKey: "sg-app", Protocol: "tcp", FromPort: 5432, ToPort: 5432, TargetType: "prefix_list", CanonicalTarget: "pl-12345", OriginLayer: model.LayerLive},
		)
		ctx.Runtime = &model.RuntimeEvidence{
			SchemaVersion: "v1",
			Window:        window,
			Observations: []model.FlowObservation{{
				InterfaceID:      "eni-app-1",
				DstPort:          5432,
				Protocol:         "tcp",
				Direction:        "ingress",
				SrcIsPublic:      true,
				ObservedSrcCIDRs: []string{"198.51.100.7/32"},
				Action:           "ACCEPT",
				PacketCount:      19,
				ByteCount:        3800,
			}},
		}
		res, findings := NewTTDRIFT002().Evaluate(ctx)
		if res.Status != model.CheckCompleted {
			t.Fatalf("unexpected check result: %+v", res)
		}
		byRule := map[string]model.Finding{}
		for _, f := range findings {
			byRule[f.MatchRuleKey] = f
		}
		if f := byRule["tcp:5432-5432:cidr_v4:0.0.0.0/0"]; f.Severity != model.SeverityCritical || f.Evidence.Runtime == "" {
			t.Fatalf("expected CIDR shadow rule escalated to CRITICAL with runtime evidence, got %+v", f)
		}
		if f := byRule["tcp:5432-5432:source_sg:sg-peer"]; f.Severity != model.SeverityHigh || f.Evidence.Runtime != "" {
			t.Fatalf("expected source_sg shadow rule to stay HIGH without runtime evidence, got %+v", f)
		}
		if f := byRule["tcp:5432-5432:prefix_list:pl-12345"]; f.Severity != model.SeverityHigh || f.Evidence.Runtime != "" {
			t.Fatalf("expected prefix_list shadow rule to stay HIGH without runtime evidence, got %+v", f)
		}
	})

	t.Run("missing layers skipped and only unmanaged SGs not-applicable", func(t *testing.T) {
		res, _ := NewTTDRIFT002().Evaluate(&EvalContext{Live: makeBaseVPCSnapshot(model.LayerLive)})
		if res.Status != model.CheckSkipped {
			t.Fatalf("expected skipped, got %+v", res)
		}
		live := makeBaseVPCSnapshot(model.LayerLive)
		live.SecurityGroups["sg-other"] = &model.SecurityGroup{LogicalKey: "sg-other", CloudID: "sg-other", VPCKey: "vpc-1", OriginLayer: model.LayerLive}
		res, _ = NewTTDRIFT002().Evaluate(&EvalContext{Declared: makeBaseVPCSnapshot(model.LayerDeclared), Live: live})
		if res.Status != model.CheckNotApplicable {
			t.Fatalf("expected not-applicable, got %+v", res)
		}
	})
}

func TestTTDRIFT003_UnmanagedPublicExposureDrift(t *testing.T) {
	t.Run("workload declared publicly_accessible=false is true in Live", func(t *testing.T) {
		declared := makeBaseVPCSnapshot(model.LayerDeclared)
		state := makeBaseVPCSnapshot(model.LayerState)
		live := makeBaseVPCSnapshot(model.LayerLive)

		for _, s := range []*model.LayerSnapshot{declared, state} {
			s.Workloads["db-1"] = &model.Workload{
				LogicalKey:         "db-1",
				CloudID:            "db-1",
				TerraformAddress:   "aws_db_instance.main",
				Kind:               "rds",
				VPCKey:             "vpc-1",
				SubnetKeys:         []string{"sub-pub"},
				PubliclyAccessible: false,
				OriginLayer:        s.Layer,
			}
		}
		live.Workloads["db-1"] = &model.Workload{
			LogicalKey:         "db-1",
			CloudID:            "db-1",
			Kind:               "rds",
			VPCKey:             "vpc-1",
			SubnetKeys:         []string{"sub-pub"},
			PubliclyAccessible: true,
			OriginLayer:        model.LayerLive,
		}

		ctx := &EvalContext{
			Declared:         declared,
			State:            state,
			Live:             live,
			AddressByCloudID: map[string]string{"db-1": "aws_db_instance.main"},
		}
		res, findings := NewTTDRIFT003().Evaluate(ctx)
		if res.ID != "TT-DRIFT-003" || res.Status != model.CheckCompleted || len(findings) != 1 {
			t.Fatalf("unexpected res=%+v findings=%+v", res, findings)
		}
		f := findings[0]
		if f.Severity != model.SeverityHigh || f.VerificationStatus != model.VerificationConfirmed {
			t.Fatalf("expected high/confirmed, got %s/%s", f.Severity, f.VerificationStatus)
		}
		if f.Resource.Type != "aws_db_instance" || f.Resource.TerraformAddress != "aws_db_instance.main" || f.Resource.CloudID != "db-1" {
			t.Fatalf("unexpected resource ref: %+v", f.Resource)
		}
		if f.MatchWorkloadKey != "aws_db_instance.main" || f.MatchResourceKey != "aws_db_instance.main" {
			t.Fatalf("unexpected correlation metadata: %+v", f)
		}
		if f.Evidence.Declared == "" || f.Evidence.State == "" || !strings.Contains(f.Evidence.Live, "publicly_accessible") {
			t.Fatalf("expected declared/state/live evidence naming cause: %+v", f.Evidence)
		}
		if f.Supersedes == nil || f.RelatedFindings == nil {
			t.Fatalf("expected non-nil slices: %+v", f)
		}
	})

	t.Run("EC2 declared in private subnet with EIP exposed via out-of-band IGW route in Live", func(t *testing.T) {
		declared := makeBaseVPCSnapshot(model.LayerDeclared)
		live := makeBaseVPCSnapshot(model.LayerLive)

		declared.Workloads["i-worker"] = &model.Workload{
			LogicalKey:        "i-worker",
			CloudID:           "i-worker",
			TerraformAddress:  "aws_instance.worker",
			Kind:              "ec2",
			VPCKey:            "vpc-1",
			SubnetKeys:        []string{"sub-priv"},
			AssociatePublicIP: boolPtr(true),
			OriginLayer:       model.LayerDeclared,
		}
		declared.EIPs["eip-1"] = &model.EIP{
			LogicalKey:  "eip-1",
			CloudID:     "eip-1",
			PublicIP:    "203.0.113.10",
			InstanceKey: "i-worker",
			OriginLayer: model.LayerDeclared,
		}

		live.RouteTables["rt-priv"].Routes = append(live.RouteTables["rt-priv"].Routes, model.Route{
			DestinationCIDR: "0.0.0.0/0",
			GatewayID:       "igw-1",
			State:           "active",
		})
		live.Workloads["i-worker"] = &model.Workload{
			LogicalKey:  "i-worker",
			CloudID:     "i-worker",
			Kind:        "ec2",
			VPCKey:      "vpc-1",
			SubnetKeys:  []string{"sub-priv"},
			PublicIP:    "203.0.113.10",
			OriginLayer: model.LayerLive,
		}
		live.EIPs["eip-1"] = &model.EIP{
			LogicalKey:  "eip-1",
			CloudID:     "eip-1",
			PublicIP:    "203.0.113.10",
			InstanceKey: "i-worker",
			OriginLayer: model.LayerLive,
		}

		ctx := &EvalContext{
			Declared:         declared,
			Live:             live,
			AddressByCloudID: map[string]string{"i-worker": "aws_instance.worker"},
		}
		res, findings := NewTTDRIFT003().Evaluate(ctx)
		if res.Status != model.CheckCompleted || len(findings) != 1 {
			t.Fatalf("unexpected res=%+v findings=%+v", res, findings)
		}
		f := findings[0]
		if f.Severity != model.SeverityHigh || f.VerificationStatus != model.VerificationConfirmed {
			t.Fatalf("expected high/confirmed, got %s/%s", f.Severity, f.VerificationStatus)
		}
		if !strings.Contains(f.Evidence.Live, "igw-1") {
			t.Fatalf("expected IGW route drift cause in live evidence, got %q", f.Evidence.Live)
		}
	})

	t.Run("missing layers skipped and unmatched workloads not-applicable", func(t *testing.T) {
		res, _ := NewTTDRIFT003().Evaluate(&EvalContext{Declared: makeBaseVPCSnapshot(model.LayerDeclared)})
		if res.Status != model.CheckSkipped {
			t.Fatalf("expected skipped, got %+v", res)
		}
		declared := makeBaseVPCSnapshot(model.LayerDeclared)
		declared.Workloads["i-1"] = &model.Workload{LogicalKey: "i-1", CloudID: "i-1", Kind: "ec2", VPCKey: "vpc-1", SubnetKeys: []string{"sub-priv"}, OriginLayer: model.LayerDeclared}
		res, _ = NewTTDRIFT003().Evaluate(&EvalContext{Declared: declared, Live: makeBaseVPCSnapshot(model.LayerLive)})
		if res.Status != model.CheckNotApplicable {
			t.Fatalf("expected not-applicable, got %+v", res)
		}
	})

	t.Run("unapplied exposure fix emits TT-DRIFT-001 only while ClickOps drift emits TT-DRIFT-003 only", func(t *testing.T) {
		makeCtx := func(statePublic bool) *EvalContext {
			declared := makeBaseVPCSnapshot(model.LayerDeclared)
			state := makeBaseVPCSnapshot(model.LayerState)
			live := makeBaseVPCSnapshot(model.LayerLive)

			declared.Workloads["db-1"] = &model.Workload{
				LogicalKey:         "db-1",
				CloudID:            "db-1",
				TerraformAddress:   "aws_db_instance.main",
				Kind:               "rds",
				VPCKey:             "vpc-1",
				SubnetKeys:         []string{"sub-pub"},
				PubliclyAccessible: false,
				OriginLayer:        model.LayerDeclared,
			}
			state.Workloads["db-1"] = &model.Workload{
				LogicalKey:         "db-1",
				CloudID:            "db-1",
				TerraformAddress:   "aws_db_instance.main",
				Kind:               "rds",
				VPCKey:             "vpc-1",
				SubnetKeys:         []string{"sub-pub"},
				PubliclyAccessible: statePublic,
				OriginLayer:        model.LayerState,
			}
			live.Workloads["db-1"] = &model.Workload{
				LogicalKey:         "db-1",
				CloudID:            "db-1",
				Kind:               "rds",
				VPCKey:             "vpc-1",
				SubnetKeys:         []string{"sub-pub"},
				PubliclyAccessible: true,
				OriginLayer:        model.LayerLive,
			}
			return &EvalContext{
				Declared:         declared,
				State:            state,
				Live:             live,
				AddressByCloudID: map[string]string{"db-1": "aws_db_instance.main"},
			}
		}

		ctxUnapplied := makeCtx(true)
		_, f1 := NewTTDRIFT001().Evaluate(ctxUnapplied)
		_, f3 := NewTTDRIFT003().Evaluate(ctxUnapplied)
		if len(f1) != 1 {
			t.Fatalf("unapplied fix: expected 1 TT-DRIFT-001 finding, got %+v", f1)
		}
		if len(f3) != 0 {
			t.Fatalf("unapplied fix: expected 0 TT-DRIFT-003 findings, got %+v", f3)
		}

		ctxClickOps := makeCtx(false)
		_, f1 = NewTTDRIFT001().Evaluate(ctxClickOps)
		_, f3 = NewTTDRIFT003().Evaluate(ctxClickOps)
		if len(f1) != 0 {
			t.Fatalf("ClickOps drift: expected 0 TT-DRIFT-001 findings, got %+v", f1)
		}
		if len(f3) != 1 {
			t.Fatalf("ClickOps drift: expected 1 TT-DRIFT-003 finding, got %+v", f3)
		}
	})
}

func TestTTOBS001_LiveAndOfflineFlowLogGaps(t *testing.T) {
	t.Run("live VPC with REJECT-only flow log emits ONE MEDIUM Confirmed finding per VPC", func(t *testing.T) {
		live := makeBaseVPCSnapshot(model.LayerLive)
		live.VPCs["vpc-1"].TerraformAddress = "aws_vpc.main"
		live.Workloads["i-1"] = &model.Workload{
			LogicalKey: "i-1", CloudID: "i-1", TerraformAddress: "aws_instance.one",
			Kind: "ec2", VPCKey: "vpc-1", SubnetKeys: []string{"sub-priv"}, OriginLayer: model.LayerLive,
		}
		live.Workloads["i-2"] = &model.Workload{
			LogicalKey: "i-2", CloudID: "i-2", TerraformAddress: "aws_instance.two",
			Kind: "ec2", VPCKey: "vpc-1", SubnetKeys: []string{"sub-pub"}, OriginLayer: model.LayerLive,
		}
		live.FlowLogCoverages = []model.FlowLogCoverage{{
			ResourceID:   "vpc-1",
			ResourceType: "vpc",
			Active:       true,
			TrafficType:  "REJECT",
		}}

		res, findings := NewTTOBS001().Evaluate(&EvalContext{Live: live})
		if res.ID != "TT-OBS-001" || res.Status != model.CheckCompleted {
			t.Fatalf("unexpected check result: %+v", res)
		}
		if len(findings) != 1 {
			t.Fatalf("expected 1 finding per VPC, got %d: %+v", len(findings), findings)
		}
		f := findings[0]
		if f.Severity != model.SeverityMedium || f.VerificationStatus != model.VerificationConfirmed {
			t.Fatalf("expected medium/confirmed, got %s/%s", f.Severity, f.VerificationStatus)
		}
		if f.Resource.Type != "aws_vpc" || f.Resource.TerraformAddress != "aws_vpc.main" || f.Resource.CloudID != "vpc-1" {
			t.Fatalf("unexpected resource ref: %+v", f.Resource)
		}
		if !strings.Contains(f.Evidence.Live, "aws_instance.one") || !strings.Contains(f.Evidence.Live, "aws_instance.two") {
			t.Fatalf("expected both affected workloads in evidence, got %q", f.Evidence.Live)
		}
		if f.Supersedes == nil || f.RelatedFindings == nil {
			t.Fatalf("expected non-nil slices: %+v", f)
		}
	})

	t.Run("offline compare with inactive VPC flow log emits MEDIUM Confirmed", func(t *testing.T) {
		declared := makeBaseVPCSnapshot(model.LayerDeclared)
		declared.VPCs["vpc-1"].TerraformAddress = "aws_vpc.main"
		declared.Workloads["i-1"] = &model.Workload{
			LogicalKey: "i-1", CloudID: "i-1", TerraformAddress: "aws_instance.one",
			Kind: "ec2", VPCKey: "vpc-1", SubnetKeys: []string{"sub-priv"}, OriginLayer: model.LayerDeclared,
		}
		rt := &model.RuntimeEvidence{
			SchemaVersion: "v1",
			FlowLogCoverage: []model.FlowLogCoverage{{
				ResourceID:   "vpc-1",
				ResourceType: "vpc",
				Active:       false,
				TrafficType:  "ALL",
			}},
		}

		res, findings := NewTTOBS001().Evaluate(&EvalContext{Declared: declared, Runtime: rt})
		if res.Status != model.CheckCompleted || len(findings) != 1 {
			t.Fatalf("unexpected res=%+v findings=%+v", res, findings)
		}
		f := findings[0]
		if f.Severity != model.SeverityMedium || f.VerificationStatus != model.VerificationConfirmed {
			t.Fatalf("expected medium/confirmed, got %s/%s", f.Severity, f.VerificationStatus)
		}
		if f.Evidence.Runtime == "" {
			t.Fatalf("expected runtime evidence populated: %+v", f.Evidence)
		}
	})

	t.Run("active subnet-level ALL flow log covering workload produces no finding", func(t *testing.T) {
		live := makeBaseVPCSnapshot(model.LayerLive)
		live.Workloads["i-1"] = &model.Workload{
			LogicalKey: "i-1", CloudID: "i-1", Kind: "ec2",
			VPCKey: "vpc-1", SubnetKeys: []string{"sub-priv"}, OriginLayer: model.LayerLive,
		}
		live.FlowLogCoverages = []model.FlowLogCoverage{{
			ResourceID:   "sub-priv",
			ResourceType: "subnet",
			Active:       true,
			TrafficType:  "ALL",
		}}

		res, findings := NewTTOBS001().Evaluate(&EvalContext{Live: live})
		if res.Status != model.CheckCompleted || len(findings) != 0 {
			t.Fatalf("expected 0 findings with active subnet flow log, got res=%+v findings=%+v", res, findings)
		}
	})

	t.Run("empty VPC key falls back to aws_subnet resource ref", func(t *testing.T) {
		live := makeBaseVPCSnapshot(model.LayerLive)
		live.Subnets["sub-orphan"] = &model.Subnet{
			LogicalKey:       "sub-orphan",
			CloudID:          "sub-orphan",
			TerraformAddress: "aws_subnet.orphan",
			OriginLayer:      model.LayerLive,
		}
		live.Workloads["i-orphan"] = &model.Workload{
			LogicalKey: "i-orphan", CloudID: "i-orphan", Kind: "ec2",
			SubnetKeys: []string{"sub-orphan"}, OriginLayer: model.LayerLive,
		}

		res, findings := NewTTOBS001().Evaluate(&EvalContext{Live: live})
		if res.Status != model.CheckCompleted || len(findings) != 1 {
			t.Fatalf("unexpected res=%+v findings=%+v", res, findings)
		}
		if findings[0].Resource.Type != "aws_subnet" || findings[0].Resource.TerraformAddress != "aws_subnet.orphan" || findings[0].Resource.CloudID != "sub-orphan" {
			t.Fatalf("unexpected subnet fallback resource ref: %+v", findings[0].Resource)
		}
	})

	t.Run("static plan without live or runtime is skipped and empty workloads is not-applicable", func(t *testing.T) {
		res, _ := NewTTOBS001().Evaluate(&EvalContext{Declared: makeBaseVPCSnapshot(model.LayerDeclared)})
		if res.Status != model.CheckSkipped {
			t.Fatalf("expected skipped, got %+v", res)
		}
		res, _ = NewTTOBS001().Evaluate(&EvalContext{Live: makeBaseVPCSnapshot(model.LayerLive)})
		if res.Status != model.CheckNotApplicable {
			t.Fatalf("expected not-applicable, got %+v", res)
		}
	})
}

func TestAllRules_DeterministicOrder(t *testing.T) {
	all := AllRules()
	got := make([]string, 0, len(all))
	for _, r := range all {
		got = append(got, r.ID())
	}
	want := []string{
		"TT-DRIFT-001",
		"TT-DRIFT-002",
		"TT-DRIFT-003",
		"TT-NET-001",
		"TT-NET-002",
		"TT-NET-003",
		"TT-NET-004",
		"TT-OBS-001",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("AllRules() order mismatch:\ngot:  %v\nwant: %v", got, want)
	}
}

func TestV020_DriftPrefixListEKSECSAndPortPolicy(t *testing.T) {
	t.Run("ClickOps prefix list pointing to broad/public CIDR triggers TT-DRIFT-002", func(t *testing.T) {
		declared := makeBaseVPCSnapshot(model.LayerDeclared)
		live := makeBaseVPCSnapshot(model.LayerLive)

		declared.SecurityGroups["sg-app"] = &model.SecurityGroup{
			LogicalKey:       "sg-app",
			CloudID:          "sg-app",
			TerraformAddress: "aws_security_group.app",
			VPCKey:           "vpc-1",
			OriginLayer:      model.LayerDeclared,
		}
		live.ManagedPrefixLists["pl-open"] = &model.ManagedPrefixList{
			LogicalKey:    "pl-open",
			CloudID:       "pl-open123",
			Name:          "open-internet",
			AddressFamily: "IPv4",
			CIDRs:         []string{"0.0.0.0/0"},
			OriginLayer:   model.LayerLive,
		}
		live.ManagedPrefixLists["pl-priv"] = &model.ManagedPrefixList{
			LogicalKey:    "pl-priv",
			CloudID:       "pl-priv456",
			Name:          "narrow-private",
			AddressFamily: "IPv4",
			CIDRs:         []string{"10.0.1.0/24"},
			OriginLayer:   model.LayerLive,
		}
		live.SecurityGroups["sg-app"] = &model.SecurityGroup{
			LogicalKey:  "sg-app",
			CloudID:     "sg-app",
			VPCKey:      "vpc-1",
			OriginLayer: model.LayerLive,
			IngressRules: []model.IngressRule{
				{SGKey: "sg-app", Protocol: "tcp", FromPort: 8080, ToPort: 8080, TargetType: "prefix_list", CanonicalTarget: "pl-open123", OriginLayer: model.LayerLive},
				{SGKey: "sg-app", Protocol: "tcp", FromPort: 8080, ToPort: 8080, TargetType: "prefix_list", CanonicalTarget: "pl-priv456", OriginLayer: model.LayerLive},
			},
		}

		ctx := &EvalContext{
			Declared:         declared,
			Live:             live,
			AddressByCloudID: map[string]string{"sg-app": "aws_security_group.app"},
		}
		res, findings := NewTTDRIFT002().Evaluate(ctx)
		if res.Status != model.CheckCompleted || len(findings) != 1 {
			t.Fatalf("expected 1 TT-DRIFT-002 finding for broad prefix list only, got res=%+v findings=%+v", res, findings)
		}
		if findings[0].MatchRuleKey != "tcp:8080-8080:prefix_list:pl-open123" || !strings.Contains(findings[0].Evidence.Live, "0.0.0.0/0") {
			t.Fatalf("unexpected TT-DRIFT-002 prefix list finding: %+v", findings[0])
		}
	})

	t.Run("private-declared vs live-public EKS triggers TT-DRIFT-003 only and plan fix triggers TT-DRIFT-001 only", func(t *testing.T) {
		makeEKSCtx := func(statePublic bool) *EvalContext {
			declared := makeBaseVPCSnapshot(model.LayerDeclared)
			state := makeBaseVPCSnapshot(model.LayerState)
			live := makeBaseVPCSnapshot(model.LayerLive)

			declared.Workloads["prod-eks"] = &model.Workload{
				LogicalKey:           "prod-eks",
				CloudID:              "prod-eks",
				TerraformAddress:     "aws_eks_cluster.prod",
				Kind:                 "eks",
				VPCKey:               "vpc-1",
				SubnetKeys:           []string{"sub-priv"},
				Port:                 6443,
				ClusterName:          "prod-eks",
				EndpointPublicAccess: false,
				OriginLayer:          model.LayerDeclared,
			}
			state.Workloads["prod-eks"] = &model.Workload{
				LogicalKey:           "prod-eks",
				CloudID:              "prod-eks",
				TerraformAddress:     "aws_eks_cluster.prod",
				Kind:                 "eks",
				VPCKey:               "vpc-1",
				SubnetKeys:           []string{"sub-priv"},
				Port:                 6443,
				ClusterName:          "prod-eks",
				EndpointPublicAccess: statePublic,
				PublicAccessCIDRs:    []string{"0.0.0.0/0"},
				OriginLayer:          model.LayerState,
			}
			live.Workloads["eks:prod-eks"] = &model.Workload{
				LogicalKey:           "eks:prod-eks",
				CloudID:              "prod-eks",
				Kind:                 "eks",
				VPCKey:               "vpc-1",
				SubnetKeys:           []string{"sub-priv"},
				Port:                 6443,
				ClusterName:          "prod-eks",
				EndpointPublicAccess: true,
				PublicAccessCIDRs:    []string{"0.0.0.0/0"},
				OriginLayer:          model.LayerLive,
			}
			return &EvalContext{
				Declared:         declared,
				State:            state,
				Live:             live,
				AddressByCloudID: map[string]string{"prod-eks": "aws_eks_cluster.prod"},
			}
		}

		// ClickOps drift: declared=false, state=false, live=true -> TT-DRIFT-003 only.
		ctxDrift := makeEKSCtx(false)
		_, f1 := NewTTDRIFT001().Evaluate(ctxDrift)
		res3, f3 := NewTTDRIFT003().Evaluate(ctxDrift)
		if len(f1) != 0 {
			t.Fatalf("expected 0 TT-DRIFT-001 findings for ClickOps EKS drift, got %+v", f1)
		}
		if res3.Status != model.CheckCompleted || len(f3) != 1 {
			t.Fatalf("expected 1 TT-DRIFT-003 finding for EKS drift, got res=%+v findings=%+v", res3, f3)
		}
		if f3[0].Resource.Type != "aws_eks_cluster" || !strings.Contains(f3[0].Evidence.Live, "endpoint_public_access changed from false to true") {
			t.Fatalf("unexpected EKS TT-DRIFT-003 finding: %+v", f3[0])
		}

		// Unapplied fix: declared=false, state=true, live=true -> TT-DRIFT-001 only.
		ctxFix := makeEKSCtx(true)
		res1, f1 := NewTTDRIFT001().Evaluate(ctxFix)
		_, f3 = NewTTDRIFT003().Evaluate(ctxFix)
		if res1.Status != model.CheckCompleted || len(f1) != 1 {
			t.Fatalf("expected 1 TT-DRIFT-001 finding for unapplied EKS fix, got res=%+v findings=%+v", res1, f1)
		}
		if f1[0].Resource.Type != "aws_eks_cluster" || !strings.Contains(f1[0].Evidence.Declared, "endpoint_public_access=false") {
			t.Fatalf("unexpected EKS TT-DRIFT-001 finding: %+v", f1[0])
		}
		if len(f3) != 0 {
			t.Fatalf("expected 0 TT-DRIFT-003 findings for unapplied EKS fix, got %+v", f3)
		}
	})

	t.Run("custom PortPolicy controls TT-DRIFT-001 and TT-DRIFT-002 sensitivity", func(t *testing.T) {
		policy, err := model.NewPortPolicy("merge", []int{9092}, nil, []int{22})
		if err != nil {
			t.Fatalf("NewPortPolicy error: %v", err)
		}
		declared := makeBaseVPCSnapshot(model.LayerDeclared)
		live := makeBaseVPCSnapshot(model.LayerLive)

		declared.SecurityGroups["sg-kafka"] = &model.SecurityGroup{
			LogicalKey:       "sg-kafka",
			CloudID:          "sg-kafka",
			TerraformAddress: "aws_security_group.kafka",
			VPCKey:           "vpc-1",
			OriginLayer:      model.LayerDeclared,
		}
		live.SecurityGroups["sg-kafka"] = &model.SecurityGroup{
			LogicalKey:  "sg-kafka",
			CloudID:     "sg-kafka",
			VPCKey:      "vpc-1",
			OriginLayer: model.LayerLive,
			IngressRules: []model.IngressRule{
				{SGKey: "sg-kafka", Protocol: "tcp", FromPort: 9092, ToPort: 9092, TargetType: "cidr_v4", CanonicalTarget: "0.0.0.0/0", OriginLayer: model.LayerLive},
				{SGKey: "sg-kafka", Protocol: "tcp", FromPort: 22, ToPort: 22, TargetType: "cidr_v4", CanonicalTarget: "0.0.0.0/0", OriginLayer: model.LayerLive},
			},
		}

		ctx := &EvalContext{
			Declared:         declared,
			Live:             live,
			AddressByCloudID: map[string]string{"sg-kafka": "aws_security_group.kafka"},
			PortPolicy:       &policy,
		}
		_, f1 := NewTTDRIFT001().Evaluate(ctx)
		if len(f1) != 1 || f1[0].MatchPort != 9092 || f1[0].Severity != model.SeverityCritical {
			t.Fatalf("expected 1 CRITICAL TT-DRIFT-001 finding for custom Tier1 port 9092 only, got %+v", f1)
		}
	})
}
