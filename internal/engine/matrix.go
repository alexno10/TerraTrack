package engine

import (
	"fmt"
	"strings"
	"time"

	"github.com/alexno10/TerraTrack/internal/config"
	"github.com/alexno10/TerraTrack/internal/ingest/aws"
	"github.com/alexno10/TerraTrack/internal/ingest/tfplan"
	"github.com/alexno10/TerraTrack/internal/ingest/tfstate"
	"github.com/alexno10/TerraTrack/internal/model"
)

// CommandMode identifies the TerraTrack CLI command executing the engine.
type CommandMode string

const (
	ModeScan    CommandMode = "scan"
	ModeCompare CommandMode = "compare"
	ModeAnalyze CommandMode = "analyze"
)

// AlignmentError reports an AWS account or region mismatch between Terraform inputs and live AWS.
type AlignmentError struct {
	ExpectedAccount string
	ActualAccount   string
	ExpectedRegion  string
	ActualRegion    string
}

func (e *AlignmentError) Error() string {
	var parts []string
	if e.ExpectedAccount != "" || e.ActualAccount != "" {
		parts = append(parts, fmt.Sprintf("account mismatch (terraform=%q, live=%q)", e.ExpectedAccount, e.ActualAccount))
	}
	if e.ExpectedRegion != "" || e.ActualRegion != "" {
		parts = append(parts, fmt.Sprintf("region mismatch (terraform=%q, live=%q)", e.ExpectedRegion, e.ActualRegion))
	}
	if len(parts) == 0 {
		return "terraform and live AWS account/region alignment mismatch"
	}
	return "account/region alignment guard failed: " + strings.Join(parts, "; ")
}

// RunOptions supplies all loaded layer inputs and execution parameters for an assurance run.
type RunOptions struct {
	Mode             CommandMode
	PlanPath         string
	StatePath        string
	ConfigPath       string
	Config           *config.Config
	Plan             *tfplan.PlanBundle
	State            *tfstate.StateBundle
	Live             *aws.CollectResult
	Runtime          *model.RuntimeEvidence
	RuntimeErr       error
	RuntimeSource    string
	RuntimeMinWindow time.Duration
	FailOn           model.Severity
	ToolVersion      string
	Now              func() time.Time
}

var allRuleIDs = []string{
	"TT-DRIFT-001",
	"TT-DRIFT-002",
	"TT-DRIFT-003",
	"TT-NET-001",
	"TT-NET-002",
	"TT-NET-003",
	"TT-NET-004",
	"TT-OBS-001",
}

// RequiredChecks returns the Spec §6.3 required/skipped rule matrix for opts.
// Runtime checks remain required when RuntimeErr is non-nil so the engine fails closed (exit 4).
func RequiredChecks(opts RunOptions) map[string]bool {
	req := make(map[string]bool, len(allRuleIDs))
	for _, id := range allRuleIDs {
		req[id] = false
	}

	hasLive := opts.Live != nil
	hasRuntime := opts.Runtime != nil || opts.RuntimeErr != nil || strings.TrimSpace(opts.RuntimeSource) != ""
	hasPlan := opts.Plan != nil
	hasState := opts.State != nil || (opts.Plan != nil && opts.Plan.PriorState != nil)

	switch opts.Mode {
	case ModeScan:
		req["TT-NET-001"] = true
		req["TT-NET-002"] = true
	case ModeCompare:
		req["TT-NET-001"] = true
		req["TT-NET-002"] = true
		req["TT-DRIFT-001"] = true
		if hasLive {
			req["TT-DRIFT-002"] = true
			req["TT-DRIFT-003"] = true
			req["TT-OBS-001"] = true
		}
		if hasRuntime {
			req["TT-NET-003"] = true
			req["TT-NET-004"] = true
			req["TT-OBS-001"] = true
		}
	case ModeAnalyze:
		req["TT-NET-001"] = true
		req["TT-NET-002"] = true
		req["TT-OBS-001"] = true
		if hasRuntime {
			req["TT-NET-003"] = true
			req["TT-NET-004"] = true
		}
		if hasPlan {
			req["TT-DRIFT-001"] = true
			req["TT-DRIFT-002"] = true
			req["TT-DRIFT-003"] = true
		} else if hasState {
			req["TT-DRIFT-002"] = true
		}
	}

	return req
}

// ValidateAccountRegionAlignment checks non-empty account IDs and regions from State (preferred)
// and Plan against live AWS identity and region metadata.
func ValidateAccountRegionAlignment(opts RunOptions) error {
	if opts.Live == nil || (opts.Plan == nil && opts.State == nil) {
		return nil
	}

	liveAccount := strings.TrimSpace(opts.Live.AccountID)
	liveRegion := strings.TrimSpace(opts.Live.Region)

	var stateAccount, stateRegion, planAccount, planRegion string
	if opts.State != nil {
		stateAccount = strings.TrimSpace(opts.State.AccountID)
		stateRegion = strings.TrimSpace(opts.State.Region)
	}
	if opts.Plan != nil {
		planAccount = strings.TrimSpace(opts.Plan.AccountID)
		planRegion = strings.TrimSpace(opts.Plan.Region)
	}

	var alignErr AlignmentError
	mismatch := false

	if liveAccount != "" {
		if stateAccount != "" && stateAccount != liveAccount {
			alignErr.ExpectedAccount = stateAccount
			alignErr.ActualAccount = liveAccount
			mismatch = true
		} else if planAccount != "" && planAccount != liveAccount {
			alignErr.ExpectedAccount = planAccount
			alignErr.ActualAccount = liveAccount
			mismatch = true
		}
	}

	if liveRegion != "" {
		if stateRegion != "" && !strings.EqualFold(stateRegion, liveRegion) {
			alignErr.ExpectedRegion = stateRegion
			alignErr.ActualRegion = liveRegion
			mismatch = true
		} else if planRegion != "" && !strings.EqualFold(planRegion, liveRegion) {
			alignErr.ExpectedRegion = planRegion
			alignErr.ActualRegion = liveRegion
			mismatch = true
		}
	}

	if mismatch {
		return &alignErr
	}
	return nil
}

func affectedRulesForCollectorAction(action string, hasOfflineFlowCoverage bool) []string {
	switch strings.TrimSpace(action) {
	case "ec2:DescribeFlowLogs":
		if hasOfflineFlowCoverage {
			return []string{"TT-OBS-001"}
		}
		return []string{"TT-OBS-001", "TT-NET-003", "TT-NET-004"}
	case "ec2:DescribeSecurityGroups", "ec2:DescribeSecurityGroupRules":
		return []string{"TT-NET-001", "TT-NET-002", "TT-NET-003", "TT-NET-004", "TT-DRIFT-001", "TT-DRIFT-002"}
	case "ec2:DescribeNetworkAcls", "ec2:DescribeManagedPrefixLists", "ec2:GetManagedPrefixListEntries":
		return []string{"TT-NET-001", "TT-NET-002", "TT-NET-003", "TT-NET-004", "TT-DRIFT-002"}
	case "elasticloadbalancing:DescribeLoadBalancers",
		"elasticloadbalancing:DescribeListeners",
		"elasticloadbalancing:DescribeRules",
		"elasticloadbalancing:DescribeTargetGroups",
		"elasticloadbalancing:DescribeTargetHealth":
		return []string{"TT-NET-001", "TT-NET-002", "TT-NET-003", "TT-DRIFT-003"}
	case "ecs:ListClusters", "ecs:ListServices", "ecs:DescribeServices", "ecs:ListTasks", "ecs:DescribeTasks":
		return []string{"TT-NET-001", "TT-NET-002", "TT-NET-003", "TT-NET-004", "TT-DRIFT-003", "TT-OBS-001"}
	case "eks:ListClusters", "eks:DescribeCluster":
		return []string{"TT-NET-001", "TT-DRIFT-001", "TT-DRIFT-003"}
	case "ec2:DescribeVpcs", "ec2:DescribeSubnets", "ec2:DescribeRouteTables", "ec2:DescribeInternetGateways":
		return []string{"TT-NET-001", "TT-NET-002", "TT-NET-003", "TT-NET-004", "TT-DRIFT-001", "TT-DRIFT-003", "TT-OBS-001"}
	case "ec2:DescribeInstances", "ec2:DescribeAddresses", "ec2:DescribeNetworkInterfaces", "rds:DescribeDBInstances", "rds:DescribeDBSubnetGroups":
		return []string{"TT-NET-001", "TT-NET-002", "TT-NET-003", "TT-NET-004", "TT-DRIFT-001", "TT-DRIFT-002", "TT-DRIFT-003", "TT-OBS-001"}
	case "sts:GetCallerIdentity":
		return allRuleIDs
	default:
		// Fail closed on unrecognized collector actions so incomplete live data cannot pass cleanly.
		return allRuleIDs
	}
}
