package engine

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/alexno10/TerraTrack/internal/graph"
	"github.com/alexno10/TerraTrack/internal/ingest/tfplan"
	"github.com/alexno10/TerraTrack/internal/model"
	"github.com/alexno10/TerraTrack/internal/rules"
)

// Run orchestrates alignment validation, layer merging, rule evaluation,
// fail-closed error propagation, deduplication, cross-linking, and exit-code resolution.
func Run(opts RunOptions) (*model.Report, int, error) {
	if err := ValidateAccountRegionAlignment(opts); err != nil {
		return nil, model.ExitInvalidInput, err
	}

	portPolicy := model.DefaultPortPolicy()
	if opts.Config != nil {
		var err error
		portPolicy, err = opts.Config.PortPolicy()
		if err != nil {
			return nil, model.ExitInvalidInput, err
		}
	}

	required := RequiredChecks(opts)
	evalCtx, inputs := buildEvalContext(opts, &portPolicy)
	hasOfflineFlowCoverage := opts.Runtime != nil && len(opts.Runtime.FlowLogCoverage) > 0
	failedActionsByRule := mapFailedActionsByRule(evalCtx.FailedCollectors, hasOfflineFlowCoverage)

	var checks []model.CheckResult
	var rawFindings []model.Finding

	for _, r := range rules.AllRules() {
		id := r.ID()
		if !required[id] {
			checks = append(checks, model.CheckResult{
				ID:      id,
				Status:  model.CheckSkipped,
				Message: "not required for active mode and inputs",
			})
			continue
		}

		if opts.RuntimeErr != nil && isRuntimeBlockedRule(id, opts.Live != nil) {
			checks = append(checks, model.CheckResult{
				ID:      id,
				Status:  model.CheckFailed,
				Message: fmt.Sprintf("runtime evidence error: %v", opts.RuntimeErr),
			})
			continue
		}

		if id == "TT-OBS-001" && evalCtx.FailedCollectors["ec2:DescribeFlowLogs"] != "" {
			checks = append(checks, model.CheckResult{
				ID:      id,
				Status:  model.CheckFailed,
				Message: formatCollectorFailureMessage(failedActionsByRule[id], evalCtx.FailedCollectors, "skipped to avoid false flow-log gap findings"),
			})
			continue
		}

		chk, ruleFindings := r.Evaluate(evalCtx)

		if actions := failedActionsByRule[id]; len(actions) > 0 {
			downgradeFindingsForCollectorFailures(id, ruleFindings, actions, evalCtx)
			chk.Status = model.CheckFailed
			chk.Message = formatCollectorFailureMessage(actions, evalCtx.FailedCollectors, chk.Message)
		}
		rawFindings = append(rawFindings, ruleFindings...)
		checks = append(checks, chk)
	}

	findings := deduplicateAndLink(rawFindings)

	if opts.Config != nil {
		for i := range findings {
			if sev, ok := opts.Config.OverrideSeverity(findings[i].ID); ok {
				findings[i].Severity = sev
			}
		}
	}

	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	nowUTC := nowFn().UTC()

	activeFindings := findings
	var suppressedFindings []model.SuppressedFinding
	var warnings []string
	if opts.Config != nil {
		activeFindings, suppressedFindings, warnings = opts.Config.ApplySuppressions(findings, nowUTC)
	}

	rep := &model.Report{
		SchemaVersion: "v1",
		Tool: model.ToolInfo{
			Name:    "terratrack",
			Version: opts.ToolVersion,
		},
		Timestamp:          nowUTC.Format(time.RFC3339),
		Mode:               string(opts.Mode),
		Inputs:             inputs,
		Checks:             checks,
		Findings:           activeFindings,
		SuppressedFindings: suppressedFindings,
		Warnings:           warnings,
	}
	rep.SortDeterministic()
	rep.Summary = tallySummary(rep.Checks, rep.Findings, len(rep.SuppressedFindings))

	hasFailedRequired := false
	for _, c := range rep.Checks {
		if required[c.ID] && c.Status == model.CheckFailed {
			hasFailedRequired = true
			break
		}
	}

	failOn := opts.FailOn
	if failOn == "" && opts.Config != nil {
		if cfgFailOn, ok := opts.Config.FailOnSeverity(); ok {
			failOn = cfgFailOn
		}
	}

	exitCode := model.ResolveExitCode(model.ExitInputs{
		HasFailedRequiredCheck: hasFailedRequired,
		Findings:               rep.Findings,
		FailOn:                 failOn,
	})
	return rep, exitCode, nil
}

func buildEvalContext(opts RunOptions, portPolicy *model.PortPolicy) (*rules.EvalContext, model.InputsMeta) {
	addrByCloudID := make(map[string]string)
	cloudIDByAddr := make(map[string]string)

	var declaredSnap *model.LayerSnapshot
	var changes []tfplan.ResourceChange
	if opts.Plan != nil {
		declaredSnap = opts.Plan.Declared
		changes = opts.Plan.Changes
		maps.Copy(addrByCloudID, opts.Plan.AddressByCloudID)
		maps.Copy(cloudIDByAddr, opts.Plan.CloudIDByAddress)
	}

	var stateSnap *model.LayerSnapshot
	stateSource := ""
	if opts.State != nil {
		stateSnap = opts.State.Snapshot
		stateSource = "file"
		maps.Copy(addrByCloudID, opts.State.AddressByCloudID)
		maps.Copy(cloudIDByAddr, opts.State.CloudIDByAddress)
	} else if opts.Plan != nil && opts.Plan.PriorState != nil {
		stateSnap = opts.Plan.PriorState
		stateSource = "plan_prior_state"
	}

	var liveSnap *model.LayerSnapshot
	failedCollectors := make(map[string]string)
	liveMeta := model.LiveAWSMeta{Enabled: opts.Live != nil}
	if opts.Live != nil {
		liveSnap = opts.Live.Snapshot
		liveMeta.Region = opts.Live.Region
		liveMeta.AccountID = opts.Live.AccountID
		for _, ce := range opts.Live.Errors {
			action := strings.TrimSpace(ce.Action)
			if action == "" {
				action = "unknown"
			}
			errMsg := ce.Error()
			if ce.Err != nil {
				errMsg = ce.Err.Error()
			}
			if existing, ok := failedCollectors[action]; ok {
				if errMsg != "" && !strings.Contains(existing, errMsg) {
					failedCollectors[action] = existing + "; " + errMsg
				}
				continue
			}
			failedCollectors[action] = errMsg
		}
	}

	topologies := make(map[model.Layer]*graph.Topology)
	for _, snap := range []*model.LayerSnapshot{declaredSnap, stateSnap, liveSnap} {
		if snap != nil {
			topologies[snap.Layer] = graph.NewTopology(snap)
		}
	}

	runtimeSource := strings.TrimSpace(opts.RuntimeSource)
	runtimeEnabled := opts.Runtime != nil || opts.RuntimeErr != nil || runtimeSource != ""
	runtimeMeta := model.RuntimeMeta{
		Enabled: runtimeEnabled,
		Source:  runtimeSource,
	}
	if opts.Runtime != nil {
		if runtimeMeta.Source == "" {
			runtimeMeta.Source = strings.TrimSpace(opts.Runtime.Source)
		}
		if dur := opts.Runtime.Window.End.Sub(opts.Runtime.Window.Start); dur > 0 {
			runtimeMeta.WindowHours = int(dur / time.Hour)
		}
	}

	configPath := strings.TrimSpace(opts.ConfigPath)
	if configPath == "" && opts.Config != nil {
		configPath = strings.TrimSpace(opts.Config.SourcePath)
	}

	inputs := model.InputsMeta{
		Plan:            opts.PlanPath,
		State:           opts.StatePath,
		StateSource:     stateSource,
		Config:          configPath,
		LiveAWS:         liveMeta,
		RuntimeEvidence: runtimeMeta,
	}

	ctx := &rules.EvalContext{
		Mode:             string(opts.Mode),
		Declared:         declaredSnap,
		State:            stateSnap,
		Live:             liveSnap,
		Runtime:          opts.Runtime,
		Changes:          changes,
		Topologies:       topologies,
		AddressByCloudID: addrByCloudID,
		CloudIDByAddress: cloudIDByAddr,
		RuntimeMinWindow: opts.RuntimeMinWindow,
		FailedCollectors: failedCollectors,
		PortPolicy:       portPolicy,
	}
	return ctx, inputs
}

func mapFailedActionsByRule(failedCollectors map[string]string, hasOfflineFlowCoverage bool) map[string][]string {
	out := make(map[string][]string)
	for _, action := range slices.Sorted(maps.Keys(failedCollectors)) {
		for _, ruleID := range affectedRulesForCollectorAction(action, hasOfflineFlowCoverage) {
			if !slices.Contains(out[ruleID], action) {
				out[ruleID] = append(out[ruleID], action)
			}
		}
	}
	for ruleID := range out {
		slices.Sort(out[ruleID])
	}
	return out
}

func formatCollectorFailureMessage(actions []string, failedCollectors map[string]string, existing string) string {
	parts := make([]string, 0, len(actions))
	for _, action := range actions {
		if msg := strings.TrimSpace(failedCollectors[action]); msg != "" {
			parts = append(parts, fmt.Sprintf("%s (%s)", action, msg))
		} else {
			parts = append(parts, action)
		}
	}
	prefix := "collector failure: " + strings.Join(parts, "; ")
	if trimmed := strings.TrimSpace(existing); trimmed != "" {
		return prefix + " | " + trimmed
	}
	return prefix
}

func downgradeFindingsForCollectorFailures(ruleID string, findings []model.Finding, failedActions []string, evalCtx *rules.EvalContext) {
	if len(findings) == 0 || len(failedActions) == 0 {
		return
	}
	hasRuntime := evalCtx != nil && evalCtx.Runtime != nil
	useRuntimeField := ruleID == "TT-NET-003" || ruleID == "TT-NET-004"

	for i := range findings {
		deps := dependentCollectorActions(ruleID, findings[i], failedActions, hasRuntime)
		if len(deps) == 0 {
			continue
		}
		findings[i].VerificationStatus = model.VerificationNotVerified
		note := fmt.Sprintf("not verified: missing or degraded collector data (%s)", strings.Join(deps, ", "))
		if useRuntimeField {
			findings[i].Evidence.Runtime = appendEvidenceNote(findings[i].Evidence.Runtime, note)
		} else {
			findings[i].Evidence.Live = appendEvidenceNote(findings[i].Evidence.Live, note)
		}
	}
}

func dependentCollectorActions(ruleID string, f model.Finding, failedActions []string, hasRuntime bool) []string {
	var deps []string
	resType := strings.TrimSpace(f.Resource.Type)
	for _, action := range failedActions {
		if collectorActionAffectsFinding(ruleID, resType, action, hasRuntime) {
			deps = append(deps, action)
		}
	}
	return deps
}

func collectorActionAffectsFinding(ruleID, resType, action string, hasRuntime bool) bool {
	if ruleID == "TT-NET-002" || ruleID == "TT-NET-004" || ruleID == "TT-OBS-001" {
		return true
	}

	switch action {
	case "ec2:DescribeVpcs",
		"ec2:DescribeSubnets",
		"ec2:DescribeRouteTables",
		"ec2:DescribeInternetGateways",
		"ec2:DescribeSecurityGroups",
		"ec2:DescribeSecurityGroupRules",
		"sts:GetCallerIdentity":
		return true
	case "ec2:DescribeNetworkAcls":
		return ruleID != "TT-DRIFT-002" && resType != "aws_eks_cluster"
	case "ec2:DescribeManagedPrefixLists", "ec2:GetManagedPrefixListEntries":
		return resType != "aws_eks_cluster"
	case "elasticloadbalancing:DescribeLoadBalancers",
		"elasticloadbalancing:DescribeListeners",
		"elasticloadbalancing:DescribeRules",
		"elasticloadbalancing:DescribeTargetGroups",
		"elasticloadbalancing:DescribeTargetHealth":
		return resType == "aws_instance" || resType == "aws_ecs_service"
	case "ecs:ListClusters", "ecs:ListServices", "ecs:DescribeServices", "ecs:ListTasks", "ecs:DescribeTasks":
		return resType == "aws_ecs_service"
	case "eks:ListClusters", "eks:DescribeCluster":
		return resType == "aws_eks_cluster"
	case "ec2:DescribeFlowLogs":
		return ruleID == "TT-NET-003"
	case "rds:DescribeDBInstances", "rds:DescribeDBSubnetGroups":
		switch ruleID {
		case "TT-DRIFT-001":
			// Live SG severity in TT-DRIFT-001 escalates when attached to a live public RDS instance.
			return resType == "aws_db_instance" || resType == "aws_security_group"
		case "TT-DRIFT-002":
			return hasRuntime
		default:
			return resType == "aws_db_instance"
		}
	case "ec2:DescribeInstances":
		if ruleID == "TT-DRIFT-002" {
			return hasRuntime
		}
		return resType == "aws_instance"
	case "ec2:DescribeAddresses":
		return resType == "aws_instance"
	case "ec2:DescribeNetworkInterfaces":
		switch ruleID {
		case "TT-NET-003":
			return true
		case "TT-DRIFT-002":
			return hasRuntime
		default:
			// EC2 static exposure comes from DescribeInstances; RDS and ECS ENI resolution depend on DescribeNetworkInterfaces.
			return resType == "aws_db_instance" || resType == "aws_ecs_service"
		}
	default:
		return true
	}
}

func appendEvidenceNote(existing, note string) string {
	existing = strings.TrimSpace(existing)
	if existing == "" {
		return note
	}
	if strings.Contains(existing, note) {
		return existing
	}
	return existing + "; " + note
}

func isRuntimeBlockedRule(ruleID string, hasLive bool) bool {
	switch ruleID {
	case "TT-NET-003", "TT-NET-004":
		return true
	case "TT-OBS-001":
		return !hasLive
	default:
		return false
	}
}

type netExposureKey struct {
	workloadKey string
	protocol    string
	port        int
}

func findingExposureKey(f model.Finding) (netExposureKey, bool) {
	wKey := strings.TrimSpace(f.MatchWorkloadKey)
	if wKey == "" {
		return netExposureKey{}, false
	}
	return netExposureKey{
		workloadKey: wKey,
		protocol:    model.NormalizeProtocol(f.MatchProtocol),
		port:        f.MatchPort,
	}, true
}

func deduplicateAndLink(raw []model.Finding) []model.Finding {
	confirmed003 := make(map[netExposureKey][]int)
	for i := range raw {
		if raw[i].ID == "TT-NET-003" && raw[i].VerificationStatus == model.VerificationConfirmed {
			if key, ok := findingExposureKey(raw[i]); ok {
				confirmed003[key] = append(confirmed003[key], i)
			}
		}
	}

	suppressed := make([]bool, len(raw))
	for i := range raw {
		if raw[i].ID != "TT-NET-001" {
			continue
		}
		key, ok := findingExposureKey(raw[i])
		if !ok {
			continue
		}
		targets, exists := confirmed003[key]
		if !exists {
			continue
		}
		suppressed[i] = true
		for _, idx := range targets {
			if !slices.Contains(raw[idx].Supersedes, "TT-NET-001") {
				raw[idx].Supersedes = append(raw[idx].Supersedes, "TT-NET-001")
			}
		}
	}

	out := make([]model.Finding, 0, len(raw))
	for i := range raw {
		if !suppressed[i] {
			out = append(out, raw[i])
		}
	}

	for i := range out {
		for j := i + 1; j < len(out); j++ {
			if !findingsRelated(out[i], out[j]) {
				continue
			}
			if out[i].ID != out[j].ID {
				if !slices.Contains(out[i].RelatedFindings, out[j].ID) {
					out[i].RelatedFindings = append(out[i].RelatedFindings, out[j].ID)
				}
				if !slices.Contains(out[j].RelatedFindings, out[i].ID) {
					out[j].RelatedFindings = append(out[j].RelatedFindings, out[i].ID)
				}
			}
		}
	}

	return out
}

func shareNonEmpty(a, b string) bool {
	a = strings.TrimSpace(a)
	b = strings.TrimSpace(b)
	return a != "" && a == b
}

func findingsRelated(a, b model.Finding) bool {
	aDrift := strings.HasPrefix(a.ID, "TT-DRIFT-")
	bDrift := strings.HasPrefix(b.ID, "TT-DRIFT-")
	aNet := strings.HasPrefix(a.ID, "TT-NET-")
	bNet := strings.HasPrefix(b.ID, "TT-NET-")
	if !((aDrift && bNet) || (aNet && bDrift)) {
		return false
	}
	return shareNonEmpty(a.MatchResourceKey, b.MatchResourceKey) ||
		shareNonEmpty(a.MatchWorkloadKey, b.MatchWorkloadKey) ||
		shareNonEmpty(a.MatchSGKey, b.MatchSGKey)
}

func tallySummary(checks []model.CheckResult, findings []model.Finding, suppressedTotal int) model.Summary {
	s := model.Summary{
		FindingsTotal:   len(findings),
		SuppressedTotal: suppressedTotal,
	}
	for _, f := range findings {
		switch f.Severity {
		case model.SeverityCritical:
			s.BySeverity.Critical++
		case model.SeverityHigh:
			s.BySeverity.High++
		case model.SeverityMedium:
			s.BySeverity.Medium++
		case model.SeverityLow:
			s.BySeverity.Low++
		case model.SeverityInfo:
			s.BySeverity.Info++
		}
		switch f.VerificationStatus {
		case model.VerificationConfirmed:
			s.ByVerification.Confirmed++
		case model.VerificationInferred:
			s.ByVerification.Inferred++
		case model.VerificationNotVerified:
			s.ByVerification.NotVerified++
		}
	}
	for _, c := range checks {
		switch c.Status {
		case model.CheckCompleted:
			s.Checks.Completed++
		case model.CheckSkipped:
			s.Checks.Skipped++
		case model.CheckFailed:
			s.Checks.Failed++
		case model.CheckNotApplicable:
			s.Checks.NotApplicable++
		}
	}
	return s
}
