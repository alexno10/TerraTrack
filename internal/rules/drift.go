package rules

import (
	"cmp"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"

	"github.com/alexno10/TerraTrack/internal/graph"
	"github.com/alexno10/TerraTrack/internal/ingest/tfplan"
	"github.com/alexno10/TerraTrack/internal/model"
)

func hasKey(set map[string]struct{}, key string) bool {
	_, ok := set[key]
	return ok
}

func sgRuleKeySet(sg *model.SecurityGroup) map[string]struct{} {
	set := make(map[string]struct{})
	if sg == nil {
		return set
	}
	for _, r := range sg.IngressRules {
		set[r.CanonicalKey()] = struct{}{}
	}
	return set
}

func classifyRuleRisk(rule model.IngressRule) (broad bool, sensitive bool, wildcard bool, tier model.PortTier) {
	broad = isBroadCIDRRule(rule)
	wildcard = isWildcardPortRule(rule)
	tier, _ = model.ClassifySensitivePort(rule.Protocol, rule.FromPort, rule.ToPort)
	sensitive = wildcard || tier != model.TierNone
	return broad, sensitive, wildcard, tier
}

func ruleMatchPort(rule model.IngressRule, wildcard bool) int {
	if !wildcard && rule.FromPort == rule.ToPort {
		return rule.FromPort
	}
	return 0
}

func resolvedSGResourceRef(ctx *EvalContext, refs ...*model.SecurityGroup) (model.ResourceRef, string) {
	var addr, cloudID, logical string
	for _, sg := range refs {
		if sg == nil {
			continue
		}
		if addr == "" {
			addr = resourceAddress(ctx, sg.TerraformAddress, sg.CloudID)
		}
		if cloudID == "" {
			cloudID = strings.TrimSpace(sg.CloudID)
		}
		if logical == "" {
			logical = strings.TrimSpace(sg.LogicalKey)
		}
	}
	if cloudID == "" && addr != "" && ctx != nil && ctx.CloudIDByAddress != nil {
		cloudID = strings.TrimSpace(ctx.CloudIDByAddress[addr])
	}
	key := addr
	if key == "" {
		key = cloudID
	}
	if key == "" {
		key = logical
	}
	return model.ResourceRef{
		TerraformAddress: addr,
		CloudID:          cloudID,
		Type:             "aws_security_group",
	}, key
}

func resolvedWorkloadResourceRef(ctx *EvalContext, refs ...*model.Workload) (model.ResourceRef, string) {
	var addr, cloudID, logical, kind string
	for _, w := range refs {
		if w == nil {
			continue
		}
		if addr == "" {
			addr = resourceAddress(ctx, w.TerraformAddress, w.CloudID)
		}
		if cloudID == "" {
			cloudID = strings.TrimSpace(w.CloudID)
		}
		if logical == "" {
			logical = strings.TrimSpace(w.LogicalKey)
		}
		if kind == "" {
			kind = w.Kind
		}
	}
	if cloudID == "" && addr != "" && ctx != nil && ctx.CloudIDByAddress != nil {
		cloudID = strings.TrimSpace(ctx.CloudIDByAddress[addr])
	}
	key := addr
	if key == "" {
		key = cloudID
	}
	if key == "" {
		key = logical
	}
	return model.ResourceRef{
		TerraformAddress: addr,
		CloudID:          cloudID,
		Type:             workloadResourceType(kind),
	}, key
}

func isDeleteOnlyChange(ch tfplan.ResourceChange) bool {
	return slices.Contains(ch.Actions, "delete") && !slices.Contains(ch.Actions, "create")
}

func stringAttr(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	s, _ := m[key].(string)
	return strings.TrimSpace(s)
}

func boolAttr(m map[string]any, key string) bool {
	if m == nil {
		return false
	}
	b, _ := m[key].(bool)
	return b
}

func stringSliceAttr(m map[string]any, key string) []string {
	if m == nil {
		return nil
	}
	switch v := m[key].(type) {
	case []string:
		return v
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			if s, ok := item.(string); ok {
				out = append(out, strings.TrimSpace(s))
			}
		}
		return out
	default:
		return nil
	}
}

func attrsShowPublicWorkload(resType string, attrs map[string]any) (bool, string) {
	if attrs == nil {
		return false, ""
	}
	if resType == "aws_db_instance" {
		if boolAttr(attrs, "publicly_accessible") {
			return true, "publicly_accessible=true"
		}
		return false, ""
	}
	var reasons []string
	if ip := stringAttr(attrs, "public_ip"); ip != "" {
		reasons = append(reasons, fmt.Sprintf("public_ip=%s", ip))
	}
	if boolAttr(attrs, "associate_public_ip_address") {
		reasons = append(reasons, "associate_public_ip_address=true")
	}
	for _, v6 := range stringSliceAttr(attrs, "ipv6_addresses") {
		if model.IsPublicIP(v6) {
			reasons = append(reasons, fmt.Sprintf("ipv6=%s", v6))
			break
		}
	}
	if len(reasons) > 0 {
		return true, strings.Join(reasons, ", ")
	}
	return false, ""
}

func workloadChangeRemovedPublic(ctx *EvalContext, refs ...*model.Workload) bool {
	if ctx == nil || len(ctx.Changes) == 0 {
		return false
	}
	ref, wKey := resolvedWorkloadResourceRef(ctx, refs...)
	for _, ch := range ctx.Changes {
		if ch.Type != "aws_db_instance" && ch.Type != "aws_instance" {
			continue
		}
		chAddr := strings.TrimSpace(ch.Address)
		chID := stringAttr(ch.Before, "id")
		matches := (ref.TerraformAddress != "" && chAddr == ref.TerraformAddress) ||
			(ref.CloudID != "" && chID == ref.CloudID) ||
			(wKey != "" && chAddr == wKey)
		if !matches {
			continue
		}
		beforePub, _ := attrsShowPublicWorkload(ch.Type, ch.Before)
		afterPub, _ := attrsShowPublicWorkload(ch.Type, ch.After)
		if beforePub && !afterPub {
			return true
		}
	}
	return false
}

func findActualWorkloadForChange(ctx *EvalContext, snap *model.LayerSnapshot, ch tfplan.ResourceChange) *model.Workload {
	if snap == nil {
		return nil
	}
	return findMatchingWorkload(ctx, snap, &model.Workload{
		TerraformAddress: ch.Address,
		CloudID:          stringAttr(ch.Before, "id"),
	})
}

func findActualSGForChange(ctx *EvalContext, snap *model.LayerSnapshot, ch tfplan.ResourceChange) *model.SecurityGroup {
	if snap == nil {
		return nil
	}
	return findMatchingSG(ctx, snap, &model.SecurityGroup{
		TerraformAddress: ch.Address,
		CloudID:          stringAttr(ch.Before, "id"),
	})
}

func formatPublicRoutes(exp graph.WorkloadExposure) string {
	var routeParts []string
	for _, ev := range exp.RouteEvidences {
		if ev.IsPublic {
			routeParts = append(routeParts, fmt.Sprintf("IGW %s via %s", ev.GatewayID, ev.DestinationCIDR))
		}
	}
	slices.Sort(routeParts)
	routeParts = slices.Compact(routeParts)
	return strings.Join(routeParts, "; ")
}

func workloadExposureLayerEvidence(ctx *EvalContext, snap *model.LayerSnapshot, ref *model.Workload) string {
	if snap == nil {
		return ""
	}
	w := findMatchingWorkload(ctx, snap, ref)
	if w == nil {
		return fmt.Sprintf("not present in %s snapshot", snap.Layer)
	}
	exp := topologyFor(ctx, snap).ResolveWorkloadExposure(*w)
	var parts []string
	if strings.EqualFold(w.Kind, "rds") {
		parts = append(parts, fmt.Sprintf("publicly_accessible=%t", w.PubliclyAccessible))
	} else if exp.HasPublicAddressing {
		parts = append(parts, fmt.Sprintf("public addressing (%s)", strings.Join(exp.PublicAddressingReasons, ", ")))
	} else {
		parts = append(parts, "no public addressing")
	}

	if exp.HasPublicSubnet {
		subList := strings.Join(exp.PublicSubnetKeys, ", ")
		if routeStr := formatPublicRoutes(exp); routeStr != "" {
			parts = append(parts, fmt.Sprintf("public subnet(s) [%s] (%s)", subList, routeStr))
		} else {
			parts = append(parts, fmt.Sprintf("public subnet(s) [%s]", subList))
		}
	} else {
		parts = append(parts, "private subnet(s) only")
	}
	return strings.Join(parts, ", ")
}

func buildWorkloadExposureEvidence(ctx *EvalContext, ref *model.Workload, liveSuffix string) model.EvidenceBundle {
	if ctx == nil {
		return model.EvidenceBundle{}
	}
	live := workloadExposureLayerEvidence(ctx, ctx.Live, ref)
	if live != "" && liveSuffix != "" {
		live += "; " + liveSuffix
	}
	return model.EvidenceBundle{
		Declared: workloadExposureLayerEvidence(ctx, ctx.Declared, ref),
		State:    workloadExposureLayerEvidence(ctx, ctx.State, ref),
		Live:     live,
	}
}

func isWorkloadPublicInSnapshot(w *model.Workload, exp graph.WorkloadExposure) bool {
	if w == nil {
		return false
	}
	if strings.EqualFold(w.Kind, "rds") {
		return w.PubliclyAccessible
	}
	return exp.HasPublicAddressing || exp.EffectivePublic
}

func isManagedSG(ctx *EvalContext, liveSG *model.SecurityGroup) bool {
	if ctx == nil || liveSG == nil {
		return false
	}
	if strings.TrimSpace(liveSG.TerraformAddress) != "" {
		return true
	}
	if ctx.AddressByCloudID != nil {
		if cid := strings.TrimSpace(liveSG.CloudID); cid != "" && strings.TrimSpace(ctx.AddressByCloudID[cid]) != "" {
			return true
		}
	}
	if findMatchingSG(ctx, ctx.Declared, liveSG) != nil {
		return true
	}
	return findMatchingSG(ctx, ctx.State, liveSG) != nil
}

func obsMatchesRuleSource(obs model.FlowObservation, rulePrefix netip.Prefix, hasPrefix bool) bool {
	if !hasPrefix {
		return false
	}
	if len(obs.ObservedSrcCIDRs) > 0 {
		for _, raw := range obs.ObservedSrcCIDRs {
			trimmed := strings.TrimSpace(raw)
			if p, err := netip.ParsePrefix(trimmed); err == nil {
				if prefixContains(rulePrefix, p) {
					return true
				}
				continue
			}
			if addr, err := netip.ParseAddr(trimmed); err == nil {
				if rulePrefix.Contains(addr.Unmap()) {
					return true
				}
			}
		}
		return false
	}
	return rulePrefix.Bits() == 0 && obs.SrcIsPublic
}

func shadowRuleRuntimeEvidence(ctx *EvalContext, attached []*model.Workload, rule model.IngressRule) (bool, string) {
	if ctx == nil || ctx.Runtime == nil || len(attached) == 0 {
		return false, ""
	}
	hasPrefix := false
	var rulePrefix netip.Prefix
	if rule.TargetType == "cidr_v4" || rule.TargetType == "cidr_v6" {
		if p, err := netip.ParsePrefix(strings.TrimSpace(rule.CanonicalTarget)); err == nil {
			rulePrefix = p.Masked()
			hasPrefix = true
		}
	}
	if !hasPrefix {
		return false, ""
	}

	ruleSpansEphemeral := rule.ToPort >= 32768 || model.NormalizeProtocol(rule.Protocol) == "all"
	var totalPackets, totalBytes int64
	srcCIDRSet := make(map[string]struct{})
	matchedPortSet := make(map[string]struct{})
	matched := false

	for _, w := range attached {
		for _, obs := range ctx.Runtime.Observations {
			if !obsMatchesWorkload(ctx, w, obs) {
				continue
			}
			if !strings.EqualFold(strings.TrimSpace(obs.Action), "ACCEPT") {
				continue
			}
			dir := strings.ToLower(strings.TrimSpace(obs.Direction))
			if dir == "egress" {
				continue
			}
			isUnknownDir := dir == "" || dir == "unknown"
			if isUnknownDir && ruleSpansEphemeral && obs.DstPort >= 32768 {
				if obs.TCPSynOnly == nil || !*obs.TCPSynOnly {
					continue
				}
			}
			if !rule.Covers(obs.Protocol, obs.DstPort) {
				continue
			}
			if !obsMatchesRuleSource(obs, rulePrefix, hasPrefix) {
				continue
			}
			matched = true
			totalPackets += obs.PacketCount
			totalBytes += obs.ByteCount
			matchedPortSet[fmt.Sprintf("%s/%d", model.NormalizeProtocol(obs.Protocol), obs.DstPort)] = struct{}{}
			for _, rawSrc := range obs.ObservedSrcCIDRs {
				if norm, err := model.NormalizeCIDR(rawSrc); err == nil {
					srcCIDRSet[norm] = struct{}{}
				} else if trimmed := strings.TrimSpace(rawSrc); trimmed != "" {
					srcCIDRSet[trimmed] = struct{}{}
				}
			}
		}
	}

	if !matched {
		return false, ""
	}
	srcCIDRs := slices.Sorted(maps.Keys(srcCIDRSet))
	srcSummary := "matching sources"
	if len(srcCIDRs) > 0 {
		srcSummary = fmt.Sprintf("sources [%s]", strings.Join(srcCIDRs, ", "))
	}
	portsSummary := strings.Join(slices.Sorted(maps.Keys(matchedPortSet)), ", ")
	msg := fmt.Sprintf("%d ACCEPT ingress packets (%d bytes) from %s on %s", totalPackets, totalBytes, srcSummary, portsSummary)
	if windowDur := ctx.Runtime.Window.End.Sub(ctx.Runtime.Window.Start); windowDur > 0 {
		msg += fmt.Sprintf(" over %s", formatDurationHuman(windowDur))
	}
	return true, msg
}

type ttDrift001 struct{}

func NewTTDRIFT001() Rule {
	return ttDrift001{}
}

func (ttDrift001) ID() string { return "TT-DRIFT-001" }

func (ttDrift001) Evaluate(ctx *EvalContext) (model.CheckResult, []model.Finding) {
	if ctx == nil || ctx.Declared == nil || (ctx.Live == nil && ctx.State == nil) {
		return model.CheckResult{
			ID:      "TT-DRIFT-001",
			Status:  model.CheckSkipped,
			Message: "declared plan and state or live snapshot required",
		}, nil
	}

	actual := ctx.Live
	actualIsLive := true
	if actual == nil {
		actual = ctx.State
		actualIsLive = false
	}

	verification := model.VerificationInferred
	actualLabel := "state"
	if actualIsLive {
		verification = model.VerificationConfirmed
		actualLabel = "live"
	}

	declTopo := topologyFor(ctx, ctx.Declared)
	actualTopo := topologyFor(ctx, actual)
	stateTopo := topologyFor(ctx, ctx.State)
	actualAttachments := buildSGAttachments(ctx, actual)

	sgAttachedToLivePublicRDS := func(actualSG *model.SecurityGroup) bool {
		if !actualIsLive || actualSG == nil {
			return false
		}
		for _, w := range actualAttachments.workloadsBySG[canonicalSGKey(ctx, actualSG)] {
			if strings.EqualFold(w.Kind, "rds") && actualTopo.ResolveWorkloadExposure(*w).EffectivePublic {
				return true
			}
		}
		return false
	}

	var findings []model.Finding
	compared := 0
	seenSGKeys := make(map[string]struct{})
	seenWorkloadKeys := make(map[string]struct{})

	emitSGRuleFix := func(declSG, actualSG *model.SecurityGroup, fallbackAddr, declEvidenceOverride string) {
		ref, sgKey := resolvedSGResourceRef(ctx, declSG, actualSG)
		if ref.TerraformAddress == "" && strings.TrimSpace(fallbackAddr) != "" {
			ref.TerraformAddress = strings.TrimSpace(fallbackAddr)
			sgKey = ref.TerraformAddress
		}
		if hasKey(seenSGKeys, sgKey) {
			return
		}
		seenSGKeys[sgKey] = struct{}{}
		compared++

		declRuleKeys := sgRuleKeySet(declSG)
		var stateSG *model.SecurityGroup
		var stateRuleKeys map[string]struct{}
		if actualIsLive && ctx.State != nil {
			stateSG = findMatchingSG(ctx, ctx.State, actualSG)
			stateRuleKeys = sgRuleKeySet(stateSG)
		}

		publicRDSAttached := sgAttachedToLivePublicRDS(actualSG)
		seenRules := make(map[string]struct{})
		for _, rule := range sortedIngressRules(actualSG.IngressRules) {
			ruleKey := rule.CanonicalKey()
			if hasKey(seenRules, ruleKey) || hasKey(declRuleKeys, ruleKey) {
				continue
			}
			// When State already matches Declared on this rule, the Live rule is ClickOps (TT-DRIFT-002), not an unapplied fix.
			if declSG != nil && actualIsLive && ctx.State != nil && stateSG != nil && !hasKey(stateRuleKeys, ruleKey) {
				continue
			}
			broad, sensitive, wildcard, tier := classifyRuleRisk(rule)
			if !broad || !sensitive {
				continue
			}
			seenRules[ruleKey] = struct{}{}

			severity := model.SeverityHigh
			if actualIsLive && (wildcard || tier == model.Tier1 || publicRDSAttached) {
				severity = model.SeverityCritical
			}

			lookupSG := actualSG
			if declSG != nil {
				lookupSG = declSG
			}
			ev := model.EvidenceBundle{
				Declared: sgRuleLayerEvidence(ctx, ctx.Declared, lookupSG, ruleKey, ""),
				State:    sgRuleLayerEvidence(ctx, ctx.State, lookupSG, ruleKey, ""),
				Live:     sgRuleLayerEvidence(ctx, ctx.Live, lookupSG, ruleKey, ""),
			}
			if declEvidenceOverride != "" {
				ev.Declared = declEvidenceOverride
			}
			note := fmt.Sprintf("unapplied security fix; rule still active in %s", actualLabel)
			if publicRDSAttached {
				note += "; attached to live public RDS"
			}
			if actualIsLive && ev.Live != "" {
				ev.Live += " (" + note + ")"
			} else if !actualIsLive && ev.State != "" {
				ev.State += " (" + note + ")"
			}

			findings = append(findings, model.Finding{
				ID:                 "TT-DRIFT-001",
				Title:              fmt.Sprintf("Unapplied security group ingress fix (%s)", ruleKey),
				Severity:           severity,
				VerificationStatus: verification,
				Supersedes:         []string{},
				RelatedFindings:    []string{},
				Resource:           ref,
				Evidence:           ev,
				Remediation:        fmt.Sprintf("Apply the Terraform plan to remove or restrict ingress rule %s on %s.", ruleKey, sgKey),
				MatchSGKey:         sgKey,
				MatchRuleKey:       ruleKey,
				MatchResourceKey:   sgKey,
				MatchProtocol:      model.NormalizeProtocol(rule.Protocol),
				MatchPort:          ruleMatchPort(rule, wildcard),
			})
		}
	}

	for _, k := range slices.Sorted(maps.Keys(ctx.Declared.SecurityGroups)) {
		declSG := ctx.Declared.SecurityGroups[k]
		if declSG == nil {
			continue
		}
		actualSG := findMatchingSG(ctx, actual, declSG)
		if actualSG == nil {
			continue
		}
		emitSGRuleFix(declSG, actualSG, "", "")
	}

	for _, ch := range ctx.Changes {
		if ch.Type != "aws_security_group" || !isDeleteOnlyChange(ch) {
			continue
		}
		actualSG := findActualSGForChange(ctx, actual, ch)
		if actualSG == nil || findMatchingSG(ctx, ctx.Declared, actualSG) != nil {
			continue
		}
		override := fmt.Sprintf("%s scheduled for deletion in plan", strings.TrimSpace(ch.Address))
		emitSGRuleFix(nil, actualSG, ch.Address, override)
	}

	for _, k := range slices.Sorted(maps.Keys(ctx.Declared.Workloads)) {
		declW := ctx.Declared.Workloads[k]
		if declW == nil {
			continue
		}
		actualW := findMatchingWorkload(ctx, actual, declW)
		if actualW == nil {
			continue
		}
		ref, wKey := resolvedWorkloadResourceRef(ctx, declW, actualW)
		if hasKey(seenWorkloadKeys, wKey) {
			continue
		}
		seenWorkloadKeys[wKey] = struct{}{}
		compared++

		declExp := declTopo.ResolveWorkloadExposure(*declW)
		actualExp := actualTopo.ResolveWorkloadExposure(*actualW)
		isRDS := strings.EqualFold(declW.Kind, "rds") || strings.EqualFold(actualW.Kind, "rds")

		var publicAttrFix, effectiveFix bool
		if isRDS {
			publicAttrFix = !declW.PubliclyAccessible && actualW.PubliclyAccessible
			effectiveFix = !declExp.EffectivePublic && actualExp.EffectivePublic
		} else {
			publicAttrFix = !declExp.HasPublicAddressing && actualExp.HasPublicAddressing
			effectiveFix = !declExp.EffectivePublic && actualExp.EffectivePublic
		}
		if !publicAttrFix && !effectiveFix {
			continue
		}

		// When State matches Declared (was already non-public), Live exposure is ClickOps drift (TT-DRIFT-003), not an unapplied fix.
		if actualIsLive && ctx.State != nil {
			if stateW := findMatchingWorkload(ctx, ctx.State, declW); stateW != nil {
				stateExp := stateTopo.ResolveWorkloadExposure(*stateW)
				stateHadAttr := (isRDS && stateW.PubliclyAccessible) || (!isRDS && stateExp.HasPublicAddressing)
				stateHadEff := stateExp.EffectivePublic
				changeWasFix := workloadChangeRemovedPublic(ctx, declW, actualW)
				if !changeWasFix && !(publicAttrFix && stateHadAttr) && !(effectiveFix && stateHadEff) {
					continue
				}
			}
		}

		severity := model.SeverityHigh
		if actualIsLive && isRDS && actualExp.EffectivePublic {
			severity = model.SeverityCritical
		}

		ev := buildWorkloadExposureEvidence(ctx, declW, "")
		note := fmt.Sprintf("unapplied public exposure fix; still public in %s", actualLabel)
		if actualIsLive && ev.Live != "" {
			ev.Live += "; " + note
		} else if !actualIsLive && ev.State != "" {
			ev.State += "; " + note
		}

		findings = append(findings, model.Finding{
			ID:                 "TT-DRIFT-001",
			Title:              fmt.Sprintf("Unapplied public access fix on %s", wKey),
			Severity:           severity,
			VerificationStatus: verification,
			Supersedes:         []string{},
			RelatedFindings:    []string{},
			Resource:           ref,
			Evidence:           ev,
			Remediation:        fmt.Sprintf("Apply the Terraform plan to remove public access from %s.", wKey),
			MatchWorkloadKey:   wKey,
			MatchResourceKey:   wKey,
		})
	}

	for _, ch := range ctx.Changes {
		if (ch.Type != "aws_db_instance" && ch.Type != "aws_instance") || !isDeleteOnlyChange(ch) {
			continue
		}
		beforePub, beforeReason := attrsShowPublicWorkload(ch.Type, ch.Before)
		if !beforePub {
			continue
		}
		actualW := findActualWorkloadForChange(ctx, actual, ch)
		if actualW == nil || findMatchingWorkload(ctx, ctx.Declared, actualW) != nil {
			continue
		}
		ref, wKey := resolvedWorkloadResourceRef(ctx, actualW)
		if ref.TerraformAddress == "" && strings.TrimSpace(ch.Address) != "" {
			ref.TerraformAddress = strings.TrimSpace(ch.Address)
			wKey = ref.TerraformAddress
		}
		if hasKey(seenWorkloadKeys, wKey) {
			continue
		}
		seenWorkloadKeys[wKey] = struct{}{}
		compared++

		actualExp := actualTopo.ResolveWorkloadExposure(*actualW)
		if !isWorkloadPublicInSnapshot(actualW, actualExp) {
			continue
		}

		severity := model.SeverityHigh
		if actualIsLive && strings.EqualFold(actualW.Kind, "rds") && actualExp.EffectivePublic {
			severity = model.SeverityCritical
		}

		ev := buildWorkloadExposureEvidence(ctx, actualW, "")
		ev.Declared = fmt.Sprintf("%s scheduled for deletion in plan (before: %s)", wKey, beforeReason)
		note := fmt.Sprintf("unapplied deletion fix; workload still publicly exposed in %s", actualLabel)
		if actualIsLive && ev.Live != "" {
			ev.Live += "; " + note
		} else if !actualIsLive && ev.State != "" {
			ev.State += "; " + note
		}

		findings = append(findings, model.Finding{
			ID:                 "TT-DRIFT-001",
			Title:              fmt.Sprintf("Unapplied deletion of publicly exposed workload %s", wKey),
			Severity:           severity,
			VerificationStatus: verification,
			Supersedes:         []string{},
			RelatedFindings:    []string{},
			Resource:           ref,
			Evidence:           ev,
			Remediation:        fmt.Sprintf("Apply the Terraform plan to decommission %s or revoke its public exposure immediately.", wKey),
			MatchWorkloadKey:   wKey,
			MatchResourceKey:   wKey,
		})
	}

	if compared == 0 {
		return model.CheckResult{
			ID:      "TT-DRIFT-001",
			Status:  model.CheckNotApplicable,
			Message: "no Terraform-managed security groups or workloads to compare",
		}, nil
	}

	slices.SortFunc(findings, func(a, b model.Finding) int {
		if c := cmp.Compare(a.MatchResourceKey, b.MatchResourceKey); c != 0 {
			return c
		}
		if c := cmp.Compare(a.MatchRuleKey, b.MatchRuleKey); c != 0 {
			return c
		}
		return cmp.Compare(a.Title, b.Title)
	})

	return model.CheckResult{
		ID:      "TT-DRIFT-001",
		Status:  model.CheckCompleted,
		Message: fmt.Sprintf("compared %d managed resource(s), found %d unapplied security fix(es)", compared, len(findings)),
	}, findings
}

type ttDrift002 struct{}

func NewTTDRIFT002() Rule {
	return ttDrift002{}
}

func (ttDrift002) ID() string { return "TT-DRIFT-002" }

func (ttDrift002) Evaluate(ctx *EvalContext) (model.CheckResult, []model.Finding) {
	if ctx == nil || ctx.Live == nil || (ctx.Declared == nil && ctx.State == nil) {
		return model.CheckResult{
			ID:      "TT-DRIFT-002",
			Status:  model.CheckSkipped,
			Message: "live AWS snapshot and declared plan or state required",
		}, nil
	}

	liveAttachments := buildSGAttachments(ctx, ctx.Live)
	var findings []model.Finding
	managedCount := 0
	seenSGKeys := make(map[string]struct{})

	for _, k := range slices.Sorted(maps.Keys(ctx.Live.SecurityGroups)) {
		liveSG := ctx.Live.SecurityGroups[k]
		if liveSG == nil || !isManagedSG(ctx, liveSG) {
			continue
		}
		declSG := findMatchingSG(ctx, ctx.Declared, liveSG)
		stateSG := findMatchingSG(ctx, ctx.State, liveSG)
		ref, sgKey := resolvedSGResourceRef(ctx, declSG, stateSG, liveSG)
		if hasKey(seenSGKeys, sgKey) {
			continue
		}
		seenSGKeys[sgKey] = struct{}{}
		managedCount++

		knownRuleKeys := sgRuleKeySet(declSG)
		for rk := range sgRuleKeySet(stateSG) {
			knownRuleKeys[rk] = struct{}{}
		}

		attached := liveAttachments.workloadsBySG[canonicalSGKey(ctx, liveSG)]
		seenRules := make(map[string]struct{})
		for _, rule := range sortedIngressRules(liveSG.IngressRules) {
			ruleKey := rule.CanonicalKey()
			if hasKey(seenRules, ruleKey) || hasKey(knownRuleKeys, ruleKey) {
				continue
			}
			broad, sensitive, wildcard, _ := classifyRuleRisk(rule)
			if !broad && !sensitive {
				continue
			}
			seenRules[ruleKey] = struct{}{}

			severity := model.SeverityHigh
			runtimeMatched, runtimeMsg := shadowRuleRuntimeEvidence(ctx, attached, rule)
			if runtimeMatched {
				severity = model.SeverityCritical
			}

			ev := model.EvidenceBundle{
				Declared: sgRuleLayerEvidence(ctx, ctx.Declared, liveSG, ruleKey, ""),
				State:    sgRuleLayerEvidence(ctx, ctx.State, liveSG, ruleKey, ""),
				Live:     sgRuleLayerEvidence(ctx, ctx.Live, liveSG, ruleKey, "shadow rule absent from declared and state"),
				Runtime:  runtimeMsg,
			}

			findings = append(findings, model.Finding{
				ID:                 "TT-DRIFT-002",
				Title:              fmt.Sprintf("Shadow ClickOps ingress rule (%s)", ruleKey),
				Severity:           severity,
				VerificationStatus: model.VerificationConfirmed,
				Supersedes:         []string{},
				RelatedFindings:    []string{},
				Resource:           ref,
				Evidence:           ev,
				Remediation:        fmt.Sprintf("Remove unmanaged ingress rule %s from %s or codify it in Terraform after security review.", ruleKey, sgKey),
				MatchSGKey:         sgKey,
				MatchRuleKey:       ruleKey,
				MatchResourceKey:   sgKey,
				MatchProtocol:      model.NormalizeProtocol(rule.Protocol),
				MatchPort:          ruleMatchPort(rule, wildcard),
			})
		}
	}

	if managedCount == 0 {
		return model.CheckResult{
			ID:      "TT-DRIFT-002",
			Status:  model.CheckNotApplicable,
			Message: "no Terraform-managed live security groups in scope",
		}, nil
	}

	slices.SortFunc(findings, func(a, b model.Finding) int {
		if c := cmp.Compare(a.MatchSGKey, b.MatchSGKey); c != 0 {
			return c
		}
		return cmp.Compare(a.MatchRuleKey, b.MatchRuleKey)
	})

	return model.CheckResult{
		ID:      "TT-DRIFT-002",
		Status:  model.CheckCompleted,
		Message: fmt.Sprintf("evaluated %d managed live security group(s), found %d shadow rule(s)", managedCount, len(findings)),
	}, findings
}

type ttDrift003 struct{}

func NewTTDRIFT003() Rule {
	return ttDrift003{}
}

func (ttDrift003) ID() string { return "TT-DRIFT-003" }

func (ttDrift003) Evaluate(ctx *EvalContext) (model.CheckResult, []model.Finding) {
	if ctx == nil || ctx.Live == nil || ctx.Declared == nil {
		return model.CheckResult{
			ID:      "TT-DRIFT-003",
			Status:  model.CheckSkipped,
			Message: "live AWS snapshot and declared plan required",
		}, nil
	}

	declTopo := topologyFor(ctx, ctx.Declared)
	liveTopo := topologyFor(ctx, ctx.Live)
	var stateTopo *graph.Topology
	if ctx.State != nil {
		stateTopo = topologyFor(ctx, ctx.State)
	}

	var findings []model.Finding
	matchedCount := 0
	seenWorkloadKeys := make(map[string]struct{})

	for _, k := range slices.Sorted(maps.Keys(ctx.Declared.Workloads)) {
		declW := ctx.Declared.Workloads[k]
		if declW == nil {
			continue
		}
		liveW := findMatchingWorkload(ctx, ctx.Live, declW)
		if liveW == nil {
			continue
		}
		ref, wKey := resolvedWorkloadResourceRef(ctx, declW, liveW)
		if hasKey(seenWorkloadKeys, wKey) {
			continue
		}
		seenWorkloadKeys[wKey] = struct{}{}
		matchedCount++

		declExp := declTopo.ResolveWorkloadExposure(*declW)
		liveExp := liveTopo.ResolveWorkloadExposure(*liveW)
		if declExp.EffectivePublic || !liveExp.EffectivePublic {
			continue
		}
		// When State was already EffectivePublic, Live remaining public is an unapplied fix (TT-DRIFT-001), not ClickOps drift.
		if stateTopo != nil {
			if stateW := findMatchingWorkload(ctx, ctx.State, declW); stateW != nil {
				if stateTopo.ResolveWorkloadExposure(*stateW).EffectivePublic {
					continue
				}
			}
		}

		var causes []string
		if strings.EqualFold(liveW.Kind, "rds") && !declW.PubliclyAccessible && liveW.PubliclyAccessible {
			causes = append(causes, "publicly_accessible changed from false to true")
		} else if !declExp.HasPublicAddressing && liveExp.HasPublicAddressing {
			causes = append(causes, fmt.Sprintf("public addressing added (%s)", strings.Join(liveExp.PublicAddressingReasons, ", ")))
		}
		if !declExp.HasPublicSubnet && liveExp.HasPublicSubnet {
			routeStr := formatPublicRoutes(liveExp)
			subList := strings.Join(liveExp.PublicSubnetKeys, ", ")
			if routeStr != "" {
				causes = append(causes, fmt.Sprintf("public subnet route added on [%s] (%s)", subList, routeStr))
			} else {
				causes = append(causes, fmt.Sprintf("public subnet route added on [%s]", subList))
			}
		}

		liveSuffix := ""
		if len(causes) > 0 {
			liveSuffix = "drift cause: " + strings.Join(causes, "; ")
		}

		findings = append(findings, model.Finding{
			ID:                 "TT-DRIFT-003",
			Title:              fmt.Sprintf("Unmanaged public exposure drift on %s", wKey),
			Severity:           model.SeverityHigh,
			VerificationStatus: model.VerificationConfirmed,
			Supersedes:         []string{},
			RelatedFindings:    []string{},
			Resource:           ref,
			Evidence:           buildWorkloadExposureEvidence(ctx, declW, liveSuffix),
			Remediation:        fmt.Sprintf("Remove the out-of-band public IP, publicly_accessible flag, or Internet Gateway route exposing %s so live AWS matches Terraform.", wKey),
			MatchWorkloadKey:   wKey,
			MatchResourceKey:   wKey,
		})
	}

	if matchedCount == 0 {
		return model.CheckResult{
			ID:      "TT-DRIFT-003",
			Status:  model.CheckNotApplicable,
			Message: "no matched Terraform-declared workloads in live AWS",
		}, nil
	}

	slices.SortFunc(findings, func(a, b model.Finding) int {
		return cmp.Compare(a.MatchWorkloadKey, b.MatchWorkloadKey)
	})

	return model.CheckResult{
		ID:      "TT-DRIFT-003",
		Status:  model.CheckCompleted,
		Message: fmt.Sprintf("evaluated %d matched workload(s), found %d exposure drift finding(s)", matchedCount, len(findings)),
	}, findings
}
