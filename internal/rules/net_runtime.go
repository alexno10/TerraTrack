package rules

import (
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"

	"github.com/alexno10/TerraTrack/internal/graph"
	"github.com/alexno10/TerraTrack/internal/model"
)

type coverageKey struct {
	resourceType string
	resourceID   string
	trafficType  string
	active       bool
}

func mergedFlowLogCoverages(ctx *EvalContext) []model.FlowLogCoverage {
	if ctx == nil {
		return nil
	}
	var out []model.FlowLogCoverage
	indexByKey := make(map[coverageKey][]int)

	add := func(cov model.FlowLogCoverage) {
		k := coverageKey{
			resourceType: strings.ToLower(strings.TrimSpace(cov.ResourceType)),
			resourceID:   strings.TrimSpace(cov.ResourceID),
			trafficType:  strings.ToUpper(strings.TrimSpace(cov.TrafficType)),
			active:       cov.Active,
		}
		for _, idx := range indexByKey[k] {
			existing := out[idx]
			if existing.CreatedAt != nil && cov.CreatedAt == nil {
				return
			}
			if existing.CreatedAt == nil && cov.CreatedAt != nil {
				out[idx] = cov
				return
			}
			sameTime := (existing.CreatedAt == nil && cov.CreatedAt == nil) ||
				(existing.CreatedAt != nil && cov.CreatedAt != nil && existing.CreatedAt.Equal(*cov.CreatedAt))
			if sameTime && existing.HasFlowDirection == cov.HasFlowDirection && existing.HasTCPFlags == cov.HasTCPFlags {
				return
			}
		}
		indexByKey[k] = append(indexByKey[k], len(out))
		out = append(out, cov)
	}

	if ctx.Live != nil {
		for _, cov := range ctx.Live.FlowLogCoverages {
			add(cov)
		}
	}
	if ctx.Runtime != nil {
		for _, cov := range ctx.Runtime.FlowLogCoverage {
			add(cov)
		}
	}
	return out
}

func obsMatchesENI(w *model.Workload, obs model.FlowObservation) bool {
	if w == nil || strings.EqualFold(w.ENIMatchConfidence, "ambiguous") {
		return false
	}
	obsENI := strings.TrimSpace(obs.InterfaceID)
	if obsENI == "" {
		return false
	}
	for _, eni := range w.ResolvedENIs {
		if strings.TrimSpace(eni.ID) == obsENI {
			return true
		}
	}
	return false
}

func obsMatchesHint(ctx *EvalContext, w *model.Workload, obs model.FlowObservation) bool {
	if w == nil {
		return false
	}
	hint := strings.TrimSpace(obs.WorkloadHint)
	if hint == "" {
		return false
	}
	candidates := []string{
		strings.TrimSpace(w.CloudID),
		strings.TrimSpace(w.TerraformAddress),
		resourceAddress(ctx, w.TerraformAddress, w.CloudID),
		strings.TrimSpace(w.LogicalKey),
	}
	for _, c := range candidates {
		if c != "" && hint == c {
			return true
		}
	}
	return false
}

func obsMatchesWorkload(ctx *EvalContext, w *model.Workload, obs model.FlowObservation) bool {
	return obsMatchesENI(w, obs) || obsMatchesHint(ctx, w, obs)
}

func workloadHasHintMatch(ctx *EvalContext, w *model.Workload) bool {
	if ctx == nil || ctx.Runtime == nil || w == nil {
		return false
	}
	for _, obs := range ctx.Runtime.Observations {
		if obsMatchesHint(ctx, w, obs) {
			return true
		}
	}
	return false
}

func eniConfidenceLabel(conf string) string {
	if trimmed := strings.ToLower(strings.TrimSpace(conf)); trimmed != "" {
		return trimmed
	}
	return "none"
}

func obsIsFromPublic(obs model.FlowObservation) bool {
	if obs.SrcIsPublic {
		return true
	}
	for _, cidr := range obs.ObservedSrcCIDRs {
		if prefixHasPublicIP(cidr) {
			return true
		}
	}
	return false
}

func (t exposedTarget) matchObservation(ctx *EvalContext, obs model.FlowObservation) (ruleSource, bool) {
	proto := model.NormalizeProtocol(obs.Protocol)
	if !t.wildcard {
		if (t.protocol == "all" || proto == t.protocol) && obs.DstPort == t.port {
			return ruleSource{sg: t.sg, rule: t.rule}, true
		}
		return ruleSource{}, false
	}
	if obs.DstPort >= 32768 || !isSensitivePort(ctx, proto, obs.DstPort) {
		return ruleSource{}, false
	}
	for _, src := range t.wildcardSources {
		if src.rule.Covers(proto, obs.DstPort) {
			return src, true
		}
	}
	return ruleSource{}, false
}

type ttNet003 struct{}

func NewTTNET003() Rule {
	return ttNet003{}
}

func (ttNet003) ID() string { return "TT-NET-003" }

func (ttNet003) Evaluate(ctx *EvalContext) (model.CheckResult, []model.Finding) {
	if ctx == nil || ctx.Runtime == nil {
		return model.CheckResult{
			ID:      "TT-NET-003",
			Status:  model.CheckSkipped,
			Message: "runtime evidence not provided",
		}, nil
	}

	snap, _ := primarySnapshot(ctx)
	if snap == nil || len(snap.Workloads) == 0 {
		return model.CheckResult{
			ID:      "TT-NET-003",
			Status:  model.CheckNotApplicable,
			Message: "no workloads in scope",
		}, nil
	}

	topo := topologyFor(ctx, snap)
	sgIndex := buildSGAliasIndex(snap)
	coverages := mergedFlowLogCoverages(ctx)
	minWindow := effectiveMinWindow(ctx)
	windowDur := ctx.Runtime.Window.End.Sub(ctx.Runtime.Window.Start)
	windowLabel := formatDurationHuman(windowDur)

	var findings []model.Finding
	exposedWorkloadCount := 0

	for _, wk := range slices.Sorted(maps.Keys(snap.Workloads)) {
		w := snap.Workloads[wk]
		if w == nil {
			continue
		}
		_, targets := exposedTargetsForWorkload(ctx, snap, topo, sgIndex, w)
		if len(targets) == 0 {
			continue
		}
		exposedWorkloadCount++

		wKey := canonicalWorkloadKey(ctx, w)
		ref := workloadResourceRef(ctx, w)

		var matchingObs []model.FlowObservation
		hasHintMatch := false
		for _, obs := range ctx.Runtime.Observations {
			hintMatched := obsMatchesHint(ctx, w, obs)
			if hintMatched {
				hasHintMatch = true
			}
			if hintMatched || obsMatchesENI(w, obs) {
				matchingObs = append(matchingObs, obs)
			}
		}

		if strings.EqualFold(w.Kind, "rds") && strings.EqualFold(w.ENIMatchConfidence, "ambiguous") && !hasHintMatch {
			reason := fmt.Sprintf("not verified: RDS %s has ambiguous ENI attribution (multiple RDS instances share subnet group and security groups) and no workload_hint match in runtime evidence", wKey)
			for _, t := range targets {
				findings = append(findings, net003Finding(ctx, w, ref, wKey, t, model.VerificationNotVerified, reason))
			}
			continue
		}
		if w.OriginLayer == model.LayerLive && len(w.ResolvedENIs) == 0 && !hasHintMatch {
			reason := fmt.Sprintf("not verified: live workload %s has unresolved ENI attribution (no ENIs resolved, confidence=%s) and no workload_hint match in runtime evidence", wKey, eniConfidenceLabel(w.ENIMatchConfidence))
			for _, t := range targets {
				findings = append(findings, net003Finding(ctx, w, ref, wKey, t, model.VerificationNotVerified, reason))
			}
			continue
		}

		cov := topo.EvaluateFlowCoverage(*w, coverages, minWindow, ctx.Runtime.Window.Start)
		if !cov.Covered {
			reason := fmt.Sprintf("not verified: flow log coverage missing or disabled for %s (%s)", wKey, cov.Reason)
			for _, t := range targets {
				findings = append(findings, net003Finding(ctx, w, ref, wKey, t, model.VerificationNotVerified, reason))
			}
			continue
		}

		for _, t := range targets {
			var totalPackets, totalBytes int64
			srcCIDRSet := make(map[string]struct{})
			matchedPortSet := make(map[string]struct{})
			matchedTarget := t
			matched := false

			for _, obs := range matchingObs {
				if !strings.EqualFold(strings.TrimSpace(obs.Action), "ACCEPT") {
					continue
				}
				dir := strings.ToLower(strings.TrimSpace(obs.Direction))
				if dir == "egress" {
					continue
				}
				if (dir == "" || dir == "unknown") && obs.DstPort >= 32768 {
					continue
				}
				if !obsIsFromPublic(obs) {
					continue
				}
				matchedSrc, ok := t.matchObservation(ctx, obs)
				if !ok {
					continue
				}
				if !matched {
					matchedTarget.sg = matchedSrc.sg
					matchedTarget.rule = matchedSrc.rule
				}
				matched = true
				totalPackets += obs.PacketCount
				totalBytes += obs.ByteCount
				matchedPortSet[fmt.Sprintf("%s/%d", model.NormalizeProtocol(obs.Protocol), obs.DstPort)] = struct{}{}
				for _, rawCIDR := range obs.ObservedSrcCIDRs {
					if prefixHasPublicIP(rawCIDR) {
						if norm, err := model.NormalizeCIDR(rawCIDR); err == nil {
							srcCIDRSet[norm] = struct{}{}
						} else {
							srcCIDRSet[strings.TrimSpace(rawCIDR)] = struct{}{}
						}
					}
				}
			}

			if !matched {
				continue
			}

			srcCIDRs := slices.Sorted(maps.Keys(srcCIDRSet))
			cidrSummary := "public sources"
			if len(srcCIDRs) > 0 {
				cidrSummary = fmt.Sprintf("public CIDRs [%s]", strings.Join(srcCIDRs, ", "))
			}
			portsSummary := strings.Join(slices.Sorted(maps.Keys(matchedPortSet)), ", ")
			runtimeMsg := fmt.Sprintf("%d ACCEPT ingress packets (%d bytes) from %s on %s over %s", totalPackets, totalBytes, cidrSummary, portsSummary, windowLabel)
			findings = append(findings, net003Finding(ctx, w, ref, wKey, matchedTarget, model.VerificationConfirmed, runtimeMsg))
		}
	}

	if exposedWorkloadCount == 0 {
		return model.CheckResult{
			ID:      "TT-NET-003",
			Status:  model.CheckNotApplicable,
			Message: "no publicly exposed sensitive workload ports in scope",
		}, nil
	}

	return model.CheckResult{
		ID:      "TT-NET-003",
		Status:  model.CheckCompleted,
		Message: fmt.Sprintf("evaluated %d exposed workload(s), emitted %d finding(s)", exposedWorkloadCount, len(findings)),
	}, findings
}

func net003Finding(ctx *EvalContext, w *model.Workload, ref model.ResourceRef, wKey string, t exposedTarget, verification model.VerificationStatus, runtimeText string) model.Finding {
	portLabel := formatPortLabel(t.protocol, t.port, t.wildcard)
	title := fmt.Sprintf("Confirmed active external traffic on exposed sensitive port %s", portLabel)
	if verification == model.VerificationNotVerified {
		title = fmt.Sprintf("Unverified external traffic exposure on sensitive port %s", portLabel)
	}
	return model.Finding{
		ID:                 "TT-NET-003",
		Title:              title,
		Severity:           model.SeverityCritical,
		VerificationStatus: verification,
		Supersedes:         []string{},
		RelatedFindings:    []string{},
		Resource:           ref,
		Evidence:           buildWorkloadEvidenceBundle(ctx, w, t.protocol, t.port, t.wildcard, runtimeText),
		Remediation:        net001Remediation(w, t, portLabel),
		MatchWorkloadKey:   wKey,
		MatchSGKey:         canonicalSGKey(ctx, t.sg),
		MatchRuleKey:       targetMatchRuleKey(t),
		MatchResourceKey:   wKey,
		MatchProtocol:      t.protocol,
		MatchPort:          t.port,
	}
}

type cidrRuleEntry struct {
	rule   model.IngressRule
	prefix netip.Prefix
}

func workloadCIDRRules(ctx *EvalContext, snap *model.LayerSnapshot, topo *graph.Topology, sgIndex map[string]string, w *model.Workload) []cidrRuleEntry {
	var out []cidrRuleEntry
	for _, sg := range attachedSGsForWorkload(ctx, snap, sgIndex, w) {
		for _, r := range expandedSGRules(topo, sg) {
			if r.TargetType != "cidr_v4" && r.TargetType != "cidr_v6" {
				continue
			}
			p, err := netip.ParsePrefix(strings.TrimSpace(r.CanonicalTarget))
			if err != nil {
				continue
			}
			out = append(out, cidrRuleEntry{rule: r, prefix: p.Masked()})
		}
	}
	return out
}

func narrowerPrefixesCovering(entries []cidrRuleEntry, broad netip.Prefix, proto string, port int) []netip.Prefix {
	var narrower []netip.Prefix
	for _, e := range entries {
		if e.prefix.Addr().Is4() != broad.Addr().Is4() {
			continue
		}
		if e.prefix.Bits() <= broad.Bits() {
			continue
		}
		if !e.rule.Covers(proto, port) {
			continue
		}
		narrower = append(narrower, e.prefix)
	}
	return narrower
}

func obsExercisesBroadRule(obs model.FlowObservation, broad netip.Prefix, narrower []netip.Prefix) (used bool, maskedByNarrower bool) {
	if len(obs.ObservedSrcCIDRs) > 0 {
		for _, rawSrc := range obs.ObservedSrcCIDRs {
			srcPrefix, err := netip.ParsePrefix(strings.TrimSpace(rawSrc))
			if err != nil {
				continue
			}
			srcPrefix = srcPrefix.Masked()
			if !prefixContains(broad, srcPrefix) {
				continue
			}
			coveredByNarrower := false
			for _, np := range narrower {
				if prefixContains(np, srcPrefix) {
					coveredByNarrower = true
					break
				}
			}
			if coveredByNarrower {
				maskedByNarrower = true
				continue
			}
			return true, maskedByNarrower
		}
		return false, maskedByNarrower
	}

	if broad.Bits() == 0 && obs.SrcIsPublic {
		for _, np := range narrower {
			if prefixHasPublicIP(np.String()) {
				return false, true
			}
		}
		return true, false
	}
	return false, false
}

type ttNet004 struct{}

func NewTTNET004() Rule {
	return ttNet004{}
}

func (ttNet004) ID() string { return "TT-NET-004" }

func (ttNet004) Evaluate(ctx *EvalContext) (model.CheckResult, []model.Finding) {
	if ctx == nil || ctx.Runtime == nil {
		return model.CheckResult{
			ID:      "TT-NET-004",
			Status:  model.CheckSkipped,
			Message: "runtime evidence not provided",
		}, nil
	}

	snap, _ := primarySnapshot(ctx)
	if snap == nil {
		return model.CheckResult{
			ID:      "TT-NET-004",
			Status:  model.CheckNotApplicable,
			Message: "no snapshot available",
		}, nil
	}

	attachments := buildSGAttachments(ctx, snap)
	if len(attachments.sgOrder) == 0 {
		return model.CheckResult{
			ID:      "TT-NET-004",
			Status:  model.CheckNotApplicable,
			Message: "no attached security groups in scope",
		}, nil
	}

	topo := topologyFor(ctx, snap)
	sgIndex := buildSGAliasIndex(snap)
	coverages := mergedFlowLogCoverages(ctx)
	minWindow := effectiveMinWindow(ctx)
	evidenceDuration := ctx.Runtime.Window.End.Sub(ctx.Runtime.Window.Start)
	windowLabel := formatDurationHuman(evidenceDuration)
	minWindowLabel := formatDurationHuman(minWindow)

	cidrRulesByWorkload := make(map[string][]cidrRuleEntry)
	for _, wk := range slices.Sorted(maps.Keys(snap.Workloads)) {
		w := snap.Workloads[wk]
		if w == nil {
			continue
		}
		cidrRulesByWorkload[canonicalWorkloadKey(ctx, w)] = workloadCIDRRules(ctx, snap, topo, sgIndex, w)
	}

	var findings []model.Finding
	for _, sgKey := range attachments.sgOrder {
		sg := attachments.sgByKey[sgKey]
		attached := attachments.workloadsBySG[sgKey]
		if sg == nil || len(attached) == 0 {
			continue
		}

		seenRules := make(map[string]struct{})
		for _, rule := range expandedSGRules(topo, sg) {
			if !isBroadCIDRRule(rule) {
				continue
			}
			ruleKey := rule.CanonicalKey()
			if _, dup := seenRules[ruleKey]; dup {
				continue
			}
			rulePrefix, err := netip.ParsePrefix(strings.TrimSpace(rule.CanonicalTarget))
			if err != nil {
				continue
			}
			rulePrefix = rulePrefix.Masked()
			seenRules[ruleKey] = struct{}{}

			ruleSpansEphemeral := rule.ToPort >= 32768 || model.NormalizeProtocol(rule.Protocol) == "all"
			used := false
			filteredEphemeral := false
			narrowerMasked := false

			for _, w := range attached {
				wRules := cidrRulesByWorkload[canonicalWorkloadKey(ctx, w)]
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
							filteredEphemeral = true
							continue
						}
					}
					if !rule.Covers(obs.Protocol, obs.DstPort) {
						continue
					}

					narrower := narrowerPrefixesCovering(wRules, rulePrefix, obs.Protocol, obs.DstPort)
					exercised, masked := obsExercisesBroadRule(obs, rulePrefix, narrower)
					if masked {
						narrowerMasked = true
					}
					if exercised {
						used = true
						break
					}
				}
				if used {
					break
				}
			}

			if used {
				continue
			}

			var gapReasons []string
			if evidenceDuration < minWindow {
				gapReasons = append(gapReasons, fmt.Sprintf("runtime evidence window %s is shorter than required minimum %s", windowLabel, minWindowLabel))
			}
			wLabels := make([]string, 0, len(attached))
			for _, w := range attached {
				wKey := canonicalWorkloadKey(ctx, w)
				wLabels = append(wLabels, wKey)
				if strings.EqualFold(w.Kind, "rds") && strings.EqualFold(w.ENIMatchConfidence, "ambiguous") {
					gapReasons = append(gapReasons, fmt.Sprintf("workload %s has ambiguous RDS ENI attribution", wKey))
					continue
				}
				if w.OriginLayer == model.LayerLive && len(w.ResolvedENIs) == 0 && !workloadHasHintMatch(ctx, w) {
					gapReasons = append(gapReasons, fmt.Sprintf("workload %s has unresolved live ENI attribution (no ENIs resolved, confidence=%s)", wKey, eniConfidenceLabel(w.ENIMatchConfidence)))
					continue
				}
				cov := topo.EvaluateFlowCoverage(*w, coverages, minWindow, ctx.Runtime.Window.Start)
				if !cov.Covered || !cov.MeetsMinWindow {
					gapReasons = append(gapReasons, fmt.Sprintf("workload %s: %s", wKey, cov.Reason))
				}
			}

			verification := model.VerificationConfirmed
			var runtimeNotes []string
			if len(gapReasons) > 0 {
				verification = model.VerificationNotVerified
				runtimeNotes = append(runtimeNotes, fmt.Sprintf("0 qualifying ACCEPT ingress flows observed over %s, but not verified: %s", windowLabel, strings.Join(gapReasons, "; ")))
			} else {
				runtimeNotes = append(runtimeNotes, fmt.Sprintf("0 qualifying ACCEPT ingress flows observed over %s (meets min window %s)", windowLabel, minWindowLabel))
			}
			if filteredEphemeral {
				runtimeNotes = append(runtimeNotes, "ephemeral destination ports (>= 32768) with unknown flow direction were ignored as return traffic unless tcp_syn_only=true")
			}
			if narrowerMasked {
				runtimeNotes = append(runtimeNotes, "traffic matched exclusively by narrower CIDR ingress rules did not count as exercising this broad rule")
			}

			note := fmt.Sprintf("attached to %d workload(s) [%s]", len(wLabels), strings.Join(wLabels, ", "))
			findings = append(findings, model.Finding{
				ID:                 "TT-NET-004",
				Title:              fmt.Sprintf("Unused broad ingress rule (%s)", ruleKey),
				Severity:           model.SeverityMedium,
				VerificationStatus: verification,
				Supersedes:         []string{},
				RelatedFindings:    []string{},
				Resource:           sgResourceRef(ctx, sg),
				Evidence:           buildSGRuleEvidenceBundle(ctx, sg, ruleKey, note, strings.Join(runtimeNotes, "; ")),
				Remediation:        fmt.Sprintf("Remove unused permissive ingress rule %s or tighten it to the minimal required source CIDRs or security groups.", ruleKey),
				MatchSGKey:         sgKey,
				MatchRuleKey:       ruleKey,
				MatchResourceKey:   sgKey,
			})
		}
	}

	return model.CheckResult{
		ID:      "TT-NET-004",
		Status:  model.CheckCompleted,
		Message: fmt.Sprintf("evaluated %d attached security group(s), found %d unused broad rule(s)", len(attachments.sgOrder), len(findings)),
	}, findings
}
