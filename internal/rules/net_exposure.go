package rules

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/alexno10/TerraTrack/internal/graph"
	"github.com/alexno10/TerraTrack/internal/model"
)

type ruleSource struct {
	sg   *model.SecurityGroup
	rule model.IngressRule
}

type exposedTarget struct {
	workload        *model.Workload
	sg              *model.SecurityGroup
	rule            model.IngressRule
	wildcardSources []ruleSource
	protocol        string
	port            int
	wildcard        bool
	tier            model.PortTier
	viaEKS          bool
	lbPath          *graph.LoadBalancerPath
}

func targetMatchRuleKey(t exposedTarget) string {
	if t.sg == nil && strings.TrimSpace(t.rule.Protocol) == "" && strings.TrimSpace(t.rule.TargetType) == "" {
		return ""
	}
	return t.rule.CanonicalKey()
}

func hasDirectPublicExposure(exp graph.WorkloadExposure) bool {
	if !exp.HasPublicSubnet {
		return false
	}
	for _, reason := range exp.PublicAddressingReasons {
		if reason != "load_balancer_exposure" && reason != "eks_endpoint_public_access" {
			return true
		}
	}
	return false
}

func classifyLBPort(policy model.PortPolicy, proto string, port int) model.PortTier {
	if port <= 0 || port > 65535 {
		return model.TierNone
	}
	norm := model.NormalizeProtocol(proto)
	if norm == "all" {
		tTCP, _ := policy.Classify("tcp", port, port)
		tUDP, _ := policy.Classify("udp", port, port)
		if tTCP == model.Tier1 || tUDP == model.Tier1 {
			return model.Tier1
		}
		if tTCP == model.Tier2 || tUDP == model.Tier2 {
			return model.Tier2
		}
		return model.TierNone
	}
	tier, _ := policy.Classify(norm, port, port)
	return tier
}

func naclDecisionForRule(topo *graph.Topology, w model.Workload, policy model.PortPolicy, rule model.IngressRule) graph.NACLDecision {
	if topo == nil {
		return graph.NACLDecision{HasNACL: false, Allowed: true}
	}
	proto := model.NormalizeProtocol(rule.Protocol)
	if isWildcardPortRule(rule) {
		d0 := topo.EvaluateWorkloadNACL(w, proto, 0, rule.CanonicalTarget)
		if !d0.HasNACL || !d0.Allowed {
			return d0
		}
		var checkProtos []string
		if proto == "all" {
			checkProtos = []string{"tcp", "udp"}
		} else {
			checkProtos = []string{proto}
		}
		var firstDenied *graph.NACLDecision
		checkedAny := false
		for _, p := range checkProtos {
			for _, sp := range policy.CoveredEntries(p, 1, 65535) {
				checkedAny = true
				d := topo.EvaluateWorkloadNACL(w, p, sp.Port, rule.CanonicalTarget)
				if d.Allowed {
					return d
				}
				if d.HasNACL && firstDenied == nil {
					cp := d
					firstDenied = &cp
				}
			}
		}
		if checkedAny && firstDenied != nil {
			return *firstDenied
		}
		return d0
	}

	entries := policy.CoveredEntries(proto, rule.FromPort, rule.ToPort)
	if len(entries) == 0 {
		return topo.EvaluateWorkloadNACL(w, proto, rule.FromPort, rule.CanonicalTarget)
	}
	var firstDenied *graph.NACLDecision
	for _, sp := range entries {
		d := topo.EvaluateWorkloadNACL(w, proto, sp.Port, rule.CanonicalTarget)
		if !d.HasNACL || d.Allowed {
			return d
		}
		if firstDenied == nil {
			cp := d
			firstDenied = &cp
		}
	}
	if firstDenied != nil {
		return *firstDenied
	}
	return graph.NACLDecision{HasNACL: false, Allowed: true}
}

func ruleCoversLBTarget(rule model.IngressRule, proto string, port int) bool {
	if proto == "all" {
		return rule.Covers("tcp", port) || rule.Covers("udp", port)
	}
	return rule.Covers(proto, port)
}

func lbPathExposesRule(paths []graph.LoadBalancerPath, rule model.IngressRule, policy model.PortPolicy) bool {
	if len(paths) == 0 {
		return false
	}
	for _, p := range paths {
		tProto := model.NormalizeProtocol(p.TargetProtocol)
		if classifyLBPort(policy, tProto, p.TargetPort) != model.TierNone && ruleCoversLBTarget(rule, tProto, p.TargetPort) {
			return true
		}
		lProto := model.NormalizeProtocol(p.ListenerProtocol)
		if classifyLBPort(policy, lProto, p.ListenerPort) != model.TierNone && ruleCoversLBTarget(rule, lProto, p.ListenerPort) {
			return true
		}
	}
	return false
}

func exposedTargetsForWorkload(ctx *EvalContext, snap *model.LayerSnapshot, topo *graph.Topology, sgIndex map[string]string, w *model.Workload) (graph.WorkloadExposure, []exposedTarget) {
	exp := topo.ResolveWorkloadExposure(*w)
	if !exp.EffectivePublic {
		return exp, nil
	}

	policy := effectivePortPolicy(ctx)

	if strings.EqualFold(w.Kind, "eks") {
		tier, _ := policy.Classify("tcp", 6443, 6443)
		if tier == model.TierNone {
			return exp, nil
		}
		return exp, []exposedTarget{{
			workload: w,
			protocol: "tcp",
			port:     6443,
			wildcard: false,
			tier:     tier,
			viaEKS:   true,
		}}
	}

	var allWildcardSources []ruleSource
	protoWildcardSources := make(map[string][]ruleSource)
	byProtoPort := make(map[string]exposedTarget)

	if hasDirectPublicExposure(exp) {
		for _, sg := range attachedSGsForWorkload(ctx, snap, sgIndex, w) {
			for _, rule := range expandedSGRules(topo, sg) {
				if !isPublicExposureCIDRRule(rule) {
					continue
				}
				proto := model.NormalizeProtocol(rule.Protocol)
				if isWildcardPortRule(rule) {
					naclDec := naclDecisionForRule(topo, *w, policy, rule)
					if naclDec.HasNACL && !naclDec.Allowed {
						continue
					}
					src := ruleSource{sg: sg, rule: rule}
					if proto == "all" {
						allWildcardSources = append(allWildcardSources, src)
					} else {
						protoWildcardSources[proto] = append(protoWildcardSources[proto], src)
					}
					continue
				}

				for _, sp := range policy.CoveredEntries(rule.Protocol, rule.FromPort, rule.ToPort) {
					naclDec := topo.EvaluateWorkloadNACL(*w, proto, sp.Port, rule.CanonicalTarget)
					if naclDec.HasNACL && !naclDec.Allowed {
						continue
					}
					key := fmt.Sprintf("%s:%05d", proto, sp.Port)
					if existing, ok := byProtoPort[key]; !ok || (sp.Tier == model.Tier1 && existing.tier != model.Tier1) {
						byProtoPort[key] = exposedTarget{
							workload: w,
							sg:       sg,
							rule:     rule,
							protocol: proto,
							port:     sp.Port,
							wildcard: false,
							tier:     sp.Tier,
						}
					}
				}
			}
		}
	}

	for _, path := range exp.LoadBalancerPaths {
		p := path
		lbProto := model.NormalizeProtocol(p.TargetProtocol)
		lbPort := p.TargetPort
		tier := classifyLBPort(policy, lbProto, lbPort)
		if tier == model.TierNone {
			lbProto = model.NormalizeProtocol(p.ListenerProtocol)
			lbPort = p.ListenerPort
			tier = classifyLBPort(policy, lbProto, lbPort)
		}
		if tier == model.TierNone {
			continue
		}
		key := fmt.Sprintf("%s:%05d", lbProto, lbPort)
		if existing, ok := byProtoPort[key]; ok {
			if existing.lbPath == nil {
				existing.lbPath = &p
			}
			if tier == model.Tier1 && existing.tier != model.Tier1 {
				existing.tier = tier
			}
			byProtoPort[key] = existing
			continue
		}
		byProtoPort[key] = exposedTarget{
			workload: w,
			protocol: lbProto,
			port:     lbPort,
			wildcard: false,
			tier:     tier,
			lbPath:   &p,
		}
	}

	if len(allWildcardSources) > 0 {
		return exp, []exposedTarget{{
			workload:        w,
			sg:              allWildcardSources[0].sg,
			rule:            allWildcardSources[0].rule,
			wildcardSources: allWildcardSources,
			protocol:        "all",
			port:            0,
			wildcard:        true,
			tier:            model.Tier1,
		}}
	}

	var out []exposedTarget
	for _, proto := range slices.Sorted(maps.Keys(protoWildcardSources)) {
		sources := protoWildcardSources[proto]
		out = append(out, exposedTarget{
			workload:        w,
			sg:              sources[0].sg,
			rule:            sources[0].rule,
			wildcardSources: sources,
			protocol:        proto,
			port:            0,
			wildcard:        true,
			tier:            model.Tier1,
		})
	}

	for _, k := range slices.Sorted(maps.Keys(byProtoPort)) {
		t := byProtoPort[k]
		if _, covered := protoWildcardSources[t.protocol]; covered {
			continue
		}
		out = append(out, t)
	}
	return exp, out
}

type ttNet001 struct{}

func NewTTNET001() Rule {
	return ttNet001{}
}

func (ttNet001) ID() string { return "TT-NET-001" }

func (ttNet001) Evaluate(ctx *EvalContext) (model.CheckResult, []model.Finding) {
	snap, primaryLayer := primarySnapshot(ctx)
	if snap == nil || len(snap.Workloads) == 0 {
		return model.CheckResult{
			ID:      "TT-NET-001",
			Status:  model.CheckNotApplicable,
			Message: "no workloads in scope",
		}, nil
	}

	topo := topologyFor(ctx, snap)
	sgIndex := buildSGAliasIndex(snap)
	verification := model.VerificationInferred
	if primaryLayer == model.LayerLive {
		verification = model.VerificationConfirmed
	}

	var findings []model.Finding
	for _, wk := range slices.Sorted(maps.Keys(snap.Workloads)) {
		w := snap.Workloads[wk]
		if w == nil {
			continue
		}
		_, targets := exposedTargetsForWorkload(ctx, snap, topo, sgIndex, w)
		wKey := canonicalWorkloadKey(ctx, w)
		ref := workloadResourceRef(ctx, w)

		for _, t := range targets {
			severity := model.SeverityHigh
			if t.wildcard || t.tier == model.Tier1 || strings.EqualFold(w.Kind, "rds") {
				severity = model.SeverityCritical
			}
			sgKey := canonicalSGKey(ctx, t.sg)
			ruleKey := targetMatchRuleKey(t)
			portLabel := formatPortLabel(t.protocol, t.port, t.wildcard)

			findings = append(findings, model.Finding{
				ID:                 "TT-NET-001",
				Title:              fmt.Sprintf("Effective public exposure on sensitive port %s", portLabel),
				Severity:           severity,
				VerificationStatus: verification,
				Supersedes:         []string{},
				RelatedFindings:    []string{},
				Resource:           ref,
				Evidence:           buildWorkloadEvidenceBundle(ctx, w, t.protocol, t.port, t.wildcard, ""),
				Remediation:        net001Remediation(w, t, portLabel),
				MatchWorkloadKey:   wKey,
				MatchSGKey:         sgKey,
				MatchRuleKey:       ruleKey,
				MatchResourceKey:   wKey,
				MatchProtocol:      t.protocol,
				MatchPort:          t.port,
			})
		}
	}

	return model.CheckResult{
		ID:      "TT-NET-001",
		Status:  model.CheckCompleted,
		Message: fmt.Sprintf("evaluated %d workload(s), found %d exposed target(s)", len(snap.Workloads), len(findings)),
	}, findings
}

func net001Remediation(w *model.Workload, t exposedTarget, portLabel string) string {
	if t.viaEKS {
		return "Set endpoint_public_access = false or restrict public_access_cidrs to trusted corporate CIDRs."
	}
	if t.lbPath != nil && t.sg == nil {
		return fmt.Sprintf("Make load balancer %s internal, restrict its listener or security group ingress, or remove the target group forwarding rule exposing %s.", lbDisplayName(*t.lbPath), portLabel)
	}
	if w != nil && strings.EqualFold(w.Kind, "rds") {
		return fmt.Sprintf("Set publicly_accessible = false, place the DB subnet group in private subnets, and restrict security group ingress on %s to trusted application sources.", portLabel)
	}
	if t.lbPath != nil {
		return fmt.Sprintf("Remove public addressing or move the workload to a private subnet, restrict security group ingress on %s, and restrict or internalize load balancer %s.", portLabel, lbDisplayName(*t.lbPath))
	}
	return fmt.Sprintf("Remove public addressing or move the workload to a private subnet, and restrict security group ingress on %s to trusted CIDR blocks or security groups.", portLabel)
}

type ttNet002 struct{}

func NewTTNET002() Rule {
	return ttNet002{}
}

func (ttNet002) ID() string { return "TT-NET-002" }

func (ttNet002) Evaluate(ctx *EvalContext) (model.CheckResult, []model.Finding) {
	snap, primaryLayer := primarySnapshot(ctx)
	if snap == nil {
		return model.CheckResult{
			ID:      "TT-NET-002",
			Status:  model.CheckNotApplicable,
			Message: "no snapshot available",
		}, nil
	}

	attachments := buildSGAttachments(ctx, snap)
	if len(attachments.sgOrder) == 0 {
		return model.CheckResult{
			ID:      "TT-NET-002",
			Status:  model.CheckNotApplicable,
			Message: "no attached security groups in scope",
		}, nil
	}

	topo := topologyFor(ctx, snap)
	policy := effectivePortPolicy(ctx)
	verification := model.VerificationInferred
	if primaryLayer == model.LayerLive {
		verification = model.VerificationConfirmed
	}

	var findings []model.Finding
	for _, sgKey := range attachments.sgOrder {
		sg := attachments.sgByKey[sgKey]
		attached := attachments.workloadsBySG[sgKey]
		if sg == nil || len(attached) == 0 {
			continue
		}

		expByIdx := make([]graph.WorkloadExposure, len(attached))
		for i, w := range attached {
			expByIdx[i] = topo.ResolveWorkloadExposure(*w)
		}

		seenRules := make(map[string]struct{})
		for _, rule := range expandedSGRules(topo, sg) {
			if !isPublicExposureCIDRRule(rule) {
				continue
			}
			ruleKey := rule.CanonicalKey()
			if _, dup := seenRules[ruleKey]; dup {
				continue
			}
			wildcard := isWildcardPortRule(rule)
			tier, _ := policy.Classify(rule.Protocol, rule.FromPort, rule.ToPort)
			if !wildcard && tier == model.TierNone {
				continue
			}

			mitigated := true
			var topoWorkloads []string
			var naclNotes []string
			for i, w := range attached {
				exp := expByIdx[i]
				wKey := canonicalWorkloadKey(ctx, w)
				if lbPathExposesRule(exp.LoadBalancerPaths, rule, policy) {
					mitigated = false
					break
				}
				if strings.EqualFold(w.Kind, "eks") && exp.EffectivePublic && rule.Covers("tcp", 6443) {
					mitigated = false
					break
				}
				if !hasDirectPublicExposure(exp) {
					topoWorkloads = append(topoWorkloads, wKey)
					continue
				}
				naclDec := naclDecisionForRule(topo, *w, policy, rule)
				if naclDec.HasNACL && !naclDec.Allowed {
					naclNotes = append(naclNotes, fmt.Sprintf("mitigated by NACL %s (%s)", naclDec.NACLKey, naclDec.Reason))
					continue
				}
				mitigated = false
				break
			}
			if !mitigated {
				continue
			}
			seenRules[ruleKey] = struct{}{}

			slices.Sort(topoWorkloads)
			slices.Sort(naclNotes)
			naclNotes = slices.Compact(naclNotes)

			var note, title string
			switch {
			case len(naclNotes) == 0:
				title = fmt.Sprintf("Topology-mitigated permissive ingress rule (%s)", ruleKey)
				note = fmt.Sprintf("mitigated: all %d attached workload(s) [%s] lack effective public reachability", len(topoWorkloads), strings.Join(topoWorkloads, ", "))
			case len(topoWorkloads) == 0:
				title = fmt.Sprintf("NACL-mitigated permissive ingress rule (%s)", ruleKey)
				note = strings.Join(naclNotes, "; ")
			default:
				title = fmt.Sprintf("Topology- and NACL-mitigated permissive ingress rule (%s)", ruleKey)
				note = fmt.Sprintf("mitigated: workload(s) [%s] lack direct public reachability; %s", strings.Join(topoWorkloads, ", "), strings.Join(naclNotes, "; "))
			}

			severity := model.SeverityInfo
			if wildcard || tier == model.Tier1 {
				severity = model.SeverityLow
			}

			findings = append(findings, model.Finding{
				ID:                 "TT-NET-002",
				Title:              title,
				Severity:           severity,
				VerificationStatus: verification,
				Supersedes:         []string{},
				RelatedFindings:    []string{},
				Resource:           sgResourceRef(ctx, sg),
				Evidence:           buildSGRuleEvidenceBundle(ctx, sg, ruleKey, note, ""),
				Remediation:        fmt.Sprintf("Restrict ingress rule %s to least-privilege source CIDRs or security groups for defense in depth.", ruleKey),
				MatchSGKey:         sgKey,
				MatchRuleKey:       ruleKey,
				MatchResourceKey:   sgKey,
			})
		}
	}

	slices.SortFunc(findings, func(a, b model.Finding) int {
		if c := cmp.Compare(a.MatchSGKey, b.MatchSGKey); c != 0 {
			return c
		}
		return cmp.Compare(a.MatchRuleKey, b.MatchRuleKey)
	})

	return model.CheckResult{
		ID:      "TT-NET-002",
		Status:  model.CheckCompleted,
		Message: fmt.Sprintf("evaluated %d attached security group(s), found %d mitigated rule(s)", len(attachments.sgOrder), len(findings)),
	}, findings
}
