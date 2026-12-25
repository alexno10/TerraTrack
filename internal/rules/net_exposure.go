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

type sensitivePortEntry struct {
	port int
	tier model.PortTier
}

// Mirrors internal/model/netutil.go sensitive port definitions so mixed ranges
// retain both Tier 1 and Tier 2 ports with each port's exact tier.
var allSensitivePorts = []sensitivePortEntry{
	{21, model.Tier2},
	{22, model.Tier2},
	{23, model.Tier1},
	{445, model.Tier2},
	{1433, model.Tier1},
	{1521, model.Tier1},
	{2049, model.Tier2},
	{2375, model.Tier1},
	{3306, model.Tier1},
	{3389, model.Tier1},
	{5432, model.Tier1},
	{5985, model.Tier1},
	{5986, model.Tier1},
	{6379, model.Tier1},
	{6443, model.Tier2},
	{9200, model.Tier1},
	{11211, model.Tier1},
	{27017, model.Tier1},
}

func sensitivePortsCoveredByRule(rule model.IngressRule) []sensitivePortEntry {
	proto := model.NormalizeProtocol(rule.Protocol)
	if (proto != "tcp" && proto != "udp") || rule.FromPort > rule.ToPort {
		return nil
	}
	var out []sensitivePortEntry
	for _, sp := range allSensitivePorts {
		if rule.FromPort <= sp.port && sp.port <= rule.ToPort {
			out = append(out, sp)
		}
	}
	return out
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
}

func exposedTargetsForWorkload(ctx *EvalContext, snap *model.LayerSnapshot, topo *graph.Topology, sgIndex map[string]string, w *model.Workload) (graph.WorkloadExposure, []exposedTarget) {
	exp := topo.ResolveWorkloadExposure(*w)
	if !exp.EffectivePublic {
		return exp, nil
	}

	var allWildcardSources []ruleSource
	protoWildcardSources := make(map[string][]ruleSource)
	byProtoPort := make(map[string]exposedTarget)

	for _, sg := range attachedSGsForWorkload(ctx, snap, sgIndex, w) {
		for _, rule := range sortedIngressRules(sg.IngressRules) {
			if !isAnyCIDRRule(rule) {
				continue
			}
			proto := model.NormalizeProtocol(rule.Protocol)
			if isWildcardPortRule(rule) {
				src := ruleSource{sg: sg, rule: rule}
				if proto == "all" {
					allWildcardSources = append(allWildcardSources, src)
				} else {
					protoWildcardSources[proto] = append(protoWildcardSources[proto], src)
				}
				continue
			}

			for _, sp := range sensitivePortsCoveredByRule(rule) {
				key := fmt.Sprintf("%s:%05d", proto, sp.port)
				if existing, ok := byProtoPort[key]; !ok || sp.tier == model.Tier1 && existing.tier != model.Tier1 {
					byProtoPort[key] = exposedTarget{
						workload: w,
						sg:       sg,
						rule:     rule,
						protocol: proto,
						port:     sp.port,
						wildcard: false,
						tier:     sp.tier,
					}
				}
			}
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
			ruleKey := t.rule.CanonicalKey()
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
				Remediation:        net001Remediation(w.Kind, portLabel),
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

func net001Remediation(kind, portLabel string) string {
	if strings.EqualFold(kind, "rds") {
		return fmt.Sprintf("Set publicly_accessible = false, place the DB subnet group in private subnets, and restrict security group ingress on %s to trusted application sources.", portLabel)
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

		anyPublic := false
		wLabels := make([]string, 0, len(attached))
		for _, w := range attached {
			exp := topo.ResolveWorkloadExposure(*w)
			if exp.EffectivePublic {
				anyPublic = true
				break
			}
			wLabels = append(wLabels, canonicalWorkloadKey(ctx, w))
		}
		if anyPublic {
			continue
		}
		slices.Sort(wLabels)
		note := fmt.Sprintf("mitigated: all %d attached workload(s) [%s] lack effective public reachability", len(wLabels), strings.Join(wLabels, ", "))

		seenRules := make(map[string]struct{})
		for _, rule := range sortedIngressRules(sg.IngressRules) {
			if !isAnyCIDRRule(rule) {
				continue
			}
			ruleKey := rule.CanonicalKey()
			if _, dup := seenRules[ruleKey]; dup {
				continue
			}
			wildcard := isWildcardPortRule(rule)
			tier, _ := model.ClassifySensitivePort(rule.Protocol, rule.FromPort, rule.ToPort)
			if !wildcard && tier == model.TierNone {
				continue
			}
			seenRules[ruleKey] = struct{}{}

			severity := model.SeverityInfo
			if wildcard || tier == model.Tier1 {
				severity = model.SeverityLow
			}

			findings = append(findings, model.Finding{
				ID:                 "TT-NET-002",
				Title:              fmt.Sprintf("Topology-mitigated permissive ingress rule (%s)", ruleKey),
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
