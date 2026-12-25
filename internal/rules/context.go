package rules

import (
	"cmp"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/alexno10/TerraTrack/internal/graph"
	"github.com/alexno10/TerraTrack/internal/ingest/tfplan"
	"github.com/alexno10/TerraTrack/internal/model"
)

const defaultRuntimeMinWindow = 7 * 24 * time.Hour

// EvalContext holds normalized snapshots, topology graphs, mappings, and runtime evidence
// shared across all assurance rules during evaluation.
type EvalContext struct {
	Mode             string
	Declared         *model.LayerSnapshot
	State            *model.LayerSnapshot
	Live             *model.LayerSnapshot
	Runtime          *model.RuntimeEvidence
	Changes          []tfplan.ResourceChange
	Topologies       map[model.Layer]*graph.Topology
	AddressByCloudID map[string]string
	CloudIDByAddress map[string]string
	RuntimeMinWindow time.Duration
	FailedCollectors map[string]string
}

// Rule evaluates a single TerraTrack assurance check against an EvalContext.
type Rule interface {
	ID() string
	Evaluate(ctx *EvalContext) (model.CheckResult, []model.Finding)
}

var nonPublicPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("::/128"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("ff00::/8"),
}

func primarySnapshot(ctx *EvalContext) (*model.LayerSnapshot, model.Layer) {
	if ctx == nil {
		return nil, ""
	}
	if ctx.Live != nil {
		return ctx.Live, model.LayerLive
	}
	if ctx.Declared != nil {
		return ctx.Declared, model.LayerDeclared
	}
	if ctx.State != nil {
		return ctx.State, model.LayerState
	}
	return nil, ""
}

func topologyFor(ctx *EvalContext, snap *model.LayerSnapshot) *graph.Topology {
	if snap == nil {
		return graph.NewTopology(nil)
	}
	if ctx != nil && ctx.Topologies != nil {
		if topo := ctx.Topologies[snap.Layer]; topo != nil {
			return topo
		}
	}
	return graph.NewTopology(snap)
}

func effectiveMinWindow(ctx *EvalContext) time.Duration {
	if ctx != nil && ctx.RuntimeMinWindow > 0 {
		return ctx.RuntimeMinWindow
	}
	return defaultRuntimeMinWindow
}

func resourceAddress(ctx *EvalContext, tfAddr, cloudID string) string {
	if addr := strings.TrimSpace(tfAddr); addr != "" {
		return addr
	}
	if ctx != nil && ctx.AddressByCloudID != nil {
		if cid := strings.TrimSpace(cloudID); cid != "" {
			if addr := strings.TrimSpace(ctx.AddressByCloudID[cid]); addr != "" {
				return addr
			}
		}
	}
	return ""
}

func canonicalWorkloadKey(ctx *EvalContext, w *model.Workload) string {
	if w == nil {
		return ""
	}
	if addr := resourceAddress(ctx, w.TerraformAddress, w.CloudID); addr != "" {
		return addr
	}
	if cid := strings.TrimSpace(w.CloudID); cid != "" {
		return cid
	}
	return strings.TrimSpace(w.LogicalKey)
}

func canonicalSGKey(ctx *EvalContext, sg *model.SecurityGroup) string {
	if sg == nil {
		return ""
	}
	if addr := resourceAddress(ctx, sg.TerraformAddress, sg.CloudID); addr != "" {
		return addr
	}
	if cid := strings.TrimSpace(sg.CloudID); cid != "" {
		return cid
	}
	return strings.TrimSpace(sg.LogicalKey)
}

func workloadResourceType(kind string) string {
	if strings.EqualFold(strings.TrimSpace(kind), "rds") {
		return "aws_db_instance"
	}
	return "aws_instance"
}

func workloadResourceRef(ctx *EvalContext, w *model.Workload) model.ResourceRef {
	return model.ResourceRef{
		TerraformAddress: resourceAddress(ctx, w.TerraformAddress, w.CloudID),
		CloudID:          strings.TrimSpace(w.CloudID),
		Type:             workloadResourceType(w.Kind),
	}
}

func sgResourceRef(ctx *EvalContext, sg *model.SecurityGroup) model.ResourceRef {
	return model.ResourceRef{
		TerraformAddress: resourceAddress(ctx, sg.TerraformAddress, sg.CloudID),
		CloudID:          strings.TrimSpace(sg.CloudID),
		Type:             "aws_security_group",
	}
}

func isWildcardPortRule(rule model.IngressRule) bool {
	proto := model.NormalizeProtocol(rule.Protocol)
	if proto == "all" {
		return true
	}
	return (proto == "tcp" || proto == "udp") && rule.FromPort <= 0 && rule.ToPort >= 65535
}

func isAnyCIDRRule(rule model.IngressRule) bool {
	if rule.TargetType != "cidr_v4" && rule.TargetType != "cidr_v6" {
		return false
	}
	return model.IsAnyCIDR(rule.CanonicalTarget)
}

func isBroadCIDRRule(rule model.IngressRule) bool {
	if rule.TargetType != "cidr_v4" && rule.TargetType != "cidr_v6" {
		return false
	}
	return model.IsBroadCIDR(rule.CanonicalTarget)
}

func prefixContains(outer, inner netip.Prefix) bool {
	outer = outer.Masked()
	inner = inner.Masked()
	if outer.Addr().Is4() != inner.Addr().Is4() {
		return false
	}
	return outer.Bits() <= inner.Bits() && outer.Contains(inner.Addr())
}

func prefixHasPublicIP(raw string) bool {
	p, err := netip.ParsePrefix(strings.TrimSpace(raw))
	if err != nil {
		return false
	}
	p = p.Masked()
	if p.IsSingleIP() {
		return model.IsPublicIP(p.Addr().String())
	}
	if model.IsPublicIP(p.Addr().String()) || p.Bits() == 0 {
		return true
	}
	for _, nonPub := range nonPublicPrefixes {
		if prefixContains(nonPub, p) {
			return false
		}
	}
	return true
}

func buildSGAliasIndex(snap *model.LayerSnapshot) map[string]string {
	index := make(map[string]string)
	if snap == nil {
		return index
	}
	register := func(alias, mapKey string) {
		a := strings.TrimSpace(alias)
		if a == "" {
			return
		}
		if _, exists := index[a]; !exists {
			index[a] = mapKey
		}
	}
	for _, k := range slices.Sorted(maps.Keys(snap.SecurityGroups)) {
		sg := snap.SecurityGroups[k]
		if sg == nil {
			continue
		}
		register(k, k)
		register(sg.LogicalKey, k)
		register(sg.CloudID, k)
		register(sg.TerraformAddress, k)
	}
	return index
}

func attachedSGsForWorkload(ctx *EvalContext, snap *model.LayerSnapshot, sgIndex map[string]string, w *model.Workload) []*model.SecurityGroup {
	if snap == nil || w == nil {
		return nil
	}
	seen := make(map[string]struct{})
	var out []*model.SecurityGroup
	addRef := func(raw string) {
		ref := strings.TrimSpace(raw)
		if ref == "" {
			return
		}
		mapKey, ok := sgIndex[ref]
		if !ok {
			return
		}
		if _, dup := seen[mapKey]; dup {
			return
		}
		seen[mapKey] = struct{}{}
		if sg := snap.SecurityGroups[mapKey]; sg != nil {
			out = append(out, sg)
		}
	}
	for _, sgKey := range w.AttachedSGKeys {
		addRef(sgKey)
	}
	if !strings.EqualFold(w.ENIMatchConfidence, "ambiguous") {
		for _, eni := range w.ResolvedENIs {
			for _, sgID := range eni.SecurityGroupIDs {
				addRef(sgID)
			}
		}
	}
	slices.SortFunc(out, func(a, b *model.SecurityGroup) int {
		return cmp.Compare(canonicalSGKey(ctx, a), canonicalSGKey(ctx, b))
	})
	return out
}

type sgAttachments struct {
	sgOrder       []string
	sgByKey       map[string]*model.SecurityGroup
	workloadsBySG map[string][]*model.Workload
}

func buildSGAttachments(ctx *EvalContext, snap *model.LayerSnapshot) sgAttachments {
	res := sgAttachments{
		sgByKey:       make(map[string]*model.SecurityGroup),
		workloadsBySG: make(map[string][]*model.Workload),
	}
	if snap == nil {
		return res
	}
	sgIndex := buildSGAliasIndex(snap)
	seenWorkload := make(map[string]map[string]struct{})

	for _, wk := range slices.Sorted(maps.Keys(snap.Workloads)) {
		w := snap.Workloads[wk]
		if w == nil {
			continue
		}
		for _, sg := range attachedSGsForWorkload(ctx, snap, sgIndex, w) {
			key := canonicalSGKey(ctx, sg)
			if _, exists := res.sgByKey[key]; !exists {
				res.sgByKey[key] = sg
				res.sgOrder = append(res.sgOrder, key)
				seenWorkload[key] = make(map[string]struct{})
			}
			wKey := canonicalWorkloadKey(ctx, w)
			if _, dup := seenWorkload[key][wKey]; !dup {
				seenWorkload[key][wKey] = struct{}{}
				res.workloadsBySG[key] = append(res.workloadsBySG[key], w)
			}
		}
	}
	slices.Sort(res.sgOrder)
	for _, key := range res.sgOrder {
		slices.SortFunc(res.workloadsBySG[key], func(a, b *model.Workload) int {
			return cmp.Compare(canonicalWorkloadKey(ctx, a), canonicalWorkloadKey(ctx, b))
		})
	}
	return res
}

func findMatchingWorkload(ctx *EvalContext, snap *model.LayerSnapshot, ref *model.Workload) *model.Workload {
	if snap == nil || ref == nil {
		return nil
	}
	wantAddr := resourceAddress(ctx, ref.TerraformAddress, ref.CloudID)
	wantCloud := strings.TrimSpace(ref.CloudID)
	if wantCloud == "" && wantAddr != "" && ctx != nil && ctx.CloudIDByAddress != nil {
		wantCloud = strings.TrimSpace(ctx.CloudIDByAddress[wantAddr])
	}
	wantLogical := strings.TrimSpace(ref.LogicalKey)

	keys := slices.Sorted(maps.Keys(snap.Workloads))
	if wantAddr != "" {
		for _, k := range keys {
			cand := snap.Workloads[k]
			if cand != nil && resourceAddress(ctx, cand.TerraformAddress, cand.CloudID) == wantAddr {
				return cand
			}
		}
	}
	if wantCloud != "" {
		for _, k := range keys {
			cand := snap.Workloads[k]
			if cand != nil && strings.TrimSpace(cand.CloudID) == wantCloud {
				return cand
			}
		}
	}
	if wantLogical != "" {
		for _, k := range keys {
			cand := snap.Workloads[k]
			if cand != nil && strings.TrimSpace(cand.LogicalKey) == wantLogical {
				return cand
			}
		}
	}
	return nil
}

func findMatchingSG(ctx *EvalContext, snap *model.LayerSnapshot, ref *model.SecurityGroup) *model.SecurityGroup {
	if snap == nil || ref == nil {
		return nil
	}
	wantAddr := resourceAddress(ctx, ref.TerraformAddress, ref.CloudID)
	wantCloud := strings.TrimSpace(ref.CloudID)
	if wantCloud == "" && wantAddr != "" && ctx != nil && ctx.CloudIDByAddress != nil {
		wantCloud = strings.TrimSpace(ctx.CloudIDByAddress[wantAddr])
	}
	wantLogical := strings.TrimSpace(ref.LogicalKey)

	keys := slices.Sorted(maps.Keys(snap.SecurityGroups))
	if wantAddr != "" {
		for _, k := range keys {
			cand := snap.SecurityGroups[k]
			if cand != nil && resourceAddress(ctx, cand.TerraformAddress, cand.CloudID) == wantAddr {
				return cand
			}
		}
	}
	if wantCloud != "" {
		for _, k := range keys {
			cand := snap.SecurityGroups[k]
			if cand != nil && strings.TrimSpace(cand.CloudID) == wantCloud {
				return cand
			}
		}
	}
	if wantLogical != "" {
		for _, k := range keys {
			cand := snap.SecurityGroups[k]
			if cand != nil && strings.TrimSpace(cand.LogicalKey) == wantLogical {
				return cand
			}
		}
	}
	return nil
}

func workloadLayerEvidence(ctx *EvalContext, snap *model.LayerSnapshot, ref *model.Workload, proto string, port int, wildcard bool) string {
	if snap == nil {
		return ""
	}
	w := findMatchingWorkload(ctx, snap, ref)
	if w == nil {
		return fmt.Sprintf("not present in %s snapshot", snap.Layer)
	}
	topo := topologyFor(ctx, snap)
	exp := topo.ResolveWorkloadExposure(*w)

	var parts []string
	if strings.EqualFold(w.Kind, "rds") {
		parts = append(parts, fmt.Sprintf("publicly_accessible=%t", w.PubliclyAccessible))
	} else if exp.HasPublicAddressing {
		parts = append(parts, fmt.Sprintf("public addressing (%s)", strings.Join(exp.PublicAddressingReasons, ", ")))
	} else {
		parts = append(parts, "no public addressing")
	}

	if exp.HasPublicSubnet {
		var routeParts []string
		for _, ev := range exp.RouteEvidences {
			if ev.IsPublic {
				routeParts = append(routeParts, fmt.Sprintf("IGW %s via %s", ev.GatewayID, ev.DestinationCIDR))
			}
		}
		slices.Sort(routeParts)
		routeParts = slices.Compact(routeParts)
		subList := strings.Join(exp.PublicSubnetKeys, ", ")
		if len(routeParts) > 0 {
			parts = append(parts, fmt.Sprintf("public subnet(s) [%s] (%s)", subList, strings.Join(routeParts, "; ")))
		} else {
			parts = append(parts, fmt.Sprintf("public subnet(s) [%s]", subList))
		}
	} else {
		parts = append(parts, "private subnet(s) only")
	}

	sgIndex := buildSGAliasIndex(snap)
	var ruleHits []string
	for _, sg := range attachedSGsForWorkload(ctx, snap, sgIndex, w) {
		for _, r := range sg.IngressRules {
			if !isAnyCIDRRule(r) {
				continue
			}
			if wildcard && isWildcardPortRule(r) && model.NormalizeProtocol(r.Protocol) == proto {
				ruleHits = append(ruleHits, fmt.Sprintf("%s allows %s", canonicalSGKey(ctx, sg), r.CanonicalKey()))
			} else if !wildcard && r.Covers(proto, port) {
				ruleHits = append(ruleHits, fmt.Sprintf("%s allows %s", canonicalSGKey(ctx, sg), r.CanonicalKey()))
			}
		}
	}
	slices.Sort(ruleHits)
	ruleHits = slices.Compact(ruleHits)
	if len(ruleHits) > 0 {
		parts = append(parts, strings.Join(ruleHits, "; "))
	} else if len(w.AttachedSGKeys) > 0 {
		parts = append(parts, "no matching open-CIDR SG rule")
	}

	return strings.Join(parts, ", ")
}

func sgRuleLayerEvidence(ctx *EvalContext, snap *model.LayerSnapshot, sgRef *model.SecurityGroup, ruleKey string, note string) string {
	if snap == nil {
		return ""
	}
	sg := findMatchingSG(ctx, snap, sgRef)
	if sg == nil {
		return fmt.Sprintf("not present in %s snapshot", snap.Layer)
	}
	found := false
	for _, r := range sg.IngressRules {
		if r.CanonicalKey() == ruleKey {
			found = true
			break
		}
	}
	sgLabel := canonicalSGKey(ctx, sg)
	if !found {
		return fmt.Sprintf("%s does not contain ingress rule %s", sgLabel, ruleKey)
	}
	if note != "" {
		return fmt.Sprintf("%s permits %s (%s)", sgLabel, ruleKey, note)
	}
	return fmt.Sprintf("%s permits %s", sgLabel, ruleKey)
}

func buildWorkloadEvidenceBundle(ctx *EvalContext, ref *model.Workload, proto string, port int, wildcard bool, runtimeText string) model.EvidenceBundle {
	if ctx == nil {
		return model.EvidenceBundle{Runtime: runtimeText}
	}
	return model.EvidenceBundle{
		Declared: workloadLayerEvidence(ctx, ctx.Declared, ref, proto, port, wildcard),
		State:    workloadLayerEvidence(ctx, ctx.State, ref, proto, port, wildcard),
		Live:     workloadLayerEvidence(ctx, ctx.Live, ref, proto, port, wildcard),
		Runtime:  runtimeText,
	}
}

func buildSGRuleEvidenceBundle(ctx *EvalContext, sgRef *model.SecurityGroup, ruleKey, note, runtimeText string) model.EvidenceBundle {
	if ctx == nil {
		return model.EvidenceBundle{Runtime: runtimeText}
	}
	return model.EvidenceBundle{
		Declared: sgRuleLayerEvidence(ctx, ctx.Declared, sgRef, ruleKey, note),
		State:    sgRuleLayerEvidence(ctx, ctx.State, sgRef, ruleKey, note),
		Live:     sgRuleLayerEvidence(ctx, ctx.Live, sgRef, ruleKey, note),
		Runtime:  runtimeText,
	}
}

func formatDurationHuman(d time.Duration) string {
	if d > 0 && d%(24*time.Hour) == 0 {
		return fmt.Sprintf("%dd", int64(d/(24*time.Hour)))
	}
	return d.String()
}

func sortedIngressRules(rules []model.IngressRule) []model.IngressRule {
	out := slices.Clone(rules)
	slices.SortFunc(out, func(a, b model.IngressRule) int {
		return cmp.Compare(a.CanonicalKey(), b.CanonicalKey())
	})
	return out
}

func isSensitivePort(proto string, port int) bool {
	tier, _ := model.ClassifySensitivePort(proto, port, port)
	return tier != model.TierNone
}

func formatPortLabel(proto string, port int, wildcard bool) string {
	if wildcard {
		return fmt.Sprintf("%s/0-65535", proto)
	}
	return fmt.Sprintf("%s/%d", proto, port)
}
