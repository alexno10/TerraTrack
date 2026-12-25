package rules

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/alexno10/TerraTrack/internal/model"
)

type obsGapGroup struct {
	ref       model.ResourceRef
	key       string
	workloads []string
	reasons   []string
}

func findVPCByKey(snap *model.LayerSnapshot, rawKey string) *model.VPC {
	if snap == nil {
		return nil
	}
	want := strings.TrimSpace(rawKey)
	if want == "" {
		return nil
	}
	if v := snap.VPCs[want]; v != nil {
		return v
	}
	for _, k := range slices.Sorted(maps.Keys(snap.VPCs)) {
		v := snap.VPCs[k]
		if v == nil {
			continue
		}
		if strings.TrimSpace(v.CloudID) == want || strings.TrimSpace(v.LogicalKey) == want || strings.TrimSpace(v.TerraformAddress) == want {
			return v
		}
	}
	return nil
}

func findSubnetByKey(snap *model.LayerSnapshot, rawKey string) *model.Subnet {
	if snap == nil {
		return nil
	}
	want := strings.TrimSpace(rawKey)
	if want == "" {
		return nil
	}
	if s := snap.Subnets[want]; s != nil {
		return s
	}
	for _, k := range slices.Sorted(maps.Keys(snap.Subnets)) {
		s := snap.Subnets[k]
		if s == nil {
			continue
		}
		if strings.TrimSpace(s.CloudID) == want || strings.TrimSpace(s.LogicalKey) == want || strings.TrimSpace(s.TerraformAddress) == want {
			return s
		}
	}
	return nil
}

func resolveVPCResourceRef(ctx *EvalContext, primary *model.LayerSnapshot, vpcKey string) (model.ResourceRef, string) {
	var addr, cloudID string
	for _, snap := range []*model.LayerSnapshot{primary, ctx.Declared, ctx.State} {
		v := findVPCByKey(snap, vpcKey)
		if v == nil {
			continue
		}
		if addr == "" {
			addr = resourceAddress(ctx, v.TerraformAddress, v.CloudID)
		}
		if cloudID == "" {
			cloudID = strings.TrimSpace(v.CloudID)
		}
	}
	if cloudID == "" {
		cloudID = strings.TrimSpace(vpcKey)
	}
	if addr == "" {
		addr = resourceAddress(ctx, "", cloudID)
	}
	key := addr
	if key == "" {
		key = cloudID
	}
	return model.ResourceRef{
		TerraformAddress: addr,
		CloudID:          cloudID,
		Type:             "aws_vpc",
	}, key
}

func resolveSubnetResourceRef(ctx *EvalContext, primary *model.LayerSnapshot, subnetKey string) (model.ResourceRef, string) {
	var addr, cloudID string
	for _, snap := range []*model.LayerSnapshot{primary, ctx.Declared, ctx.State} {
		s := findSubnetByKey(snap, subnetKey)
		if s == nil {
			continue
		}
		if addr == "" {
			addr = resourceAddress(ctx, s.TerraformAddress, s.CloudID)
		}
		if cloudID == "" {
			cloudID = strings.TrimSpace(s.CloudID)
		}
	}
	if cloudID == "" {
		cloudID = strings.TrimSpace(subnetKey)
	}
	if addr == "" {
		addr = resourceAddress(ctx, "", cloudID)
	}
	key := addr
	if key == "" {
		key = cloudID
	}
	return model.ResourceRef{
		TerraformAddress: addr,
		CloudID:          cloudID,
		Type:             "aws_subnet",
	}, key
}

func workloadFlowGapTarget(ctx *EvalContext, snap *model.LayerSnapshot, w *model.Workload) (groupID string, ref model.ResourceRef, matchKey string) {
	if vpcKey := strings.TrimSpace(w.VPCKey); vpcKey != "" {
		ref, key := resolveVPCResourceRef(ctx, snap, vpcKey)
		return "vpc:" + key, ref, key
	}

	var subnetKeys []string
	for _, sk := range w.SubnetKeys {
		if trimmed := strings.TrimSpace(sk); trimmed != "" {
			subnetKeys = append(subnetKeys, trimmed)
		}
	}
	if !strings.EqualFold(w.ENIMatchConfidence, "ambiguous") {
		for _, eni := range w.ResolvedENIs {
			if trimmed := strings.TrimSpace(eni.SubnetID); trimmed != "" {
				subnetKeys = append(subnetKeys, trimmed)
			}
		}
	}
	slices.Sort(subnetKeys)
	subnetKeys = slices.Compact(subnetKeys)

	for _, sk := range subnetKeys {
		if sub := findSubnetByKey(snap, sk); sub != nil {
			if vpcKey := strings.TrimSpace(sub.VPCKey); vpcKey != "" {
				ref, key := resolveVPCResourceRef(ctx, snap, vpcKey)
				return "vpc:" + key, ref, key
			}
		}
	}
	if len(subnetKeys) > 0 {
		ref, key := resolveSubnetResourceRef(ctx, snap, subnetKeys[0])
		return "subnet:" + key, ref, key
	}
	ref, key := resolvedWorkloadResourceRef(ctx, w)
	return "workload:" + key, ref, key
}

type ttObs001 struct{}

func NewTTOBS001() Rule {
	return ttObs001{}
}

func (ttObs001) ID() string { return "TT-OBS-001" }

func (ttObs001) Evaluate(ctx *EvalContext) (model.CheckResult, []model.Finding) {
	if ctx == nil || (ctx.Live == nil && ctx.Runtime == nil) {
		return model.CheckResult{
			ID:      "TT-OBS-001",
			Status:  model.CheckSkipped,
			Message: "live AWS or runtime evidence not provided",
		}, nil
	}

	snap, _ := primarySnapshot(ctx)
	if snap == nil || len(snap.Workloads) == 0 {
		return model.CheckResult{
			ID:      "TT-OBS-001",
			Status:  model.CheckNotApplicable,
			Message: "no workloads in scope",
		}, nil
	}

	topo := topologyFor(ctx, snap)
	coverages := mergedFlowLogCoverages(ctx)
	groups := make(map[string]*obsGapGroup)

	for _, wk := range slices.Sorted(maps.Keys(snap.Workloads)) {
		w := snap.Workloads[wk]
		if w == nil {
			continue
		}
		cov := topo.EvaluateFlowCoverage(*w, coverages, 0, time.Time{})
		if cov.Covered {
			continue
		}
		groupID, ref, key := workloadFlowGapTarget(ctx, snap, w)
		g, exists := groups[groupID]
		if !exists {
			g = &obsGapGroup{
				ref: ref,
				key: key,
			}
			groups[groupID] = g
		}
		wKey := canonicalWorkloadKey(ctx, w)
		if !slices.Contains(g.workloads, wKey) {
			g.workloads = append(g.workloads, wKey)
		}
		if reason := strings.TrimSpace(cov.Reason); reason != "" && !slices.Contains(g.reasons, reason) {
			g.reasons = append(g.reasons, reason)
		}
	}

	var findings []model.Finding
	for _, groupID := range slices.Sorted(maps.Keys(groups)) {
		g := groups[groupID]
		slices.Sort(g.workloads)
		slices.Sort(g.reasons)
		msg := fmt.Sprintf("affected workload(s) [%s]: %s", strings.Join(g.workloads, ", "), strings.Join(g.reasons, "; "))
		ev := model.EvidenceBundle{}
		if ctx.Live != nil {
			ev.Live = msg
		}
		if ctx.Runtime != nil {
			ev.Runtime = msg
		}

		findings = append(findings, model.Finding{
			ID:                 "TT-OBS-001",
			Title:              fmt.Sprintf("Missing active VPC Flow Log coverage for %s", g.key),
			Severity:           model.SeverityMedium,
			VerificationStatus: model.VerificationConfirmed,
			Supersedes:         []string{},
			RelatedFindings:    []string{},
			Resource:           g.ref,
			Evidence:           ev,
			Remediation:        "Enable an active VPC Flow Log with traffic_type set to ALL or ACCEPT covering the VPC (or affected subnets) to establish runtime network visibility.",
			MatchResourceKey:   g.key,
		})
	}

	slices.SortFunc(findings, func(a, b model.Finding) int {
		return cmp.Compare(a.MatchResourceKey, b.MatchResourceKey)
	})

	return model.CheckResult{
		ID:      "TT-OBS-001",
		Status:  model.CheckCompleted,
		Message: fmt.Sprintf("evaluated %d workload(s), found %d flow log coverage gap(s)", len(snap.Workloads), len(findings)),
	}, findings
}

// AllRules returns all TerraTrack assurance rules in deterministic sorted ID order.
func AllRules() []Rule {
	return []Rule{
		NewTTDRIFT001(),
		NewTTDRIFT002(),
		NewTTDRIFT003(),
		NewTTNET001(),
		NewTTNET002(),
		NewTTNET003(),
		NewTTNET004(),
		NewTTOBS001(),
	}
}
