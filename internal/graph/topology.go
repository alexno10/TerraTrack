package graph

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/alexno10/TerraTrack/internal/model"
)

// PublicRouteEvidence captures why a subnet is or is not publicly routable.
type PublicRouteEvidence struct {
	IsPublic          bool
	RouteTableKey     string
	GatewayID         string
	DestinationCIDR   string
	ViaMainRouteTable bool
}

// WorkloadExposure summarizes subnet reachability and public addressing for a workload.
type WorkloadExposure struct {
	HasPublicSubnet         bool
	PublicSubnetKeys        []string
	HasPublicAddressing     bool
	PublicAddressingReasons []string
	EffectivePublic         bool
	RouteEvidences          []PublicRouteEvidence
}

// FlowCoverageResult reports the best VPC Flow Log coverage match for a workload.
type FlowCoverageResult struct {
	Covered             bool
	MeetsMinWindow      bool
	HasFlowDirection    bool
	HasTCPFlags         bool
	MatchedResourceID   string
	MatchedResourceType string
	Reason              string
}

// Topology indexes normalized VPC resources for reachability and flow-coverage queries.
type Topology struct {
	VPCs           map[string]*model.VPC
	Subnets        map[string]*model.Subnet
	IGWs           map[string]*model.InternetGateway
	RouteTables    map[string]*model.RouteTable
	EIPs           map[string]*model.EIP
	DBSubnetGroups map[string]*model.DBSubnetGroup

	vpcByKey           map[string]*model.VPC
	subnetByKey        map[string]*model.Subnet
	igwByKey           map[string]*model.InternetGateway
	dbSubnetGroupByKey map[string]*model.DBSubnetGroup
}

// NewTopology builds a Topology from a LayerSnapshot, safely handling nil inputs.
func NewTopology(snap *model.LayerSnapshot) *Topology {
	t := &Topology{
		VPCs:               make(map[string]*model.VPC),
		Subnets:            make(map[string]*model.Subnet),
		IGWs:               make(map[string]*model.InternetGateway),
		RouteTables:        make(map[string]*model.RouteTable),
		EIPs:               make(map[string]*model.EIP),
		DBSubnetGroups:     make(map[string]*model.DBSubnetGroup),
		vpcByKey:           make(map[string]*model.VPC),
		subnetByKey:        make(map[string]*model.Subnet),
		igwByKey:           make(map[string]*model.InternetGateway),
		dbSubnetGroupByKey: make(map[string]*model.DBSubnetGroup),
	}
	if snap == nil {
		return t
	}
	if snap.VPCs != nil {
		t.VPCs = snap.VPCs
	}
	if snap.Subnets != nil {
		t.Subnets = snap.Subnets
	}
	if snap.InternetGateways != nil {
		t.IGWs = snap.InternetGateways
	}
	if snap.RouteTables != nil {
		t.RouteTables = snap.RouteTables
	}
	if snap.EIPs != nil {
		t.EIPs = snap.EIPs
	}
	if snap.DBSubnetGroups != nil {
		t.DBSubnetGroups = snap.DBSubnetGroups
	}

	for _, k := range slices.Sorted(maps.Keys(t.VPCs)) {
		v := t.VPCs[k]
		if v == nil {
			continue
		}
		registerAlias(t.vpcByKey, k, v)
		registerAlias(t.vpcByKey, v.LogicalKey, v)
		registerAlias(t.vpcByKey, v.CloudID, v)
	}
	for _, k := range slices.Sorted(maps.Keys(t.Subnets)) {
		s := t.Subnets[k]
		if s == nil {
			continue
		}
		registerAlias(t.subnetByKey, k, s)
		registerAlias(t.subnetByKey, s.LogicalKey, s)
		registerAlias(t.subnetByKey, s.CloudID, s)
	}
	for _, k := range slices.Sorted(maps.Keys(t.IGWs)) {
		igw := t.IGWs[k]
		if igw == nil {
			continue
		}
		registerAlias(t.igwByKey, k, igw)
		registerAlias(t.igwByKey, igw.LogicalKey, igw)
		registerAlias(t.igwByKey, igw.CloudID, igw)
	}
	for _, k := range slices.Sorted(maps.Keys(t.DBSubnetGroups)) {
		g := t.DBSubnetGroups[k]
		if g == nil {
			continue
		}
		registerAlias(t.dbSubnetGroupByKey, k, g)
		registerAlias(t.dbSubnetGroupByKey, g.LogicalKey, g)
		registerAlias(t.dbSubnetGroupByKey, g.Name, g)
	}
	return t
}

// EffectiveRouteTable resolves the route table governing subnetKey and whether
// it was inherited via the VPC main route table.
func (t *Topology) EffectiveRouteTable(subnetKey string) (*model.RouteTable, bool) {
	if t == nil {
		return nil, false
	}
	key := strings.TrimSpace(subnetKey)
	if key == "" {
		return nil, false
	}
	targetCanon := t.canonicalSubnetKey(key)
	aliases := t.subnetAliases(key)
	rtKeys := slices.Sorted(maps.Keys(t.RouteTables))

	for _, rk := range rtKeys {
		rt := t.RouteTables[rk]
		if rt == nil {
			continue
		}
		for _, sk := range rt.SubnetKeys {
			trimmed := strings.TrimSpace(sk)
			if trimmed == "" {
				continue
			}
			if _, ok := aliases[trimmed]; ok || t.canonicalSubnetKey(trimmed) == targetCanon {
				return rt, false
			}
		}
	}

	sub := t.subnetByKey[key]
	if sub == nil || strings.TrimSpace(sub.VPCKey) == "" {
		return nil, false
	}
	subVPCAliases := t.vpcAliases(sub.VPCKey)
	for _, rk := range rtKeys {
		rt := t.RouteTables[rk]
		if rt == nil || !rt.IsMain {
			continue
		}
		if setsIntersect(subVPCAliases, t.vpcAliases(rt.VPCKey)) {
			return rt, true
		}
	}
	return nil, false
}

// IsPublicSubnet reports whether subnetKey has an active default route (0.0.0.0/0 or ::/0)
// targeting a non-egress-only Internet Gateway.
func (t *Topology) IsPublicSubnet(subnetKey string) PublicRouteEvidence {
	rt, viaMain := t.EffectiveRouteTable(subnetKey)
	if rt == nil {
		return PublicRouteEvidence{}
	}
	ev, _ := t.findPublicDefaultRoute(rt, viaMain, "")
	return ev
}

// ResolveWorkloadExposure computes subnet reachability, public addressing, and
// effective public exposure for w.
func (t *Topology) ResolveWorkloadExposure(w model.Workload) WorkloadExposure {
	var exp WorkloadExposure
	if t == nil {
		return exp
	}

	subnetKeys := t.workloadSubnetKeys(w)
	anyV4PublicSubnet := false
	anyV6PublicSubnet := false
	mapPublicIPOnLaunchAny := false
	mapPublicIPOnLaunchPublicV4 := false
	ipv6IGWAssignOnCreate := false

	for _, sk := range subnetKeys {
		ev := t.IsPublicSubnet(sk)
		exp.RouteEvidences = append(exp.RouteEvidences, ev)
		if ev.IsPublic {
			exp.HasPublicSubnet = true
			exp.PublicSubnetKeys = append(exp.PublicSubnetKeys, sk)
		}
		subHasV4, subHasV6 := t.subnetRouteFamilies(sk)
		if subHasV4 {
			anyV4PublicSubnet = true
		}
		if subHasV6 {
			anyV6PublicSubnet = true
		}
		sub := t.subnetByKey[sk]
		if sub != nil {
			if sub.MapPublicIPOnLaunch {
				mapPublicIPOnLaunchAny = true
				if subHasV4 {
					mapPublicIPOnLaunchPublicV4 = true
				}
			}
			if sub.AssignIPv6OnCreation && subHasV6 {
				ipv6IGWAssignOnCreate = true
			}
		}
	}

	addReason := func(reason string) {
		if !slices.Contains(exp.PublicAddressingReasons, reason) {
			exp.PublicAddressingReasons = append(exp.PublicAddressingReasons, reason)
		}
	}

	effectivePublic := false
	if strings.EqualFold(w.Kind, "rds") {
		if w.PubliclyAccessible {
			addReason("publicly_accessible")
			effectivePublic = exp.HasPublicSubnet
		}
	} else {
		if strings.TrimSpace(w.PublicIP) != "" {
			addReason("public_ip")
			if anyV4PublicSubnet {
				effectivePublic = true
			}
		}
		if w.AssociatePublicIP != nil && *w.AssociatePublicIP {
			addReason("associate_public_ip_address")
			if anyV4PublicSubnet {
				effectivePublic = true
			}
		}
		if t.hasInstanceEIPAssociation(w) {
			addReason("eip_association")
			if anyV4PublicSubnet {
				effectivePublic = true
			}
		}
		for _, eni := range usableENIs(w) {
			eniHasV4, eniHasV6 := anyV4PublicSubnet, anyV6PublicSubnet
			if strings.TrimSpace(eni.SubnetID) != "" {
				eniHasV4, eniHasV6 = t.subnetRouteFamilies(eni.SubnetID)
			}
			if strings.TrimSpace(eni.PublicIP) != "" {
				addReason("eni_public_ip")
				if eniHasV4 {
					effectivePublic = true
				}
			}
			if t.hasENIEIPAssociation(eni.ID) {
				addReason("eip_association")
				if eniHasV4 {
					effectivePublic = true
				}
			}
			if hasPublicIPv6Addr(eni.IPv6Addresses) && eniHasV6 {
				addReason("ipv6_igw_routed")
				effectivePublic = true
			}
		}
		if w.OriginLayer != model.LayerLive && w.AssociatePublicIP == nil && mapPublicIPOnLaunchAny {
			addReason("map_public_ip_on_launch")
			if mapPublicIPOnLaunchPublicV4 {
				effectivePublic = true
			}
		}
		if hasPublicIPv6Addr(w.IPv6Addresses) && anyV6PublicSubnet {
			addReason("ipv6_igw_routed")
			effectivePublic = true
		}
		if w.OriginLayer != model.LayerLive && ipv6IGWAssignOnCreate {
			addReason("ipv6_igw_routed")
			effectivePublic = true
		}
	}

	exp.HasPublicAddressing = len(exp.PublicAddressingReasons) > 0
	exp.EffectivePublic = effectivePublic
	return exp
}

// EvaluateFlowCoverage evaluates active ALL/ACCEPT VPC Flow Log coverage for w
// with hierarchy ENI > Subnet > VPC, preferring coverages that satisfy minWindow/windowStart.
func (t *Topology) EvaluateFlowCoverage(w model.Workload, coverages []model.FlowLogCoverage, minWindow time.Duration, windowStart time.Time) FlowCoverageResult {
	eniIDs := make(map[string]struct{})
	for _, eni := range usableENIs(w) {
		if id := strings.TrimSpace(eni.ID); id != "" {
			eniIDs[id] = struct{}{}
		}
	}

	subnetIDs := make(map[string]struct{})
	vpcIDs := make(map[string]struct{})
	if t != nil {
		for k := range t.vpcAliases(w.VPCKey) {
			vpcIDs[k] = struct{}{}
		}
		for _, sk := range t.workloadSubnetKeys(w) {
			for k := range t.subnetAliases(sk) {
				subnetIDs[k] = struct{}{}
			}
			if sub := t.subnetByKey[sk]; sub != nil {
				for k := range t.vpcAliases(sub.VPCKey) {
					vpcIDs[k] = struct{}{}
				}
			}
		}
	} else {
		if k := strings.TrimSpace(w.VPCKey); k != "" {
			vpcIDs[k] = struct{}{}
		}
		for _, sk := range w.SubnetKeys {
			if k := strings.TrimSpace(sk); k != "" {
				subnetIDs[k] = struct{}{}
			}
		}
	}

	if len(eniIDs) == 0 && len(subnetIDs) == 0 && len(vpcIDs) == 0 {
		return FlowCoverageResult{
			Covered: false,
			Reason:  "workload has no ENI, subnet, or VPC identifiers to match flow log coverage",
		}
	}

	var best *coverageCandidate
	var rejectNote *coverageCandidate
	var inactiveNote *coverageCandidate

	for _, cov := range coverages {
		rtype := strings.ToLower(strings.TrimSpace(cov.ResourceType))
		rid := strings.TrimSpace(cov.ResourceID)
		if rid == "" {
			continue
		}
		rank, matched := matchCoverageTarget(rtype, rid, eniIDs, subnetIDs, vpcIDs)
		if !matched {
			continue
		}
		trafficType := strings.ToUpper(strings.TrimSpace(cov.TrafficType))
		if !cov.Active {
			if inactiveNote == nil || rank > inactiveNote.rank || (rank == inactiveNote.rank && rid < strings.TrimSpace(inactiveNote.cov.ResourceID)) {
				inactiveNote = &coverageCandidate{cov: cov, rtype: rtype, rank: rank}
			}
			continue
		}
		if trafficType != "ALL" && trafficType != "ACCEPT" {
			if rejectNote == nil || rank > rejectNote.rank || (rank == rejectNote.rank && rid < strings.TrimSpace(rejectNote.cov.ResourceID)) {
				rejectNote = &coverageCandidate{cov: cov, rtype: rtype, trafficType: trafficType, rank: rank}
			}
			continue
		}

		meetsMinWindow := cov.CreatedAt == nil || windowStart.IsZero() || !cov.CreatedAt.After(windowStart)
		featureScore := 0
		if cov.HasFlowDirection {
			featureScore++
		}
		if cov.HasTCPFlags {
			featureScore++
		}
		trafficScore := 1
		if trafficType == "ALL" {
			trafficScore = 2
		}
		cand := &coverageCandidate{
			cov:            cov,
			rtype:          rtype,
			trafficType:    trafficType,
			meetsMinWindow: meetsMinWindow,
			rank:           rank,
			featureScore:   featureScore,
			trafficScore:   trafficScore,
		}
		if best == nil || isBetterCoverage(cand, best) {
			best = cand
		}
	}

	if best == nil {
		if rejectNote != nil {
			return FlowCoverageResult{
				Covered: false,
				Reason:  fmt.Sprintf("matching %s flow log on %s only captures %s traffic (ALL or ACCEPT required)", rejectNote.rtype, strings.TrimSpace(rejectNote.cov.ResourceID), rejectNote.trafficType),
			}
		}
		if inactiveNote != nil {
			return FlowCoverageResult{
				Covered: false,
				Reason:  fmt.Sprintf("matching %s flow log on %s is inactive", inactiveNote.rtype, strings.TrimSpace(inactiveNote.cov.ResourceID)),
			}
		}
		return FlowCoverageResult{
			Covered: false,
			Reason:  "no active ALL or ACCEPT VPC flow log covers workload ENI, subnet, or VPC",
		}
	}

	rid := strings.TrimSpace(best.cov.ResourceID)
	reason := fmt.Sprintf("covered by active %s flow log on %s (%s)", best.trafficType, rid, best.rtype)
	if !best.meetsMinWindow && best.cov.CreatedAt != nil {
		reason = fmt.Sprintf(
			"covered by active %s flow log on %s (%s), but created_at %s is newer than window start %s (min window %s not met)",
			best.trafficType,
			rid,
			best.rtype,
			best.cov.CreatedAt.UTC().Format(time.RFC3339),
			windowStart.UTC().Format(time.RFC3339),
			minWindow,
		)
	}
	return FlowCoverageResult{
		Covered:             true,
		MeetsMinWindow:      best.meetsMinWindow,
		HasFlowDirection:    best.cov.HasFlowDirection,
		HasTCPFlags:         best.cov.HasTCPFlags,
		MatchedResourceID:   rid,
		MatchedResourceType: best.rtype,
		Reason:              reason,
	}
}

func (t *Topology) subnetRouteFamilies(subnetKey string) (hasIPv4, hasIPv6 bool) {
	rt, viaMain := t.EffectiveRouteTable(subnetKey)
	if rt == nil {
		return false, false
	}
	_, hasIPv4 = t.findPublicDefaultRoute(rt, viaMain, "0.0.0.0/0")
	_, hasIPv6 = t.findPublicDefaultRoute(rt, viaMain, "::/0")
	return hasIPv4, hasIPv6
}

func (t *Topology) findPublicDefaultRoute(rt *model.RouteTable, viaMain bool, wantDest string) (PublicRouteEvidence, bool) {
	rtKey := strings.TrimSpace(rt.LogicalKey)
	if rtKey == "" {
		rtKey = strings.TrimSpace(rt.CloudID)
	}
	for _, route := range rt.Routes {
		state := strings.ToLower(strings.TrimSpace(route.State))
		if state != "" && state != "active" {
			continue
		}
		if !model.IsAnyCIDR(route.DestinationCIDR) {
			continue
		}
		dest, err := model.NormalizeCIDR(route.DestinationCIDR)
		if err != nil {
			continue
		}
		if wantDest != "" && dest != wantDest {
			continue
		}
		gwID := strings.TrimSpace(route.GatewayID)
		if !t.isInternetGateway(gwID) {
			continue
		}
		return PublicRouteEvidence{
			IsPublic:          true,
			RouteTableKey:     rtKey,
			GatewayID:         gwID,
			DestinationCIDR:   dest,
			ViaMainRouteTable: viaMain,
		}, true
	}
	return PublicRouteEvidence{
		IsPublic:          false,
		RouteTableKey:     rtKey,
		ViaMainRouteTable: viaMain,
	}, false
}

func (t *Topology) isInternetGateway(rawGWID string) bool {
	gwID := strings.TrimSpace(rawGWID)
	if gwID == "" {
		return false
	}
	if strings.HasPrefix(strings.ToLower(gwID), "eigw-") {
		return false
	}
	if igw, ok := t.igwByKey[gwID]; ok {
		if igw.IsEgressOnly {
			return false
		}
		return !strings.HasPrefix(strings.ToLower(strings.TrimSpace(igw.CloudID)), "eigw-")
	}
	return strings.HasPrefix(strings.ToLower(gwID), "igw-")
}

func (t *Topology) workloadSubnetKeys(w model.Workload) []string {
	var raw []string
	if strings.EqualFold(w.Kind, "rds") {
		if strings.EqualFold(w.ENIMatchConfidence, "exact") && len(w.ResolvedENIs) > 0 {
			for _, eni := range w.ResolvedENIs {
				raw = append(raw, eni.SubnetID)
			}
		} else {
			raw = append(raw, w.SubnetKeys...)
			if grpName := strings.TrimSpace(w.DBSubnetGroupName); grpName != "" {
				if grp, ok := t.dbSubnetGroupByKey[grpName]; ok {
					raw = append(raw, grp.SubnetKeys...)
				}
			}
		}
	} else {
		raw = append(raw, w.SubnetKeys...)
		for _, eni := range usableENIs(w) {
			raw = append(raw, eni.SubnetID)
		}
	}

	seen := make(map[string]struct{}, len(raw))
	var out []string
	for _, sk := range raw {
		canon := t.canonicalSubnetKey(sk)
		if canon == "" {
			continue
		}
		if _, ok := seen[canon]; ok {
			continue
		}
		seen[canon] = struct{}{}
		out = append(out, canon)
	}
	slices.Sort(out)
	return out
}

func (t *Topology) hasInstanceEIPAssociation(w model.Workload) bool {
	instanceIDs := make(map[string]struct{})
	for _, id := range []string{w.LogicalKey, w.CloudID, w.TerraformAddress} {
		if trimmed := strings.TrimSpace(id); trimmed != "" {
			instanceIDs[trimmed] = struct{}{}
		}
	}
	for _, k := range slices.Sorted(maps.Keys(t.EIPs)) {
		eip := t.EIPs[k]
		if eip == nil {
			continue
		}
		if inst := strings.TrimSpace(eip.InstanceKey); inst != "" {
			if _, ok := instanceIDs[inst]; ok {
				return true
			}
		}
	}
	return false
}

func (t *Topology) hasENIEIPAssociation(eniID string) bool {
	id := strings.TrimSpace(eniID)
	if id == "" {
		return false
	}
	for _, k := range slices.Sorted(maps.Keys(t.EIPs)) {
		eip := t.EIPs[k]
		if eip == nil {
			continue
		}
		if strings.TrimSpace(eip.ENIKey) == id {
			return true
		}
	}
	return false
}

func usableENIs(w model.Workload) []model.ENI {
	if strings.EqualFold(w.ENIMatchConfidence, "ambiguous") {
		return nil
	}
	return w.ResolvedENIs
}

func (t *Topology) canonicalSubnetKey(raw string) string {
	key := strings.TrimSpace(raw)
	if key == "" {
		return ""
	}
	if sub, ok := t.subnetByKey[key]; ok {
		if lk := strings.TrimSpace(sub.LogicalKey); lk != "" {
			return lk
		}
		if cid := strings.TrimSpace(sub.CloudID); cid != "" {
			return cid
		}
	}
	return key
}

func (t *Topology) subnetAliases(raw string) map[string]struct{} {
	out := make(map[string]struct{})
	key := strings.TrimSpace(raw)
	if key == "" {
		return out
	}
	out[key] = struct{}{}
	if sub, ok := t.subnetByKey[key]; ok {
		if lk := strings.TrimSpace(sub.LogicalKey); lk != "" {
			out[lk] = struct{}{}
		}
		if cid := strings.TrimSpace(sub.CloudID); cid != "" {
			out[cid] = struct{}{}
		}
	}
	return out
}

func (t *Topology) vpcAliases(raw string) map[string]struct{} {
	out := make(map[string]struct{})
	key := strings.TrimSpace(raw)
	if key == "" {
		return out
	}
	out[key] = struct{}{}
	if vpc, ok := t.vpcByKey[key]; ok {
		if lk := strings.TrimSpace(vpc.LogicalKey); lk != "" {
			out[lk] = struct{}{}
		}
		if cid := strings.TrimSpace(vpc.CloudID); cid != "" {
			out[cid] = struct{}{}
		}
	}
	return out
}

func registerAlias[T any](index map[string]T, rawKey string, val T) {
	key := strings.TrimSpace(rawKey)
	if key == "" {
		return
	}
	if _, exists := index[key]; !exists {
		index[key] = val
	}
}

func setsIntersect(a, b map[string]struct{}) bool {
	for k := range a {
		if _, ok := b[k]; ok {
			return true
		}
	}
	return false
}

func hasPublicIPv6Addr(addrs []string) bool {
	for _, addr := range addrs {
		if model.IsPublicIP(addr) {
			return true
		}
	}
	return false
}

func matchCoverageTarget(rtype, rid string, eniIDs, subnetIDs, vpcIDs map[string]struct{}) (int, bool) {
	switch rtype {
	case "eni":
		_, ok := eniIDs[rid]
		return 3, ok
	case "subnet":
		_, ok := subnetIDs[rid]
		return 2, ok
	case "vpc":
		_, ok := vpcIDs[rid]
		return 1, ok
	default:
		return 0, false
	}
}

type coverageCandidate struct {
	cov            model.FlowLogCoverage
	rtype          string
	trafficType    string
	meetsMinWindow bool
	rank           int
	featureScore   int
	trafficScore   int
}

func isBetterCoverage(a, b *coverageCandidate) bool {
	if a.meetsMinWindow != b.meetsMinWindow {
		return a.meetsMinWindow
	}
	if a.rank != b.rank {
		return a.rank > b.rank
	}
	if a.featureScore != b.featureScore {
		return a.featureScore > b.featureScore
	}
	if a.trafficScore != b.trafficScore {
		return a.trafficScore > b.trafficScore
	}
	return strings.TrimSpace(a.cov.ResourceID) < strings.TrimSpace(b.cov.ResourceID)
}
