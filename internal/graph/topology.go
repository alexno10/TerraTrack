package graph

import (
	"cmp"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/alexno10/TerraTrack/internal/model"
)

const naclEphemeralReturnPort = 49152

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

var rfc1918Prefixes = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
}

// PublicRouteEvidence captures why a subnet is or is not publicly routable.
type PublicRouteEvidence struct {
	IsPublic          bool
	RouteTableKey     string
	GatewayID         string
	DestinationCIDR   string
	ViaMainRouteTable bool
}

// NACLDecision captures the outcome of evaluating a subnet or workload Network ACL.
type NACLDecision struct {
	HasNACL           bool
	Allowed           bool
	NACLKey           string
	MatchedRuleNumber int
	Direction         string // "ingress" | "egress"
	Reason            string
}

// LoadBalancerPath describes a verified internet-facing load balancer forwarding path to a workload.
type LoadBalancerPath struct {
	LoadBalancerKey  string
	LoadBalancerName string
	LoadBalancerType string // "application" | "network"
	ListenerPort     int
	ListenerProtocol string // "tcp" | "udp" | "all"
	TargetGroupKey   string
	TargetPort       int
	TargetProtocol   string // "tcp" | "udp" | "all"
	LBPublicSubnets  []string
	ViaLBSGKeys      []string
	MatchedTargetID  string
}

// WorkloadExposure summarizes subnet reachability and public addressing for a workload.
type WorkloadExposure struct {
	HasPublicSubnet         bool
	PublicSubnetKeys        []string
	HasPublicAddressing     bool
	PublicAddressingReasons []string
	EffectivePublic         bool
	RouteEvidences          []PublicRouteEvidence
	LoadBalancerPaths       []LoadBalancerPath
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
	VPCs               map[string]*model.VPC
	Subnets            map[string]*model.Subnet
	IGWs               map[string]*model.InternetGateway
	RouteTables        map[string]*model.RouteTable
	NetworkACLs        map[string]*model.NetworkACL
	ManagedPrefixLists map[string]*model.ManagedPrefixList
	LoadBalancers      map[string]*model.LoadBalancer
	TargetGroups       map[string]*model.TargetGroup
	SecurityGroups     map[string]*model.SecurityGroup
	EIPs               map[string]*model.EIP
	DBSubnetGroups     map[string]*model.DBSubnetGroup

	vpcByKey           map[string]*model.VPC
	subnetByKey        map[string]*model.Subnet
	igwByKey           map[string]*model.InternetGateway
	dbSubnetGroupByKey map[string]*model.DBSubnetGroup
	naclByKey          map[string]*model.NetworkACL
	prefixListByKey    map[string]*model.ManagedPrefixList
	lbByKey            map[string]*model.LoadBalancer
	targetGroupByKey   map[string]*model.TargetGroup
	sgByKey            map[string]*model.SecurityGroup

	naclMapKey        map[*model.NetworkACL]string
	prefixListMapKey  map[*model.ManagedPrefixList]string
	lbMapKey          map[*model.LoadBalancer]string
	targetGroupMapKey map[*model.TargetGroup]string
	sgMapKey          map[*model.SecurityGroup]string
}

// NewTopology builds a Topology from a LayerSnapshot, safely handling nil inputs.
func NewTopology(snap *model.LayerSnapshot) *Topology {
	t := &Topology{
		VPCs:               make(map[string]*model.VPC),
		Subnets:            make(map[string]*model.Subnet),
		IGWs:               make(map[string]*model.InternetGateway),
		RouteTables:        make(map[string]*model.RouteTable),
		NetworkACLs:        make(map[string]*model.NetworkACL),
		ManagedPrefixLists: make(map[string]*model.ManagedPrefixList),
		LoadBalancers:      make(map[string]*model.LoadBalancer),
		TargetGroups:       make(map[string]*model.TargetGroup),
		SecurityGroups:     make(map[string]*model.SecurityGroup),
		EIPs:               make(map[string]*model.EIP),
		DBSubnetGroups:     make(map[string]*model.DBSubnetGroup),
		vpcByKey:           make(map[string]*model.VPC),
		subnetByKey:        make(map[string]*model.Subnet),
		igwByKey:           make(map[string]*model.InternetGateway),
		dbSubnetGroupByKey: make(map[string]*model.DBSubnetGroup),
		naclByKey:          make(map[string]*model.NetworkACL),
		prefixListByKey:    make(map[string]*model.ManagedPrefixList),
		lbByKey:            make(map[string]*model.LoadBalancer),
		targetGroupByKey:   make(map[string]*model.TargetGroup),
		sgByKey:            make(map[string]*model.SecurityGroup),
		naclMapKey:         make(map[*model.NetworkACL]string),
		prefixListMapKey:   make(map[*model.ManagedPrefixList]string),
		lbMapKey:           make(map[*model.LoadBalancer]string),
		targetGroupMapKey:  make(map[*model.TargetGroup]string),
		sgMapKey:           make(map[*model.SecurityGroup]string),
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
	if snap.NetworkACLs != nil {
		t.NetworkACLs = snap.NetworkACLs
	}
	if snap.ManagedPrefixLists != nil {
		t.ManagedPrefixLists = snap.ManagedPrefixLists
	}
	if snap.LoadBalancers != nil {
		t.LoadBalancers = snap.LoadBalancers
	}
	if snap.TargetGroups != nil {
		t.TargetGroups = snap.TargetGroups
	}
	if snap.SecurityGroups != nil {
		t.SecurityGroups = snap.SecurityGroups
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
		registerAlias(t.vpcByKey, v.TerraformAddress, v)
	}
	for _, k := range slices.Sorted(maps.Keys(t.Subnets)) {
		s := t.Subnets[k]
		if s == nil {
			continue
		}
		registerAlias(t.subnetByKey, k, s)
		registerAlias(t.subnetByKey, s.LogicalKey, s)
		registerAlias(t.subnetByKey, s.CloudID, s)
		registerAlias(t.subnetByKey, s.TerraformAddress, s)
	}
	for _, k := range slices.Sorted(maps.Keys(t.IGWs)) {
		igw := t.IGWs[k]
		if igw == nil {
			continue
		}
		registerAlias(t.igwByKey, k, igw)
		registerAlias(t.igwByKey, igw.LogicalKey, igw)
		registerAlias(t.igwByKey, igw.CloudID, igw)
		registerAlias(t.igwByKey, igw.TerraformAddress, igw)
	}
	for _, k := range slices.Sorted(maps.Keys(t.DBSubnetGroups)) {
		g := t.DBSubnetGroups[k]
		if g == nil {
			continue
		}
		registerAlias(t.dbSubnetGroupByKey, k, g)
		registerAlias(t.dbSubnetGroupByKey, g.LogicalKey, g)
		registerAlias(t.dbSubnetGroupByKey, g.Name, g)
		registerAlias(t.dbSubnetGroupByKey, g.TerraformAddress, g)
	}
	for _, k := range slices.Sorted(maps.Keys(t.NetworkACLs)) {
		nacl := t.NetworkACLs[k]
		if nacl == nil {
			continue
		}
		if _, exists := t.naclMapKey[nacl]; !exists {
			t.naclMapKey[nacl] = k
		}
		registerAlias(t.naclByKey, k, nacl)
		registerAlias(t.naclByKey, nacl.LogicalKey, nacl)
		registerAlias(t.naclByKey, nacl.CloudID, nacl)
		registerAlias(t.naclByKey, nacl.TerraformAddress, nacl)
	}

	plNameOwners := make(map[string]map[*model.ManagedPrefixList]struct{})
	plKeys := slices.Sorted(maps.Keys(t.ManagedPrefixLists))
	for _, k := range plKeys {
		pl := t.ManagedPrefixLists[k]
		if pl == nil {
			continue
		}
		if _, exists := t.prefixListMapKey[pl]; !exists {
			t.prefixListMapKey[pl] = k
		}
		registerAlias(t.prefixListByKey, k, pl)
		registerAlias(t.prefixListByKey, pl.LogicalKey, pl)
		registerAlias(t.prefixListByKey, pl.CloudID, pl)
		registerAlias(t.prefixListByKey, pl.TerraformAddress, pl)
		if name := strings.TrimSpace(pl.Name); name != "" {
			if plNameOwners[name] == nil {
				plNameOwners[name] = make(map[*model.ManagedPrefixList]struct{})
			}
			plNameOwners[name][pl] = struct{}{}
		}
	}
	for _, k := range plKeys {
		pl := t.ManagedPrefixLists[k]
		if pl == nil {
			continue
		}
		if name := strings.TrimSpace(pl.Name); name != "" && len(plNameOwners[name]) == 1 {
			registerAlias(t.prefixListByKey, name, pl)
		}
	}

	for _, k := range slices.Sorted(maps.Keys(t.LoadBalancers)) {
		lb := t.LoadBalancers[k]
		if lb == nil {
			continue
		}
		if _, exists := t.lbMapKey[lb]; !exists {
			t.lbMapKey[lb] = k
		}
		registerAlias(t.lbByKey, k, lb)
		registerAlias(t.lbByKey, lb.LogicalKey, lb)
		registerAlias(t.lbByKey, lb.CloudID, lb)
		registerAlias(t.lbByKey, lb.TerraformAddress, lb)
	}

	tgNameOwners := make(map[string]map[*model.TargetGroup]struct{})
	tgKeys := slices.Sorted(maps.Keys(t.TargetGroups))
	for _, k := range tgKeys {
		tg := t.TargetGroups[k]
		if tg == nil {
			continue
		}
		if _, exists := t.targetGroupMapKey[tg]; !exists {
			t.targetGroupMapKey[tg] = k
		}
		registerAlias(t.targetGroupByKey, k, tg)
		registerAlias(t.targetGroupByKey, tg.LogicalKey, tg)
		registerAlias(t.targetGroupByKey, tg.CloudID, tg)
		registerAlias(t.targetGroupByKey, tg.TerraformAddress, tg)
		if name := strings.TrimSpace(tg.Name); name != "" {
			if tgNameOwners[name] == nil {
				tgNameOwners[name] = make(map[*model.TargetGroup]struct{})
			}
			tgNameOwners[name][tg] = struct{}{}
		}
	}
	for _, k := range tgKeys {
		tg := t.TargetGroups[k]
		if tg == nil {
			continue
		}
		if name := strings.TrimSpace(tg.Name); name != "" && len(tgNameOwners[name]) == 1 {
			registerAlias(t.targetGroupByKey, name, tg)
		}
	}

	for _, k := range slices.Sorted(maps.Keys(t.SecurityGroups)) {
		sg := t.SecurityGroups[k]
		if sg == nil {
			continue
		}
		if _, exists := t.sgMapKey[sg]; !exists {
			t.sgMapKey[sg] = k
		}
		registerAlias(t.sgByKey, k, sg)
		registerAlias(t.sgByKey, sg.LogicalKey, sg)
		registerAlias(t.sgByKey, sg.CloudID, sg)
		registerAlias(t.sgByKey, sg.TerraformAddress, sg)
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

// EffectiveNetworkACL resolves the Network ACL governing subnetKey, checking explicit
// subnet associations before falling back to the VPC default NACL. It returns (nacl, true)
// when a NACL is modeled for subnetKey, or (nil, false) otherwise.
func (t *Topology) EffectiveNetworkACL(subnetKey string) (*model.NetworkACL, bool) {
	if t == nil {
		return nil, false
	}
	key := strings.TrimSpace(subnetKey)
	if key == "" {
		return nil, false
	}
	targetCanon := t.canonicalSubnetKey(key)
	aliases := t.subnetAliases(key)
	naclKeys := slices.Sorted(maps.Keys(t.NetworkACLs))

	var explicitDefault *model.NetworkACL
	for _, nk := range naclKeys {
		nacl := t.NetworkACLs[nk]
		if nacl == nil {
			continue
		}
		for _, sk := range nacl.SubnetKeys {
			trimmed := strings.TrimSpace(sk)
			if trimmed == "" {
				continue
			}
			if _, ok := aliases[trimmed]; ok || t.canonicalSubnetKey(trimmed) == targetCanon {
				if !nacl.IsDefault {
					return nacl, true
				}
				if explicitDefault == nil {
					explicitDefault = nacl
				}
			}
		}
	}
	if explicitDefault != nil {
		return explicitDefault, true
	}

	sub := t.subnetByKey[key]
	if sub == nil || strings.TrimSpace(sub.VPCKey) == "" {
		return nil, false
	}
	subVPCAliases := t.vpcAliases(sub.VPCKey)
	for _, nk := range naclKeys {
		nacl := t.NetworkACLs[nk]
		if nacl == nil || !nacl.IsDefault {
			continue
		}
		if setsIntersect(subVPCAliases, t.vpcAliases(nacl.VPCKey)) {
			return nacl, true
		}
	}
	return nil, false
}

// EvaluateSubnetNACL evaluates whether the effective NACL for subnetKey permits
// internet traffic on (proto, port), choosing IPv4/IPv6 defaults from subnet routing.
func (t *Topology) EvaluateSubnetNACL(subnetKey, proto string, port int) NACLDecision {
	if t == nil {
		return NACLDecision{HasNACL: false, Allowed: true}
	}
	hasV4, hasV6 := t.subnetRouteFamilies(subnetKey)
	if hasV6 && !hasV4 {
		return t.EvaluateSubnetNACLForCIDR(subnetKey, proto, port, "::/0")
	}
	d4 := t.EvaluateSubnetNACLForCIDR(subnetKey, proto, port, "0.0.0.0/0")
	if d4.Allowed || !hasV6 {
		return d4
	}
	d6 := t.EvaluateSubnetNACLForCIDR(subnetKey, proto, port, "::/0")
	if d6.Allowed {
		return d6
	}
	return d4
}

// EvaluateSubnetNACLForCIDR evaluates the effective NACL for subnetKey against (proto, port)
// from sourceCIDR (defaulting to 0.0.0.0/0 when empty). When no NACL is modeled for subnetKey,
// it returns HasNACL=false, Allowed=true for v0.1.0 compatibility.
func (t *Topology) EvaluateSubnetNACLForCIDR(subnetKey, proto string, port int, sourceCIDR string) NACLDecision {
	if t == nil {
		return NACLDecision{HasNACL: false, Allowed: true}
	}
	nacl, ok := t.EffectiveNetworkACL(subnetKey)
	if !ok || nacl == nil {
		return NACLDecision{HasNACL: false, Allowed: true}
	}

	naclKey := t.canonicalNACLKey(nacl)
	rawSource := strings.TrimSpace(sourceCIDR)
	if rawSource == "" {
		rawSource = "0.0.0.0/0"
	}
	sourcePrefix, err := parsePrefixOrAddr(rawSource)
	if err != nil {
		return NACLDecision{
			HasNACL:   true,
			Allowed:   false,
			NACLKey:   naclKey,
			Direction: "ingress",
			Reason:    fmt.Sprintf("invalid source CIDR %q for NACL %s", sourceCIDR, naclKey),
		}
	}

	normProto := model.NormalizeProtocol(proto)
	ingressRules := sortedNACLRulesCopy(nacl.IngressRules)

	var deniedPrefixes []netip.Prefix
	var firstEgressDeny *NACLDecision

	for _, r := range ingressRules {
		rulePrefix, err := parseNormalizedPrefix(r.CIDR)
		if err != nil || rulePrefix.Addr().Is4() != sourcePrefix.Addr().Is4() {
			continue
		}
		action := strings.ToLower(strings.TrimSpace(r.Action))
		if action == "deny" {
			if !naclRuleCoversForDeny(r, normProto, port) {
				continue
			}
			if prefixContains(rulePrefix, sourcePrefix) {
				return NACLDecision{
					HasNACL:           true,
					Allowed:           false,
					NACLKey:           naclKey,
					MatchedRuleNumber: r.RuleNumber,
					Direction:         "ingress",
					Reason:            fmt.Sprintf("NACL %s ingress rule %d denies %s", naclKey, r.RuleNumber, sourcePrefix.String()),
				}
			}
			deniedPrefixes = append(deniedPrefixes, rulePrefix)
			continue
		}
		if action != "allow" {
			continue
		}
		if !naclRuleCovers(r, normProto, port) {
			continue
		}
		if isShadowedByPrefixes(rulePrefix, deniedPrefixes) {
			continue
		}

		matched := false
		if sourcePrefix.Bits() == 0 {
			matched = prefixHasPublicIP(rulePrefix)
		} else {
			matched = rulePrefix.Overlaps(sourcePrefix)
		}
		if !matched {
			continue
		}

		if len(nacl.EgressRules) > 0 {
			egressTarget := sourcePrefix
			if sourcePrefix.Bits() == 0 && rulePrefix.Bits() > 0 {
				egressTarget = rulePrefix
			}
			egressDecision := evaluateNACLEgressReturn(naclKey, nacl.EgressRules, normProto, egressTarget, sourcePrefix.Bits() == 0)
			if !egressDecision.Allowed {
				if firstEgressDeny == nil {
					d := egressDecision
					firstEgressDeny = &d
				}
				if prefixContains(rulePrefix, sourcePrefix) {
					return egressDecision
				}
				continue
			}
		}

		return NACLDecision{
			HasNACL:           true,
			Allowed:           true,
			NACLKey:           naclKey,
			MatchedRuleNumber: r.RuleNumber,
			Direction:         "ingress",
			Reason:            fmt.Sprintf("NACL %s ingress rule %d allows %s", naclKey, r.RuleNumber, sourcePrefix.String()),
		}
	}

	if firstEgressDeny != nil {
		return *firstEgressDeny
	}

	return NACLDecision{
		HasNACL:           true,
		Allowed:           false,
		NACLKey:           naclKey,
		MatchedRuleNumber: 0,
		Direction:         "ingress",
		Reason:            fmt.Sprintf("NACL %s implicitly denies ingress for %s", naclKey, sourcePrefix.String()),
	}
}

// EvaluateWorkloadNACL evaluates NACL rules across w's public subnets (or all subnets
// of w if none are public). It returns Allowed=true if any relevant subnet is allowed
// or has no NACL modeled, and Allowed=false only when every relevant subnet blocks traffic.
func (t *Topology) EvaluateWorkloadNACL(w model.Workload, proto string, port int, sourceCIDR string) NACLDecision {
	if t == nil {
		return NACLDecision{HasNACL: false, Allowed: true}
	}
	allSubnets := t.workloadSubnetKeys(w)
	if len(allSubnets) == 0 {
		return NACLDecision{HasNACL: false, Allowed: true}
	}

	var pubSubnets []string
	for _, sk := range allSubnets {
		if t.IsPublicSubnet(sk).IsPublic {
			pubSubnets = append(pubSubnets, sk)
		}
	}
	candidates := pubSubnets
	if len(candidates) == 0 {
		candidates = allSubnets
	}

	var firstNoNACLAllow *NACLDecision
	var firstBlocked *NACLDecision
	for _, sk := range candidates {
		d := t.EvaluateSubnetNACLForCIDR(sk, proto, port, sourceCIDR)
		if d.Allowed {
			if d.HasNACL {
				return d
			}
			if firstNoNACLAllow == nil {
				cp := d
				firstNoNACLAllow = &cp
			}
			continue
		}
		if firstBlocked == nil {
			cp := d
			firstBlocked = &cp
		}
	}
	if firstNoNACLAllow != nil {
		return *firstNoNACLAllow
	}
	if firstBlocked != nil {
		return *firstBlocked
	}
	return NACLDecision{HasNACL: false, Allowed: true}
}

// ResolvePrefixList resolves a Managed Prefix List by map key, logical key, cloud ID,
// Terraform address, or unique name.
func (t *Topology) ResolvePrefixList(ref string) (*model.ManagedPrefixList, bool) {
	if t == nil {
		return nil, false
	}
	key := strings.TrimSpace(ref)
	if key == "" {
		return nil, false
	}
	pl, ok := t.prefixListByKey[key]
	if !ok || pl == nil {
		return nil, false
	}
	return pl, true
}

// ExpandIngressRules expands any prefix_list ingress rules into normalized cidr_v4/cidr_v6
// rules, leaving non-prefix_list rules unchanged and returning any unresolved prefix list refs.
func (t *Topology) ExpandIngressRules(rules []model.IngressRule) (expanded []model.IngressRule, unresolvedPrefixLists []string) {
	if len(rules) == 0 {
		return nil, nil
	}
	unresolvedSet := make(map[string]struct{})
	expanded = make([]model.IngressRule, 0, len(rules))

	for _, rule := range rules {
		if rule.TargetType != "prefix_list" {
			expanded = append(expanded, rule)
			continue
		}
		ref := strings.TrimSpace(rule.CanonicalTarget)
		pl, ok := t.ResolvePrefixList(ref)
		if !ok || pl == nil || len(pl.CIDRs) == 0 {
			expanded = append(expanded, rule)
			if ref != "" {
				unresolvedSet[ref] = struct{}{}
			}
			continue
		}

		cidrSet := make(map[string]netip.Prefix, len(pl.CIDRs))
		for _, rawCIDR := range pl.CIDRs {
			p, err := parseNormalizedPrefix(rawCIDR)
			if err != nil {
				continue
			}
			cidrSet[p.String()] = p
		}
		if len(cidrSet) == 0 {
			expanded = append(expanded, rule)
			if ref != "" {
				unresolvedSet[ref] = struct{}{}
			}
			continue
		}

		label := strings.TrimSpace(pl.CloudID)
		if label == "" {
			label = strings.TrimSpace(pl.LogicalKey)
		}
		if label == "" {
			label = strings.TrimSpace(pl.TerraformAddress)
		}
		if label == "" {
			label = ref
		}

		for _, normCIDR := range slices.Sorted(maps.Keys(cidrSet)) {
			p := cidrSet[normCIDR]
			targetType := "cidr_v4"
			if !p.Addr().Is4() {
				targetType = "cidr_v6"
			}
			expRule := rule
			expRule.TargetType = targetType
			expRule.CanonicalTarget = normCIDR
			expRule.ExpandedFromPrefixList = label
			expanded = append(expanded, expRule)
		}
	}

	if len(unresolvedSet) > 0 {
		unresolvedPrefixLists = slices.Sorted(maps.Keys(unresolvedSet))
	}
	return expanded, unresolvedPrefixLists
}

// LBProtocolToTransport maps ELBv2 listener and target group protocols to canonical
// transport protocol names ("tcp", "udp", "all").
func LBProtocolToTransport(proto string) string {
	switch strings.ToUpper(strings.TrimSpace(proto)) {
	case "HTTP", "HTTPS", "TCP", "TLS":
		return "tcp"
	case "UDP":
		return "udp"
	case "TCP_UDP":
		return "all"
	default:
		return model.NormalizeProtocol(proto)
	}
}

// ResolveLoadBalancerExposure traces internet-facing ALB and NLB forwarding paths to w.
func (t *Topology) ResolveLoadBalancerExposure(w model.Workload) []LoadBalancerPath {
	if t == nil || len(t.LoadBalancers) == 0 {
		return nil
	}

	type pathDedupeKey struct {
		lbKey         string
		listenerPort  int
		listenerProto string
		tgKey         string
		targetPort    int
		targetProto   string
		matchedTarget string
	}

	workloadIDs := t.workloadTargetIDs(w)
	workloadSubnets := t.workloadSubnetKeys(w)
	seenPaths := make(map[pathDedupeKey]struct{})
	var paths []LoadBalancerPath

	for _, lbMapKey := range slices.Sorted(maps.Keys(t.LoadBalancers)) {
		lb := t.LoadBalancers[lbMapKey]
		if lb == nil || !strings.EqualFold(strings.TrimSpace(lb.Scheme), "internet-facing") {
			continue
		}
		lbType := strings.ToLower(strings.TrimSpace(lb.Type))
		if lbType == "" {
			lbType = "application"
		}
		if lbType != "application" && lbType != "network" {
			continue
		}

		lbPublicSubnets := t.publicSubnetsForList(lb.SubnetKeys)
		if len(lbPublicSubnets) == 0 {
			continue
		}

		lbKey := canonicalResourceKey(lb.LogicalKey, lb.CloudID, lb.TerraformAddress, lbMapKey)
		lbSGAliases := t.sgAliasUnion(lb.SecurityGroupKeys)

		for _, listener := range lb.Listeners {
			lProto := LBProtocolToTransport(listener.Protocol)
			allowedLBSubnets, lbAllowsV4, lbAllowsV6 := t.lbListenerAllowedSubnets(lbPublicSubnets, lProto, listener.Port)
			if len(allowedLBSubnets) == 0 {
				continue
			}

			var viaLBSGKeys []string
			if lbType == "application" || len(lb.SecurityGroupKeys) > 0 {
				viaLBSGKeys = t.matchingLBSecurityGroups(lb.SecurityGroupKeys, lProto, listener.Port)
				if len(viaLBSGKeys) == 0 {
					continue
				}
			}

			candidateTGs := t.resolveListenerTargetGroups(listener)
			if len(candidateTGs) == 0 {
				continue
			}

			lbForwardCIDRs := t.lbForwardingPrefixes(lb, allowedLBSubnets, w)

			for _, tg := range candidateTGs {
				matches := t.matchWorkloadToTargetGroup(w, workloadIDs, tg)
				if len(matches) == 0 {
					continue
				}

				tgKey := canonicalResourceKey(tg.LogicalKey, tg.CloudID, tg.TerraformAddress, t.targetGroupMapKey[tg])
				targetProto := LBProtocolToTransport(tg.Protocol)
				if targetProto == "" {
					targetProto = lProto
				}

				for _, m := range matches {
					targetPort := resolveLBTargetPort(m.portOverride, tg.Port, w.ContainerPorts, listener.Port)
					if !t.targetSGAllowsLB(w, targetProto, targetPort, lbSGAliases, lbForwardCIDRs) {
						continue
					}
					if !t.targetSubnetNACLAllowsLB(workloadSubnets, lbType, lbForwardCIDRs, lbAllowsV4, lbAllowsV6, targetProto, targetPort) {
						continue
					}

					dk := pathDedupeKey{
						lbKey:         lbKey,
						listenerPort:  listener.Port,
						listenerProto: lProto,
						tgKey:         tgKey,
						targetPort:    targetPort,
						targetProto:   targetProto,
						matchedTarget: m.targetID,
					}
					if _, dup := seenPaths[dk]; dup {
						continue
					}
					seenPaths[dk] = struct{}{}

					paths = append(paths, LoadBalancerPath{
						LoadBalancerKey:  lbKey,
						LoadBalancerName: strings.TrimSpace(lb.Name),
						LoadBalancerType: lbType,
						ListenerPort:     listener.Port,
						ListenerProtocol: lProto,
						TargetGroupKey:   tgKey,
						TargetPort:       targetPort,
						TargetProtocol:   targetProto,
						LBPublicSubnets:  slices.Clone(allowedLBSubnets),
						ViaLBSGKeys:      slices.Clone(viaLBSGKeys),
						MatchedTargetID:  m.targetID,
					})
				}
			}
		}
	}

	slices.SortFunc(paths, func(a, b LoadBalancerPath) int {
		if c := cmp.Compare(a.LoadBalancerKey, b.LoadBalancerKey); c != 0 {
			return c
		}
		if c := cmp.Compare(a.ListenerPort, b.ListenerPort); c != 0 {
			return c
		}
		if c := cmp.Compare(a.TargetGroupKey, b.TargetGroupKey); c != 0 {
			return c
		}
		if c := cmp.Compare(a.TargetPort, b.TargetPort); c != 0 {
			return c
		}
		if c := cmp.Compare(a.ListenerProtocol, b.ListenerProtocol); c != 0 {
			return c
		}
		if c := cmp.Compare(a.TargetProtocol, b.TargetProtocol); c != 0 {
			return c
		}
		return cmp.Compare(a.MatchedTargetID, b.MatchedTargetID)
	})
	return paths
}

// ResolveWorkloadExposure computes subnet reachability, public addressing, load balancer
// paths, and effective public exposure for w.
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
	switch strings.ToLower(strings.TrimSpace(w.Kind)) {
	case "rds":
		if w.PubliclyAccessible {
			addReason("publicly_accessible")
			effectivePublic = exp.HasPublicSubnet
		}
	case "eks":
		if w.EndpointPublicAccess && eksEndpointAllowsPublicCIDR(w.PublicAccessCIDRs) {
			addReason("eks_endpoint_public_access")
			effectivePublic = true
		}
	default:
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

		exp.LoadBalancerPaths = t.ResolveLoadBalancerExposure(w)
		if len(exp.LoadBalancerPaths) > 0 {
			addReason("load_balancer_exposure")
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
		if addr := strings.TrimSpace(sub.TerraformAddress); addr != "" {
			out[addr] = struct{}{}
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
		if addr := strings.TrimSpace(vpc.TerraformAddress); addr != "" {
			out[addr] = struct{}{}
		}
	}
	return out
}

func (t *Topology) sgAliases(raw string) map[string]struct{} {
	out := make(map[string]struct{})
	key := strings.TrimSpace(raw)
	if key == "" {
		return out
	}
	out[key] = struct{}{}
	if sg, ok := t.sgByKey[key]; ok && sg != nil {
		if mk := strings.TrimSpace(t.sgMapKey[sg]); mk != "" {
			out[mk] = struct{}{}
		}
		if lk := strings.TrimSpace(sg.LogicalKey); lk != "" {
			out[lk] = struct{}{}
		}
		if cid := strings.TrimSpace(sg.CloudID); cid != "" {
			out[cid] = struct{}{}
		}
		if addr := strings.TrimSpace(sg.TerraformAddress); addr != "" {
			out[addr] = struct{}{}
		}
	}
	return out
}

func (t *Topology) sgAliasUnion(refs []string) map[string]struct{} {
	out := make(map[string]struct{})
	for _, ref := range refs {
		for k := range t.sgAliases(ref) {
			out[k] = struct{}{}
		}
	}
	return out
}

func (t *Topology) canonicalNACLKey(nacl *model.NetworkACL) string {
	if nacl == nil {
		return ""
	}
	return canonicalResourceKey(nacl.LogicalKey, nacl.CloudID, nacl.TerraformAddress, t.naclMapKey[nacl])
}

func canonicalResourceKey(logicalKey, cloudID, tfAddr, fallback string) string {
	for _, s := range []string{logicalKey, cloudID, tfAddr, fallback} {
		if trimmed := strings.TrimSpace(s); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

func parseNormalizedPrefix(raw string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(strings.TrimSpace(raw))
	if err != nil {
		return netip.Prefix{}, err
	}
	return p.Masked(), nil
}

func parsePrefixOrAddr(raw string) (netip.Prefix, error) {
	s := strings.TrimSpace(raw)
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Masked(), nil
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	addr = addr.Unmap()
	return netip.PrefixFrom(addr, addr.BitLen()), nil
}

func prefixContains(outer, inner netip.Prefix) bool {
	outer = outer.Masked()
	inner = inner.Masked()
	if !outer.IsValid() || !inner.IsValid() {
		return false
	}
	if outer.Addr().Is4() != inner.Addr().Is4() {
		return false
	}
	return outer.Bits() <= inner.Bits() && outer.Contains(inner.Addr())
}

func prefixHasPublicIP(p netip.Prefix) bool {
	if !p.IsValid() {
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

func cidrHasPublicIP(raw string) bool {
	p, err := parseNormalizedPrefix(raw)
	if err != nil {
		return false
	}
	return prefixHasPublicIP(p)
}

func prefixOverlapsAny(p netip.Prefix, list []netip.Prefix) bool {
	p = p.Masked()
	for _, candidate := range list {
		if p.Addr().Is4() == candidate.Addr().Is4() && p.Overlaps(candidate) {
			return true
		}
	}
	return false
}

func sortedNACLRulesCopy(rules []model.NACLRule) []model.NACLRule {
	out := slices.Clone(rules)
	slices.SortFunc(out, func(a, b model.NACLRule) int {
		if c := cmp.Compare(a.RuleNumber, b.RuleNumber); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Action, b.Action); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Protocol, b.Protocol); c != 0 {
			return c
		}
		if c := cmp.Compare(a.FromPort, b.FromPort); c != 0 {
			return c
		}
		if c := cmp.Compare(a.ToPort, b.ToPort); c != 0 {
			return c
		}
		return cmp.Compare(a.CIDR, b.CIDR)
	})
	return out
}

func naclRuleCovers(r model.NACLRule, normProto string, port int) bool {
	ruleProto := model.NormalizeProtocol(r.Protocol)
	if ruleProto == "all" {
		return true
	}
	if ruleProto != normProto {
		return false
	}
	if port <= 0 {
		return true
	}
	if r.FromPort == 0 && r.ToPort == 0 {
		return true
	}
	return r.FromPort <= port && port <= r.ToPort
}

func naclRuleCoversForDeny(r model.NACLRule, normProto string, port int) bool {
	ruleProto := model.NormalizeProtocol(r.Protocol)
	if ruleProto == "all" {
		return true
	}
	if ruleProto != normProto {
		return false
	}
	if port <= 0 {
		if normProto == "tcp" || normProto == "udp" {
			return (r.FromPort == 0 && r.ToPort == 0) || (r.FromPort <= 1 && r.ToPort >= 65535)
		}
		return true
	}
	if r.FromPort == 0 && r.ToPort == 0 {
		return true
	}
	return r.FromPort <= port && port <= r.ToPort
}

func isShadowedByPrefixes(p netip.Prefix, denied []netip.Prefix) bool {
	for _, dp := range denied {
		if prefixContains(dp, p) {
			return true
		}
	}
	return false
}

func evaluateNACLEgressReturn(naclKey string, egressRules []model.NACLRule, normProto string, targetPrefix netip.Prefix, requirePublic bool) NACLDecision {
	testPort := naclEphemeralReturnPort
	if normProto == "icmp" || normProto == "icmpv6" {
		testPort = 0
	}

	sorted := sortedNACLRulesCopy(egressRules)
	var deniedPrefixes []netip.Prefix

	for _, r := range sorted {
		rulePrefix, err := parseNormalizedPrefix(r.CIDR)
		if err != nil || rulePrefix.Addr().Is4() != targetPrefix.Addr().Is4() {
			continue
		}
		action := strings.ToLower(strings.TrimSpace(r.Action))
		ruleProto := model.NormalizeProtocol(r.Protocol)

		if action == "deny" {
			coversDeny := false
			if normProto == "all" {
				coversDeny = ruleProto == "all"
			} else {
				coversDeny = naclRuleCovers(r, normProto, testPort)
			}
			if !coversDeny {
				continue
			}
			if prefixContains(rulePrefix, targetPrefix) {
				return NACLDecision{
					HasNACL:           true,
					Allowed:           false,
					NACLKey:           naclKey,
					MatchedRuleNumber: r.RuleNumber,
					Direction:         "egress",
					Reason:            fmt.Sprintf("NACL %s egress rule %d denies return traffic to %s", naclKey, r.RuleNumber, targetPrefix.String()),
				}
			}
			deniedPrefixes = append(deniedPrefixes, rulePrefix)
			continue
		}
		if action != "allow" {
			continue
		}

		coversAllow := false
		if normProto == "all" {
			coversAllow = ruleProto == "all" || ((ruleProto == "tcp" || ruleProto == "udp") && ((r.FromPort == 0 && r.ToPort == 0) || (r.FromPort <= testPort && testPort <= r.ToPort)))
		} else {
			coversAllow = naclRuleCovers(r, normProto, testPort)
		}
		if !coversAllow {
			continue
		}
		if isShadowedByPrefixes(rulePrefix, deniedPrefixes) {
			continue
		}

		if requirePublic && !prefixHasPublicIP(rulePrefix) {
			continue
		}
		if targetPrefix.Bits() == 0 {
			if prefixHasPublicIP(rulePrefix) {
				return NACLDecision{
					HasNACL:           true,
					Allowed:           true,
					NACLKey:           naclKey,
					MatchedRuleNumber: r.RuleNumber,
					Direction:         "egress",
				}
			}
			continue
		}
		if rulePrefix.Overlaps(targetPrefix) {
			return NACLDecision{
				HasNACL:           true,
				Allowed:           true,
				NACLKey:           naclKey,
				MatchedRuleNumber: r.RuleNumber,
				Direction:         "egress",
			}
		}
	}

	return NACLDecision{
		HasNACL:           true,
		Allowed:           false,
		NACLKey:           naclKey,
		MatchedRuleNumber: 0,
		Direction:         "egress",
		Reason:            fmt.Sprintf("NACL %s egress implicitly denies return traffic to %s", naclKey, targetPrefix.String()),
	}
}

func (t *Topology) publicSubnetsForList(subnetKeys []string) []string {
	seen := make(map[string]struct{}, len(subnetKeys))
	var out []string
	for _, sk := range subnetKeys {
		canon := t.canonicalSubnetKey(sk)
		if canon == "" {
			continue
		}
		if _, ok := seen[canon]; ok {
			continue
		}
		seen[canon] = struct{}{}
		if t.IsPublicSubnet(canon).IsPublic {
			out = append(out, canon)
		}
	}
	slices.Sort(out)
	return out
}

func (t *Topology) lbListenerAllowedSubnets(lbPublicSubnets []string, lProto string, port int) (allowed []string, allowV4, allowV6 bool) {
	for _, sk := range lbPublicSubnets {
		hasV4, hasV6 := t.subnetRouteFamilies(sk)
		v4OK := hasV4 && t.EvaluateSubnetNACLForCIDR(sk, lProto, port, "0.0.0.0/0").Allowed
		v6OK := hasV6 && t.EvaluateSubnetNACLForCIDR(sk, lProto, port, "::/0").Allowed
		if v4OK {
			allowV4 = true
		}
		if v6OK {
			allowV6 = true
		}
		if v4OK || v6OK {
			allowed = append(allowed, sk)
		}
	}
	return allowed, allowV4, allowV6
}

func (t *Topology) matchingLBSecurityGroups(sgKeys []string, lProto string, port int) []string {
	seen := make(map[string]struct{})
	var matched []string
	for _, ref := range sgKeys {
		sg, ok := t.sgByKey[strings.TrimSpace(ref)]
		if !ok || sg == nil {
			continue
		}
		expanded, _ := t.ExpandIngressRules(sg.IngressRules)
		open := false
		for _, rule := range expanded {
			if rule.TargetType != "cidr_v4" && rule.TargetType != "cidr_v6" {
				continue
			}
			if !model.IsAnyCIDR(rule.CanonicalTarget) && !cidrHasPublicIP(rule.CanonicalTarget) {
				continue
			}
			if ingressRuleCovers(rule, lProto, port) {
				open = true
				break
			}
		}
		if !open {
			continue
		}
		canon := canonicalResourceKey(sg.LogicalKey, sg.CloudID, sg.TerraformAddress, t.sgMapKey[sg])
		if canon == "" {
			continue
		}
		if _, dup := seen[canon]; dup {
			continue
		}
		seen[canon] = struct{}{}
		matched = append(matched, canon)
	}
	slices.Sort(matched)
	return matched
}

func ingressRuleCovers(rule model.IngressRule, proto string, port int) bool {
	ruleProto := model.NormalizeProtocol(rule.Protocol)
	if ruleProto == "all" {
		return true
	}
	wantProto := model.NormalizeProtocol(proto)
	if wantProto == "all" {
		if ruleProto != "tcp" && ruleProto != "udp" {
			return false
		}
	} else if ruleProto != wantProto {
		return false
	}
	if port <= 0 {
		return true
	}
	return rule.FromPort <= port && port <= rule.ToPort
}

func (t *Topology) resolveListenerTargetGroups(listener model.LBListener) []*model.TargetGroup {
	seen := make(map[*model.TargetGroup]struct{})
	var tgs []*model.TargetGroup
	addRef := func(ref string) {
		tg, ok := t.targetGroupByKey[strings.TrimSpace(ref)]
		if !ok || tg == nil {
			return
		}
		if _, dup := seen[tg]; dup {
			return
		}
		seen[tg] = struct{}{}
		tgs = append(tgs, tg)
	}
	for _, ref := range listener.DefaultTargetGroupKeys {
		addRef(ref)
	}
	for _, ref := range listener.RuleTargetGroupKeys {
		addRef(ref)
	}
	slices.SortFunc(tgs, func(a, b *model.TargetGroup) int {
		ka := canonicalResourceKey(a.LogicalKey, a.CloudID, a.TerraformAddress, t.targetGroupMapKey[a])
		kb := canonicalResourceKey(b.LogicalKey, b.CloudID, b.TerraformAddress, t.targetGroupMapKey[b])
		return cmp.Compare(ka, kb)
	})
	return tgs
}

func (t *Topology) workloadTargetIDs(w model.Workload) map[string]struct{} {
	ids := make(map[string]struct{})
	for _, raw := range []string{w.CloudID, w.LogicalKey, w.TerraformAddress} {
		if s := strings.TrimSpace(raw); s != "" {
			ids[s] = struct{}{}
		}
	}
	for _, eni := range usableENIs(w) {
		if ip := strings.TrimSpace(eni.PrivateIP); ip != "" {
			ids[ip] = struct{}{}
		}
	}
	return ids
}

type lbTargetMatch struct {
	targetID     string
	portOverride int
}

func (t *Topology) matchWorkloadToTargetGroup(w model.Workload, workloadIDs map[string]struct{}, tg *model.TargetGroup) []lbTargetMatch {
	var matches []lbTargetMatch
	for _, target := range tg.Targets {
		tid := strings.TrimSpace(target.ID)
		if tid == "" {
			continue
		}
		if _, ok := workloadIDs[tid]; ok {
			matches = append(matches, lbTargetMatch{
				targetID:     tid,
				portOverride: target.Port,
			})
		}
	}
	if len(matches) > 0 {
		return matches
	}

	tgAliases := make(map[string]struct{})
	for _, raw := range []string{t.targetGroupMapKey[tg], tg.LogicalKey, tg.CloudID, tg.TerraformAddress} {
		if s := strings.TrimSpace(raw); s != "" {
			tgAliases[s] = struct{}{}
		}
	}
	for _, rawTG := range w.TargetGroupKeys {
		ref := strings.TrimSpace(rawTG)
		if ref == "" {
			continue
		}
		if resolved, ok := t.targetGroupByKey[ref]; ok && resolved == tg {
			matches = append(matches, lbTargetMatch{
				targetID: canonicalResourceKey(w.CloudID, w.LogicalKey, w.TerraformAddress, ""),
			})
			return matches
		}
		if _, ok := tgAliases[ref]; ok {
			matches = append(matches, lbTargetMatch{
				targetID: canonicalResourceKey(w.CloudID, w.LogicalKey, w.TerraformAddress, ""),
			})
			return matches
		}
	}
	return nil
}

func resolveLBTargetPort(overridePort, tgPort int, containerPorts []int, listenerPort int) int {
	if overridePort > 0 {
		return overridePort
	}
	if tgPort > 0 {
		return tgPort
	}
	for _, p := range containerPorts {
		if p > 0 {
			return p
		}
	}
	return listenerPort
}

func (t *Topology) lbForwardingPrefixes(lb *model.LoadBalancer, allowedLBSubnets []string, w model.Workload) []netip.Prefix {
	var subnetPrefixes []netip.Prefix
	allSubnetsHaveCIDR := len(allowedLBSubnets) > 0
	for _, sk := range allowedLBSubnets {
		sub := t.subnetByKey[sk]
		if sub == nil || strings.TrimSpace(sub.CIDRBlock) == "" {
			allSubnetsHaveCIDR = false
			continue
		}
		if p, err := parseNormalizedPrefix(sub.CIDRBlock); err == nil {
			subnetPrefixes = append(subnetPrefixes, p)
		} else {
			allSubnetsHaveCIDR = false
		}
	}
	if allSubnetsHaveCIDR && len(subnetPrefixes) > 0 {
		return dedupePrefixes(subnetPrefixes)
	}

	out := append([]netip.Prefix(nil), subnetPrefixes...)
	vpcCandidates := []string{lb.VPCKey}
	for _, sk := range allowedLBSubnets {
		if sub := t.subnetByKey[sk]; sub != nil && strings.TrimSpace(sub.VPCKey) != "" {
			vpcCandidates = append(vpcCandidates, sub.VPCKey)
		}
	}
	if strings.TrimSpace(w.VPCKey) != "" {
		vpcCandidates = append(vpcCandidates, w.VPCKey)
	}
	for _, vk := range vpcCandidates {
		vpc := t.vpcByKey[strings.TrimSpace(vk)]
		if vpc == nil || strings.TrimSpace(vpc.CIDRBlock) == "" {
			continue
		}
		if p, err := parseNormalizedPrefix(vpc.CIDRBlock); err == nil {
			out = append(out, p)
			break
		}
	}
	return dedupePrefixes(out)
}

func dedupePrefixes(in []netip.Prefix) []netip.Prefix {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]netip.Prefix, len(in))
	for _, p := range in {
		m := p.Masked()
		seen[m.String()] = m
	}
	out := make([]netip.Prefix, 0, len(seen))
	for _, k := range slices.Sorted(maps.Keys(seen)) {
		out = append(out, seen[k])
	}
	return out
}

func (t *Topology) targetSGAllowsLB(w model.Workload, targetProto string, targetPort int, lbSGAliases map[string]struct{}, lbForwardCIDRs []netip.Prefix) bool {
	var rawRefs []string
	for _, ref := range w.AttachedSGKeys {
		if s := strings.TrimSpace(ref); s != "" {
			rawRefs = append(rawRefs, s)
		}
	}
	for _, eni := range usableENIs(w) {
		for _, ref := range eni.SecurityGroupIDs {
			if s := strings.TrimSpace(ref); s != "" {
				rawRefs = append(rawRefs, s)
			}
		}
	}
	if len(rawRefs) == 0 {
		return true
	}

	seenSG := make(map[*model.SecurityGroup]struct{})
	var resolvedSGs []*model.SecurityGroup
	for _, ref := range rawRefs {
		sg, ok := t.sgByKey[ref]
		if !ok || sg == nil {
			continue
		}
		if _, dup := seenSG[sg]; dup {
			continue
		}
		seenSG[sg] = struct{}{}
		resolvedSGs = append(resolvedSGs, sg)
	}

	privateAllowPrefixes := lbForwardCIDRs
	if len(privateAllowPrefixes) == 0 {
		privateAllowPrefixes = append(slices.Clone(rfc1918Prefixes), netip.MustParsePrefix("fc00::/7"))
	}

	for _, sg := range resolvedSGs {
		expanded, _ := t.ExpandIngressRules(sg.IngressRules)
		for _, rule := range expanded {
			if !ingressRuleCovers(rule, targetProto, targetPort) {
				continue
			}
			switch rule.TargetType {
			case "source_sg":
				if len(lbSGAliases) > 0 && setsIntersect(t.sgAliases(rule.CanonicalTarget), lbSGAliases) {
					return true
				}
			case "cidr_v4", "cidr_v6":
				if model.IsAnyCIDR(rule.CanonicalTarget) || cidrHasPublicIP(rule.CanonicalTarget) {
					return true
				}
				p, err := parseNormalizedPrefix(rule.CanonicalTarget)
				if err != nil {
					continue
				}
				if prefixOverlapsAny(p, privateAllowPrefixes) {
					return true
				}
			}
		}
	}
	return false
}

func (t *Topology) targetSubnetNACLAllowsLB(workloadSubnets []string, lbType string, lbForwardCIDRs []netip.Prefix, lbAllowsV4, lbAllowsV6 bool, targetProto string, targetPort int) bool {
	if len(workloadSubnets) == 0 {
		return true
	}

	var testCIDRs []string
	if lbType == "application" && len(lbForwardCIDRs) > 0 {
		for _, p := range lbForwardCIDRs {
			testCIDRs = append(testCIDRs, p.String())
		}
	} else {
		if lbAllowsV4 || !lbAllowsV6 {
			testCIDRs = append(testCIDRs, "0.0.0.0/0")
		}
		if lbAllowsV6 {
			testCIDRs = append(testCIDRs, "::/0")
		}
	}

	for _, sk := range workloadSubnets {
		for _, cidr := range testCIDRs {
			if t.EvaluateSubnetNACLForCIDR(sk, targetProto, targetPort, cidr).Allowed {
				return true
			}
		}
	}
	return false
}

func eksEndpointAllowsPublicCIDR(cidrs []string) bool {
	hasNonEmpty := false
	for _, raw := range cidrs {
		c := strings.TrimSpace(raw)
		if c == "" {
			continue
		}
		hasNonEmpty = true
		if model.IsAnyCIDR(c) || cidrHasPublicIP(c) {
			return true
		}
	}
	return !hasNonEmpty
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
