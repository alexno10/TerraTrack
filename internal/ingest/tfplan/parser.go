package tfplan

import (
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/alexno10/TerraTrack/internal/model"
)

// ResourceChange captures a managed resource change from plan.json for drift rules.
type ResourceChange struct {
	Address string
	Type    string
	Actions []string
	Before  map[string]any
	After   map[string]any
}

// PlanBundle holds normalized Declared and optional PriorState snapshots plus plan metadata.
type PlanBundle struct {
	Declared         *model.LayerSnapshot
	PriorState       *model.LayerSnapshot
	Changes          []ResourceChange
	AccountID        string
	Region           string
	AddressByCloudID map[string]string
	CloudIDByAddress map[string]string
}

var (
	awsARNRegex = regexp.MustCompile(`^arn:aws(?:-[a-z0-9-]+)?:[a-z0-9-]+:([a-z0-9-]*):([0-9]{12}|):`)
	ignoredRefs = map[string]struct{}{
		"count":     {},
		"each":      {},
		"path":      {},
		"local":     {},
		"self":      {},
		"terraform": {},
	}
)

type rawPlan struct {
	FormatVersion   string              `json:"format_version"`
	PlannedValues   *rawValues          `json:"planned_values"`
	PriorState      *rawPriorState      `json:"prior_state"`
	ResourceChanges []rawResourceChange `json:"resource_changes"`
	Configuration   *rawConfiguration   `json:"configuration"`
}

type rawPriorState struct {
	Values *rawValues `json:"values"`
}

type rawValues struct {
	RootModule *rawModule `json:"root_module"`
}

type rawModule struct {
	Address      string        `json:"address"`
	Resources    []rawResource `json:"resources"`
	ChildModules []rawModule   `json:"child_modules"`
}

type rawResource struct {
	Address       string         `json:"address"`
	ModuleAddress string         `json:"module_address"`
	Mode          string         `json:"mode"`
	Type          string         `json:"type"`
	Name          string         `json:"name"`
	Index         any            `json:"index"`
	Values        map[string]any `json:"values"`
}

type rawResourceChange struct {
	Address string    `json:"address"`
	Mode    string    `json:"mode"`
	Type    string    `json:"type"`
	Name    string    `json:"name"`
	Change  rawChange `json:"change"`
}

type rawChange struct {
	Actions      []string       `json:"actions"`
	Before       map[string]any `json:"before"`
	After        map[string]any `json:"after"`
	AfterUnknown any            `json:"after_unknown"`
}

type rawConfiguration struct {
	ProviderConfig map[string]rawProviderConfig `json:"provider_config"`
	RootModule     *rawConfigModule             `json:"root_module"`
}

type rawProviderConfig struct {
	Name        string         `json:"name"`
	Expressions map[string]any `json:"expressions"`
}

type rawConfigModule struct {
	Resources   []rawConfigResource      `json:"resources"`
	ModuleCalls map[string]rawModuleCall `json:"module_calls"`
	Outputs     map[string]rawOutput     `json:"outputs"`
}

type rawConfigResource struct {
	Address     string         `json:"address"`
	Mode        string         `json:"mode"`
	Type        string         `json:"type"`
	Name        string         `json:"name"`
	Expressions map[string]any `json:"expressions"`
}

type rawModuleCall struct {
	Expressions map[string]any   `json:"expressions"`
	Module      *rawConfigModule `json:"module"`
}

type rawOutput struct {
	Expression map[string]any `json:"expression"`
}

// ParseFile reads and parses a Terraform `show -json` plan file.
func ParseFile(path string) (*PlanBundle, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open terraform plan %q: %w", path, err)
	}
	defer f.Close()
	return Parse(f)
}

// Parse parses Terraform `show -json` plan output from r into a PlanBundle.
func Parse(r io.Reader) (*PlanBundle, error) {
	var raw rawPlan
	if err := json.NewDecoder(r).Decode(&raw); err != nil {
		return nil, fmt.Errorf("decode terraform plan json: %w", err)
	}
	if strings.TrimSpace(raw.FormatVersion) == "" {
		return nil, fmt.Errorf("invalid terraform plan json: missing format_version")
	}

	bundle := &PlanBundle{
		Declared:         model.NewLayerSnapshot(model.LayerDeclared),
		AddressByCloudID: make(map[string]string),
		CloudIDByAddress: make(map[string]string),
	}

	deleteOnly := make(map[string]bool)
	unknownByAddr := make(map[string]map[string]any)
	for _, rc := range raw.ResourceChanges {
		if rc.Mode != "" && rc.Mode != "managed" {
			continue
		}
		bundle.Changes = append(bundle.Changes, ResourceChange{
			Address: rc.Address,
			Type:    rc.Type,
			Actions: slices.Clone(rc.Change.Actions),
			Before:  rc.Change.Before,
			After:   rc.Change.After,
		})
		if isDeleteOnly(rc.Change.Actions) {
			deleteOnly[rc.Address] = true
			continue
		}
		if unkMap, ok := rc.Change.AfterUnknown.(map[string]any); ok {
			unknownByAddr[rc.Address] = unkMap
		}
	}

	var priorResources []rawResource
	if raw.PriorState != nil && raw.PriorState.Values != nil && raw.PriorState.Values.RootModule != nil {
		priorResources = collectManagedResources(raw.PriorState.Values.RootModule, nil)
		bundle.PriorState = buildSnapshot(model.LayerState, priorResources, nil, nil)
		registerCloudIDMaps(bundle, priorResources)
	}

	var plannedResources []rawResource
	if raw.PlannedValues != nil && raw.PlannedValues.RootModule != nil {
		plannedResources = collectManagedResources(raw.PlannedValues.RootModule, deleteOnly)
	}
	resolver := newConfigResolver(raw.Configuration, plannedResources)
	bundle.Declared = buildSnapshot(model.LayerDeclared, plannedResources, unknownByAddr, resolver)
	registerCloudIDMaps(bundle, plannedResources)

	extractMetadata(bundle, &raw, plannedResources, priorResources)
	return bundle, nil
}

func isDeleteOnly(actions []string) bool {
	return len(actions) == 1 && actions[0] == "delete"
}

func isSupportedDataResource(resType string) bool {
	return resType == "aws_ec2_managed_prefix_list" || resType == "aws_prefix_list"
}

func collectManagedResources(mod *rawModule, skip map[string]bool) []rawResource {
	if mod == nil {
		return nil
	}
	var out []rawResource
	for _, res := range mod.Resources {
		if res.Mode != "" && res.Mode != "managed" && !(res.Mode == "data" && isSupportedDataResource(res.Type)) {
			continue
		}
		if skip != nil && skip[res.Address] {
			continue
		}
		if res.Values == nil {
			res.Values = make(map[string]any)
		}
		out = append(out, res)
	}
	for i := range mod.ChildModules {
		out = append(out, collectManagedResources(&mod.ChildModules[i], skip)...)
	}
	return out
}

func isCloudIDTrackedType(resType string) bool {
	switch resType {
	case "aws_vpc",
		"aws_subnet",
		"aws_internet_gateway",
		"aws_egress_only_internet_gateway",
		"aws_route_table",
		"aws_network_acl",
		"aws_default_network_acl",
		"aws_ec2_managed_prefix_list",
		"aws_lb",
		"aws_alb",
		"aws_lb_target_group",
		"aws_alb_target_group",
		"aws_security_group",
		"aws_eip",
		"aws_instance",
		"aws_db_instance",
		"aws_ecs_service",
		"aws_eks_cluster":
		return true
	default:
		return false
	}
}

func registerCloudIDMaps(bundle *PlanBundle, resources []rawResource) {
	for _, res := range resources {
		if res.Mode == "data" || !isCloudIDTrackedType(res.Type) {
			continue
		}
		id := strVal(res.Values, "id")
		cloudID := id
		switch res.Type {
		case "aws_db_instance":
			identifier := strVal(res.Values, "identifier")
			if identifier != "" {
				cloudID = identifier
				if identifier != id {
					bundle.AddressByCloudID[identifier] = res.Address
				}
			}
		case "aws_default_network_acl":
			defID := strVal(res.Values, "default_network_acl_id")
			if defID != "" {
				if cloudID == "" {
					cloudID = defID
				}
				if defID != id {
					bundle.AddressByCloudID[defID] = res.Address
				}
			}
		case "aws_lb", "aws_alb", "aws_lb_target_group", "aws_alb_target_group":
			arn := strVal(res.Values, "arn")
			if arn != "" {
				cloudID = arn
				if arn != id {
					bundle.AddressByCloudID[arn] = res.Address
				}
			}
		case "aws_ecs_service":
			name := strVal(res.Values, "name")
			if cloudID == "" && name != "" {
				cloudID = name
			}
			if name != "" && name != id {
				if _, exists := bundle.AddressByCloudID[name]; !exists {
					bundle.AddressByCloudID[name] = res.Address
				}
			}
		case "aws_eks_cluster":
			name := strVal(res.Values, "name")
			if name != "" {
				cloudID = name
				if name != id {
					bundle.AddressByCloudID[name] = res.Address
				}
			}
			if arn := strVal(res.Values, "arn"); arn != "" && arn != id && arn != name {
				bundle.AddressByCloudID[arn] = res.Address
			}
		}
		if id != "" {
			bundle.AddressByCloudID[id] = res.Address
		}
		if cloudID != "" && bundle.CloudIDByAddress[res.Address] == "" {
			bundle.CloudIDByAddress[res.Address] = cloudID
		}
	}
}

func extractMetadata(bundle *PlanBundle, raw *rawPlan, planned, prior []rawResource) {
	if raw.Configuration != nil {
		if cfg, ok := raw.Configuration.ProviderConfig["aws"]; ok {
			if region := exprConstantString(cfg.Expressions["region"]); region != "" {
				bundle.Region = region
			}
		}
		if bundle.Region == "" {
			for _, name := range sortedMapKeys(raw.Configuration.ProviderConfig) {
				cfg := raw.Configuration.ProviderConfig[name]
				if cfg.Name != "aws" && !strings.HasPrefix(name, "aws.") {
					continue
				}
				if region := exprConstantString(cfg.Expressions["region"]); region != "" {
					bundle.Region = region
					break
				}
			}
		}
	}

	scan := func(v any) {
		if bundle.AccountID != "" && bundle.Region != "" {
			return
		}
		acct, reg := findAWSARNMetadata(v)
		if bundle.AccountID == "" && acct != "" {
			bundle.AccountID = acct
		}
		if bundle.Region == "" && reg != "" {
			bundle.Region = reg
		}
	}

	for _, res := range planned {
		if res.Mode == "data" {
			continue
		}
		scan(res.Values)
	}
	for _, res := range prior {
		if res.Mode == "data" {
			continue
		}
		scan(res.Values)
	}
	for _, ch := range bundle.Changes {
		scan(ch.Before)
		scan(ch.After)
	}
}

func findAWSARNMetadata(v any) (accountID, region string) {
	switch val := v.(type) {
	case string:
		m := awsARNRegex.FindStringSubmatch(strings.TrimSpace(val))
		if len(m) == 3 {
			return m[2], m[1]
		}
	case map[string]any:
		if arn, ok := val["arn"].(string); ok {
			a, r := findAWSARNMetadata(arn)
			if a != "" {
				accountID = a
			}
			if r != "" {
				region = r
			}
		}
		if accountID != "" && region != "" {
			return accountID, region
		}
		for _, k := range sortedMapKeys(val) {
			if k == "arn" {
				continue
			}
			a, r := findAWSARNMetadata(val[k])
			if accountID == "" && a != "" {
				accountID = a
			}
			if region == "" && r != "" {
				region = r
			}
			if accountID != "" && region != "" {
				return accountID, region
			}
		}
	case []any:
		for _, elem := range val {
			a, r := findAWSARNMetadata(elem)
			if accountID == "" && a != "" {
				accountID = a
			}
			if region == "" && r != "" {
				region = r
			}
			if accountID != "" && region != "" {
				return accountID, region
			}
		}
	}
	return accountID, region
}

type lbListenerRef struct {
	lb  *model.LoadBalancer
	idx int
}

type snapshotBuilder struct {
	snap             *model.LayerSnapshot
	unknownByAddr    map[string]map[string]any
	resolver         *configResolver
	keyByAddr        map[string]string
	sgByKey          map[string]*model.SecurityGroup
	rtByKey          map[string]*model.RouteTable
	naclByKey        map[string]*model.NetworkACL
	defaultNACLToVPC map[string]string
	plByKey          map[string]*model.ManagedPrefixList
	lbByKey          map[string]*model.LoadBalancer
	tgByKey          map[string]*model.TargetGroup
	listenerByKey    map[string]lbListenerRef
	eksByKey         map[string]*model.Workload
	eipByKey         map[string]*model.EIP
	eipByPublicIP    map[string]*model.EIP
	subnetByKey      map[string]*model.Subnet
	dbGroupByKey     map[string]*model.DBSubnetGroup
}

func buildSnapshot(layer model.Layer, resources []rawResource, unknownByAddr map[string]map[string]any, resolver *configResolver) *model.LayerSnapshot {
	b := &snapshotBuilder{
		snap:             model.NewLayerSnapshot(layer),
		unknownByAddr:    unknownByAddr,
		resolver:         resolver,
		keyByAddr:        make(map[string]string, len(resources)),
		sgByKey:          make(map[string]*model.SecurityGroup),
		rtByKey:          make(map[string]*model.RouteTable),
		naclByKey:        make(map[string]*model.NetworkACL),
		defaultNACLToVPC: make(map[string]string),
		plByKey:          make(map[string]*model.ManagedPrefixList),
		lbByKey:          make(map[string]*model.LoadBalancer),
		tgByKey:          make(map[string]*model.TargetGroup),
		listenerByKey:    make(map[string]lbListenerRef),
		eksByKey:         make(map[string]*model.Workload),
		eipByKey:         make(map[string]*model.EIP),
		eipByPublicIP:    make(map[string]*model.EIP),
		subnetByKey:      make(map[string]*model.Subnet),
		dbGroupByKey:     make(map[string]*model.DBSubnetGroup),
	}

	for _, res := range resources {
		b.registerPrimary(res)
	}

	for _, res := range resources {
		b.linkPrimary(res)
	}

	for _, res := range resources {
		b.linkAssociationOrRule(res)
	}

	for _, k := range sortedMapKeys(b.snap.NetworkACLs) {
		nacl := b.snap.NetworkACLs[k]
		if nacl.CloudID != "" {
			if vpcKey, ok := b.defaultNACLToVPC[nacl.CloudID]; ok {
				nacl.IsDefault = true
				if nacl.VPCKey == "" {
					nacl.VPCKey = vpcKey
				}
			}
		}
		if nacl.VPCKey == "" {
			nacl.VPCKey = b.inferVPCFromSubnets(nacl.SubnetKeys)
		}
		sortNACLRules(nacl.IngressRules)
		sortNACLRules(nacl.EgressRules)
	}

	for _, k := range sortedMapKeys(b.snap.DBSubnetGroups) {
		grp := b.snap.DBSubnetGroups[k]
		if grp.VPCKey == "" {
			grp.VPCKey = b.inferVPCFromSubnets(grp.SubnetKeys)
		}
	}

	for _, k := range sortedMapKeys(b.snap.LoadBalancers) {
		lb := b.snap.LoadBalancers[k]
		if lb.VPCKey == "" {
			lb.VPCKey = b.inferVPCFromSubnets(lb.SubnetKeys)
		}
	}

	for _, k := range sortedMapKeys(b.snap.Workloads) {
		w := b.snap.Workloads[k]
		if w.VPCKey != "" {
			continue
		}
		if vpcKey := b.inferVPCFromSubnets(w.SubnetKeys); vpcKey != "" {
			w.VPCKey = vpcKey
		} else if w.DBSubnetGroupName != "" {
			if grp := b.dbGroupByKey[w.DBSubnetGroupName]; grp != nil {
				w.VPCKey = grp.VPCKey
			}
		}
		if w.VPCKey == "" {
			w.VPCKey = b.inferVPCFromSGs(w.AttachedSGKeys)
		}
	}

	return b.snap
}

func (b *snapshotBuilder) inferVPCFromSubnets(subnetKeys []string) string {
	for _, sk := range subnetKeys {
		if sub := b.subnetByKey[sk]; sub != nil && sub.VPCKey != "" {
			return sub.VPCKey
		}
	}
	return ""
}

func (b *snapshotBuilder) inferVPCFromSGs(sgKeys []string) string {
	for _, sgk := range sgKeys {
		if sg := b.sgByKey[sgk]; sg != nil && sg.VPCKey != "" {
			return sg.VPCKey
		}
	}
	return ""
}

func logicalKey(res rawResource) string {
	switch res.Type {
	case "aws_db_subnet_group":
		if name := strVal(res.Values, "name"); name != "" {
			return name
		}
		if id := strVal(res.Values, "id"); id != "" {
			return id
		}
	case "aws_db_instance":
		if ident := strVal(res.Values, "identifier"); ident != "" {
			return ident
		}
		if id := strVal(res.Values, "id"); id != "" {
			return id
		}
	case "aws_default_network_acl":
		if id := strVal(res.Values, "id"); id != "" {
			return id
		}
		if defID := strVal(res.Values, "default_network_acl_id"); defID != "" {
			return defID
		}
	case "aws_lb", "aws_alb", "aws_lb_target_group", "aws_alb_target_group", "aws_lb_listener", "aws_alb_listener":
		if arn := strVal(res.Values, "arn"); arn != "" {
			return arn
		}
		if id := strVal(res.Values, "id"); id != "" {
			return id
		}
	case "aws_eks_cluster", "aws_ecs_cluster":
		if name := strVal(res.Values, "name"); name != "" {
			return name
		}
		if id := strVal(res.Values, "id"); id != "" {
			return id
		}
	default:
		if id := strVal(res.Values, "id"); id != "" {
			return id
		}
	}
	return "tf:" + res.Address
}

func (b *snapshotBuilder) registerPrimary(res rawResource) {
	key := logicalKey(res)
	b.keyByAddr[res.Address] = key
	layer := b.snap.Layer

	switch res.Type {
	case "aws_vpc":
		b.snap.VPCs[key] = &model.VPC{
			LogicalKey:       key,
			CloudID:          strVal(res.Values, "id"),
			TerraformAddress: res.Address,
			CIDRBlock:        strVal(res.Values, "cidr_block"),
			OriginLayer:      layer,
		}
		if defNACL := strVal(res.Values, "default_network_acl_id"); defNACL != "" {
			b.defaultNACLToVPC[defNACL] = key
		}
	case "aws_subnet":
		sub := &model.Subnet{
			LogicalKey:           key,
			CloudID:              strVal(res.Values, "id"),
			TerraformAddress:     res.Address,
			CIDRBlock:            strVal(res.Values, "cidr_block"),
			AvailabilityZone:     strVal(res.Values, "availability_zone"),
			MapPublicIPOnLaunch:  boolVal(res.Values, "map_public_ip_on_launch"),
			AssignIPv6OnCreation: boolVal(res.Values, "assign_ipv6_address_on_creation"),
			OriginLayer:          layer,
		}
		b.snap.Subnets[key] = sub
		registerAliases(b.subnetByKey, sub, key, sub.CloudID, res.Address)
	case "aws_internet_gateway", "aws_egress_only_internet_gateway":
		b.snap.InternetGateways[key] = &model.InternetGateway{
			LogicalKey:       key,
			CloudID:          strVal(res.Values, "id"),
			TerraformAddress: res.Address,
			IsEgressOnly:     res.Type == "aws_egress_only_internet_gateway",
			OriginLayer:      layer,
		}
	case "aws_route_table":
		rt := &model.RouteTable{
			LogicalKey:       key,
			CloudID:          strVal(res.Values, "id"),
			TerraformAddress: res.Address,
			OriginLayer:      layer,
		}
		b.snap.RouteTables[key] = rt
		registerAliases(b.rtByKey, rt, key, rt.CloudID, res.Address)
	case "aws_network_acl", "aws_default_network_acl":
		id := strVal(res.Values, "id")
		defID := strVal(res.Values, "default_network_acl_id")
		cloudID := firstNonEmpty(id, defID)
		isDefault := res.Type == "aws_default_network_acl" || (defID != "" && (id == "" || id == defID)) || boolVal(res.Values, "is_default")
		nacl := &model.NetworkACL{
			LogicalKey:       key,
			CloudID:          cloudID,
			TerraformAddress: res.Address,
			IsDefault:        isDefault,
			OriginLayer:      layer,
		}
		b.snap.NetworkACLs[key] = nacl
		registerAliases(b.naclByKey, nacl, key, id, defID, res.Address)
	case "aws_ec2_managed_prefix_list", "aws_prefix_list":
		id := strVal(res.Values, "id")
		name := strVal(res.Values, "name")
		addrFamily := strVal(res.Values, "address_family")
		if existing := b.snap.ManagedPrefixLists[key]; existing != nil {
			if res.Mode != "data" {
				existing.TerraformAddress = res.Address
			} else if existing.TerraformAddress == "" {
				existing.TerraformAddress = res.Address
			}
			if existing.CloudID == "" {
				existing.CloudID = id
			}
			if existing.Name == "" {
				existing.Name = name
			}
			if existing.AddressFamily == "" {
				existing.AddressFamily = addrFamily
			}
			registerAliases(b.plByKey, existing, key, id, res.Address)
			return
		}
		pl := &model.ManagedPrefixList{
			LogicalKey:       key,
			CloudID:          id,
			TerraformAddress: res.Address,
			Name:             name,
			AddressFamily:    addrFamily,
			OriginLayer:      layer,
		}
		b.snap.ManagedPrefixLists[key] = pl
		registerAliases(b.plByKey, pl, key, id, res.Address)
	case "aws_lb", "aws_alb":
		arn := strVal(res.Values, "arn")
		id := strVal(res.Values, "id")
		lbType := strings.ToLower(strVal(res.Values, "load_balancer_type"))
		if lbType == "" {
			lbType = "application"
		}
		scheme := "internet-facing"
		if boolVal(res.Values, "internal") {
			scheme = "internal"
		}
		lb := &model.LoadBalancer{
			LogicalKey:       key,
			CloudID:          firstNonEmpty(arn, id),
			TerraformAddress: res.Address,
			Name:             strVal(res.Values, "name"),
			Type:             lbType,
			Scheme:           scheme,
			DNSName:          strVal(res.Values, "dns_name"),
			OriginLayer:      layer,
		}
		b.snap.LoadBalancers[key] = lb
		registerAliases(b.lbByKey, lb, key, arn, id, res.Address)
	case "aws_lb_target_group", "aws_alb_target_group":
		arn := strVal(res.Values, "arn")
		id := strVal(res.Values, "id")
		targetType := strings.ToLower(strVal(res.Values, "target_type"))
		if targetType == "" {
			targetType = "instance"
		}
		tg := &model.TargetGroup{
			LogicalKey:       key,
			CloudID:          firstNonEmpty(arn, id),
			TerraformAddress: res.Address,
			Name:             strVal(res.Values, "name"),
			Port:             intVal(res.Values, "port"),
			Protocol:         strings.ToUpper(strVal(res.Values, "protocol")),
			TargetType:       targetType,
			OriginLayer:      layer,
		}
		b.snap.TargetGroups[key] = tg
		registerAliases(b.tgByKey, tg, key, arn, id, res.Address)
	case "aws_security_group":
		sg := &model.SecurityGroup{
			LogicalKey:       key,
			CloudID:          strVal(res.Values, "id"),
			TerraformAddress: res.Address,
			Name:             strVal(res.Values, "name"),
			OriginLayer:      layer,
		}
		b.snap.SecurityGroups[key] = sg
		registerAliases(b.sgByKey, sg, key, sg.CloudID, res.Address)
	case "aws_db_subnet_group":
		name := strVal(res.Values, "name")
		if name == "" {
			name = strVal(res.Values, "id")
		}
		grp := &model.DBSubnetGroup{
			LogicalKey:       key,
			Name:             name,
			TerraformAddress: res.Address,
			OriginLayer:      layer,
		}
		b.snap.DBSubnetGroups[key] = grp
		registerAliases(b.dbGroupByKey, grp, key, grp.Name, res.Address)
	case "aws_eip":
		eip := &model.EIP{
			LogicalKey:       key,
			CloudID:          strVal(res.Values, "id"),
			TerraformAddress: res.Address,
			PublicIP:         strVal(res.Values, "public_ip"),
			OriginLayer:      layer,
		}
		b.snap.EIPs[key] = eip
		registerAliases(b.eipByKey, eip, key, eip.CloudID, res.Address)
		if eip.PublicIP != "" {
			b.eipByPublicIP[eip.PublicIP] = eip
		}
	case "aws_instance":
		w := &model.Workload{
			LogicalKey:       key,
			TerraformAddress: res.Address,
			CloudID:          strVal(res.Values, "id"),
			Kind:             "ec2",
			PublicIP:         strVal(res.Values, "public_ip"),
			IPv6Addresses:    strSliceVal(res.Values, "ipv6_addresses"),
			OriginLayer:      layer,
		}
		if !isExactUnknownAttr(b.unknownByAddr[res.Address], "associate_public_ip_address") {
			w.AssociatePublicIP = boolPtrVal(res.Values, "associate_public_ip_address")
		}
		b.snap.Workloads[key] = w
	case "aws_db_instance":
		cloudID := strVal(res.Values, "identifier")
		if cloudID == "" {
			cloudID = strVal(res.Values, "id")
		}
		endpoint := strVal(res.Values, "endpoint")
		if endpoint == "" {
			endpoint = strVal(res.Values, "address")
		}
		b.snap.Workloads[key] = &model.Workload{
			LogicalKey:         key,
			TerraformAddress:   res.Address,
			CloudID:            cloudID,
			Kind:               "rds",
			PubliclyAccessible: boolVal(res.Values, "publicly_accessible"),
			Port:               intVal(res.Values, "port"),
			Endpoint:           endpoint,
			OriginLayer:        layer,
		}
	case "aws_ecs_service":
		cloudID := firstNonEmpty(strVal(res.Values, "id"), strVal(res.Values, "name"))
		b.snap.Workloads[key] = &model.Workload{
			LogicalKey:       key,
			TerraformAddress: res.Address,
			CloudID:          cloudID,
			Kind:             "ecs",
			OriginLayer:      layer,
		}
	case "aws_eks_cluster":
		name := strVal(res.Values, "name")
		cloudID := firstNonEmpty(name, strVal(res.Values, "id"))
		w := &model.Workload{
			LogicalKey:           key,
			TerraformAddress:     res.Address,
			CloudID:              cloudID,
			Kind:                 "eks",
			Port:                 6443,
			Endpoint:             strVal(res.Values, "endpoint"),
			ClusterName:          name,
			EndpointPublicAccess: true,
			OriginLayer:          layer,
		}
		b.snap.Workloads[key] = w
		registerAliases(b.eksByKey, w, key, cloudID, name, strVal(res.Values, "id"), res.Address)
	}
}

func (b *snapshotBuilder) linkPrimary(res rawResource) {
	unk := b.unknownByAddr[res.Address]
	key := b.keyByAddr[res.Address]

	switch res.Type {
	case "aws_subnet":
		if sub := b.snap.Subnets[key]; sub != nil {
			sub.VPCKey = b.resolveSingle(res.Address, res.Values, unk, "vpc_id", "", -1)
		}
	case "aws_internet_gateway", "aws_egress_only_internet_gateway":
		if igw := b.snap.InternetGateways[key]; igw != nil {
			igw.VPCKey = b.resolveSingle(res.Address, res.Values, unk, "vpc_id", "", -1)
		}
	case "aws_route_table":
		rt := b.snap.RouteTables[key]
		if rt == nil {
			return
		}
		rt.VPCKey = b.resolveSingle(res.Address, res.Values, unk, "vpc_id", "", -1)
		for i, rMap := range mapSliceVal(res.Values, "route") {
			blockUnk := nestedUnknownMap(unk, "route", i)
			blockIdx := i
			if b.resolver != nil {
				blockIdx = b.resolver.matchRouteBlockIndex(res.Address, rMap, i)
			}
			b.appendRoute(rt, res.Address, rMap, blockUnk, "route", blockIdx)
		}
	case "aws_network_acl", "aws_default_network_acl":
		nacl := b.snap.NetworkACLs[key]
		if nacl == nil {
			return
		}
		nacl.VPCKey = b.resolveSingle(res.Address, res.Values, unk, "vpc_id", "", -1)
		if nacl.VPCKey == "" && res.Type == "aws_default_network_acl" {
			if refKey := b.resolveSingle(res.Address, res.Values, unk, "default_network_acl_id", "", -1); refKey != "" {
				if b.snap.VPCs[refKey] != nil {
					nacl.VPCKey = refKey
				}
			}
		}
		for _, subKey := range b.resolveList(res.Address, res.Values, unk, "subnet_ids", "", -1) {
			nacl.SubnetKeys = appendUnique(nacl.SubnetKeys, subKey)
		}
		for _, ing := range mapSliceVal(res.Values, "ingress") {
			appendNACLRule(nacl, ing, "rule_no", "rule_number", "action", "rule_action", false)
		}
		for _, eg := range mapSliceVal(res.Values, "egress") {
			appendNACLRule(nacl, eg, "rule_no", "rule_number", "action", "rule_action", true)
		}
	case "aws_ec2_managed_prefix_list", "aws_prefix_list":
		pl := b.snap.ManagedPrefixLists[key]
		if pl == nil {
			return
		}
		for _, entry := range mapSliceVal(res.Values, "entry") {
			if c := strVal(entry, "cidr"); c != "" {
				pl.CIDRs = appendUnique(pl.CIDRs, normalizeCIDROrRaw(c))
			}
		}
		for _, entry := range mapSliceVal(res.Values, "entries") {
			if c := strVal(entry, "cidr"); c != "" {
				pl.CIDRs = appendUnique(pl.CIDRs, normalizeCIDROrRaw(c))
			}
		}
		for _, c := range strSliceVal(res.Values, "cidr_blocks") {
			pl.CIDRs = appendUnique(pl.CIDRs, normalizeCIDROrRaw(c))
		}
	case "aws_lb", "aws_alb":
		lb := b.snap.LoadBalancers[key]
		if lb == nil {
			return
		}
		lb.VPCKey = b.resolveSingle(res.Address, res.Values, unk, "vpc_id", "", -1)
		for _, subKey := range b.resolveList(res.Address, res.Values, unk, "subnets", "", -1) {
			lb.SubnetKeys = appendUnique(lb.SubnetKeys, subKey)
		}
		mappings := mapSliceOrObjectVal(res.Values, "subnet_mapping")
		needsMappingFallback := len(mappings) == 0
		for i, sm := range mappings {
			smUnk := nestedUnknownMap(unk, "subnet_mapping", i)
			if strVal(sm, "subnet_id") == "" || isUnknownAttr(smUnk, "subnet_id") {
				needsMappingFallback = true
			}
			if subKey := b.resolveSinglePath(res.Address, sm, smUnk, []exprStep{{"subnet_mapping", i}}, "subnet_id"); subKey != "" {
				lb.SubnetKeys = appendUnique(lb.SubnetKeys, subKey)
			}
		}
		if needsMappingFallback && b.resolver != nil {
			n := b.resolver.exprBlockCount(res.Address, nil, "subnet_mapping")
			for i := 0; i < n; i++ {
				if subKey := b.resolveSinglePath(res.Address, nil, map[string]any{"*": true}, []exprStep{{"subnet_mapping", i}}, "subnet_id"); subKey != "" {
					lb.SubnetKeys = appendUnique(lb.SubnetKeys, subKey)
				}
			}
		}
		for _, sgKey := range b.resolveList(res.Address, res.Values, unk, "security_groups", "", -1) {
			lb.SecurityGroupKeys = appendUnique(lb.SecurityGroupKeys, sgKey)
		}
	case "aws_lb_target_group", "aws_alb_target_group":
		if tg := b.snap.TargetGroups[key]; tg != nil {
			tg.VPCKey = b.resolveSingle(res.Address, res.Values, unk, "vpc_id", "", -1)
		}
	case "aws_lb_listener", "aws_alb_listener":
		lbKey := b.resolveSingle(res.Address, res.Values, unk, "load_balancer_arn", "", -1)
		lb := b.lbByKey[lbKey]
		if lb == nil {
			return
		}
		arn := strVal(res.Values, "arn")
		id := strVal(res.Values, "id")
		listener := model.LBListener{
			LogicalKey:             key,
			CloudID:                firstNonEmpty(arn, id),
			Port:                   intVal(res.Values, "port"),
			Protocol:               strings.ToUpper(strVal(res.Values, "protocol")),
			DefaultTargetGroupKeys: b.extractLBActionTargetGroups(res.Address, res.Values, unk, "default_action"),
		}
		lb.Listeners = append(lb.Listeners, listener)
		ref := lbListenerRef{lb: lb, idx: len(lb.Listeners) - 1}
		registerAliases(b.listenerByKey, ref, key, arn, id, res.Address)
	case "aws_security_group":
		sg := b.snap.SecurityGroups[key]
		if sg == nil {
			return
		}
		sg.VPCKey = b.resolveSingle(res.Address, res.Values, unk, "vpc_id", "", -1)
		for i, ing := range mapSliceVal(res.Values, "ingress") {
			blockUnk := nestedUnknownMap(unk, "ingress", i)
			blockIdx := i
			if b.resolver != nil {
				blockIdx = b.resolver.matchIngressBlockIndex(res.Address, ing, i)
			}
			b.appendSGRules(sg, res.Address, ing, blockUnk, "ingress", blockIdx, "protocol", "security_groups", false, "prefix_list_ids", "cidr_blocks", "ipv6_cidr_blocks")
		}
	case "aws_db_subnet_group":
		if grp := b.snap.DBSubnetGroups[key]; grp != nil {
			grp.VPCKey = b.resolveSingle(res.Address, res.Values, unk, "vpc_id", "", -1)
			grp.SubnetKeys = b.resolveList(res.Address, res.Values, unk, "subnet_ids", "", -1)
		}
	case "aws_instance":
		w := b.snap.Workloads[key]
		if w == nil {
			return
		}
		w.VPCKey = b.resolveSingle(res.Address, res.Values, unk, "vpc_id", "", -1)
		if subKey := b.resolveSingle(res.Address, res.Values, unk, "subnet_id", "", -1); subKey != "" {
			w.SubnetKeys = appendUnique(w.SubnetKeys, subKey)
		}
		sgKeys := b.resolveList(res.Address, res.Values, unk, "vpc_security_group_ids", "", -1)
		if len(sgKeys) == 0 {
			sgKeys = b.resolveList(res.Address, res.Values, unk, "security_groups", "", -1)
		}
		w.AttachedSGKeys = sgKeys
	case "aws_db_instance":
		w := b.snap.Workloads[key]
		if w == nil {
			return
		}
		w.VPCKey = b.resolveSingle(res.Address, res.Values, unk, "vpc_id", "", -1)
		w.DBSubnetGroupName = b.resolveSingle(res.Address, res.Values, unk, "db_subnet_group_name", "", -1)
		w.AttachedSGKeys = b.resolveList(res.Address, res.Values, unk, "vpc_security_group_ids", "", -1)
	case "aws_ecs_service":
		w := b.snap.Workloads[key]
		if w == nil {
			return
		}
		w.ClusterName = b.resolveSingle(res.Address, res.Values, unk, "cluster", "", -1)
		ncs := mapSliceOrObjectVal(res.Values, "network_configuration")
		if len(ncs) > 0 {
			for i, nc := range ncs {
				ncUnk := nestedUnknownMap(unk, "network_configuration", i)
				step := []exprStep{{"network_configuration", i}}
				for _, subKey := range b.resolveListPath(res.Address, nc, ncUnk, step, "subnets") {
					w.SubnetKeys = appendUnique(w.SubnetKeys, subKey)
				}
				for _, sgKey := range b.resolveListPath(res.Address, nc, ncUnk, step, "security_groups") {
					w.AttachedSGKeys = appendUnique(w.AttachedSGKeys, sgKey)
				}
				if !isExactUnknownAttr(ncUnk, "assign_public_ip") {
					if ptr := boolPtrVal(nc, "assign_public_ip"); ptr != nil {
						w.AssociatePublicIP = ptr
					}
				}
			}
		} else if b.resolver != nil {
			n := b.resolver.exprBlockCount(res.Address, nil, "network_configuration")
			for i := 0; i < n; i++ {
				step := []exprStep{{"network_configuration", i}}
				for _, subKey := range b.resolveListPath(res.Address, nil, map[string]any{"*": true}, step, "subnets") {
					w.SubnetKeys = appendUnique(w.SubnetKeys, subKey)
				}
				for _, sgKey := range b.resolveListPath(res.Address, nil, map[string]any{"*": true}, step, "security_groups") {
					w.AttachedSGKeys = appendUnique(w.AttachedSGKeys, sgKey)
				}
				if blk := b.resolver.exprBlockAt(res.Address, nil, "network_configuration", i); blk != nil {
					if v, ok := exprConstantBool(blk["assign_public_ip"]); ok {
						val := v
						w.AssociatePublicIP = &val
					}
				}
			}
		}
		lbs := mapSliceOrObjectVal(res.Values, "load_balancer")
		needsLBFallback := len(lbs) == 0
		for i, lbBlk := range lbs {
			lbUnk := nestedUnknownMap(unk, "load_balancer", i)
			step := []exprStep{{"load_balancer", i}}
			if strVal(lbBlk, "target_group_arn") == "" || isUnknownAttr(lbUnk, "target_group_arn") {
				needsLBFallback = true
			}
			if tgKey := b.resolveSinglePath(res.Address, lbBlk, lbUnk, step, "target_group_arn"); tgKey != "" {
				w.TargetGroupKeys = appendUnique(w.TargetGroupKeys, tgKey)
			}
			if p := intVal(lbBlk, "container_port"); p > 0 {
				w.ContainerPorts = appendUniqueInt(w.ContainerPorts, p)
			}
		}
		if needsLBFallback && b.resolver != nil {
			n := b.resolver.exprBlockCount(res.Address, nil, "load_balancer")
			for i := 0; i < n; i++ {
				step := []exprStep{{"load_balancer", i}}
				if tgKey := b.resolveSinglePath(res.Address, nil, map[string]any{"*": true}, step, "target_group_arn"); tgKey != "" {
					w.TargetGroupKeys = appendUnique(w.TargetGroupKeys, tgKey)
				}
				if blk := b.resolver.exprBlockAt(res.Address, nil, "load_balancer", i); blk != nil {
					if p := exprConstantInt(blk["container_port"]); p > 0 {
						w.ContainerPorts = appendUniqueInt(w.ContainerPorts, p)
					}
				}
			}
		}
	case "aws_eks_cluster":
		w := b.snap.Workloads[key]
		if w == nil {
			return
		}
		vcs := mapSliceOrObjectVal(res.Values, "vpc_config")
		if len(vcs) > 0 {
			for i, vc := range vcs {
				vcUnk := nestedUnknownMap(unk, "vpc_config", i)
				step := []exprStep{{"vpc_config", i}}
				if vpcKey := b.resolveSinglePath(res.Address, vc, vcUnk, step, "vpc_id"); vpcKey != "" {
					w.VPCKey = vpcKey
				}
				for _, subKey := range b.resolveListPath(res.Address, vc, vcUnk, step, "subnet_ids") {
					w.SubnetKeys = appendUnique(w.SubnetKeys, subKey)
				}
				for _, sgKey := range b.resolveListPath(res.Address, vc, vcUnk, step, "security_group_ids") {
					w.AttachedSGKeys = appendUnique(w.AttachedSGKeys, sgKey)
				}
				if clusterSG := b.resolveSinglePath(res.Address, vc, vcUnk, step, "cluster_security_group_id"); clusterSG != "" {
					w.AttachedSGKeys = appendUnique(w.AttachedSGKeys, clusterSG)
				}
				if !isExactUnknownAttr(vcUnk, "endpoint_public_access") {
					if ptr := boolPtrVal(vc, "endpoint_public_access"); ptr != nil {
						w.EndpointPublicAccess = *ptr
					}
				}
				for _, c := range strSliceVal(vc, "public_access_cidrs") {
					w.PublicAccessCIDRs = appendUnique(w.PublicAccessCIDRs, normalizeCIDROrRaw(c))
				}
			}
		} else if b.resolver != nil {
			n := b.resolver.exprBlockCount(res.Address, nil, "vpc_config")
			for i := 0; i < n; i++ {
				step := []exprStep{{"vpc_config", i}}
				if vpcKey := b.resolveSinglePath(res.Address, nil, map[string]any{"*": true}, step, "vpc_id"); vpcKey != "" {
					w.VPCKey = vpcKey
				}
				for _, subKey := range b.resolveListPath(res.Address, nil, map[string]any{"*": true}, step, "subnet_ids") {
					w.SubnetKeys = appendUnique(w.SubnetKeys, subKey)
				}
				for _, sgKey := range b.resolveListPath(res.Address, nil, map[string]any{"*": true}, step, "security_group_ids") {
					w.AttachedSGKeys = appendUnique(w.AttachedSGKeys, sgKey)
				}
				if clusterSG := b.resolveSinglePath(res.Address, nil, map[string]any{"*": true}, step, "cluster_security_group_id"); clusterSG != "" {
					w.AttachedSGKeys = appendUnique(w.AttachedSGKeys, clusterSG)
				}
				if blk := b.resolver.exprBlockAt(res.Address, nil, "vpc_config", i); blk != nil {
					if v, ok := exprConstantBool(blk["endpoint_public_access"]); ok {
						w.EndpointPublicAccess = v
					}
					for _, c := range exprConstantStringSlice(blk["public_access_cidrs"]) {
						w.PublicAccessCIDRs = appendUnique(w.PublicAccessCIDRs, normalizeCIDROrRaw(c))
					}
				}
			}
		}
	case "aws_eip":
		if eip := b.snap.EIPs[key]; eip != nil {
			if instKey := b.resolveSingle(res.Address, res.Values, unk, "instance", "", -1); instKey != "" {
				eip.InstanceKey = instKey
			}
			if eniKey := b.resolveSingle(res.Address, res.Values, unk, "network_interface", "", -1); eniKey != "" {
				eip.ENIKey = eniKey
			}
		}
	}
}

func (b *snapshotBuilder) linkAssociationOrRule(res rawResource) {
	unk := b.unknownByAddr[res.Address]

	switch res.Type {
	case "aws_route":
		rtKey := b.resolveSingle(res.Address, res.Values, unk, "route_table_id", "", -1)
		if rt := b.rtByKey[rtKey]; rt != nil {
			b.appendRoute(rt, res.Address, res.Values, unk, "", -1)
		}
	case "aws_route_table_association":
		rtKey := b.resolveSingle(res.Address, res.Values, unk, "route_table_id", "", -1)
		subKey := b.resolveSingle(res.Address, res.Values, unk, "subnet_id", "", -1)
		if rt := b.rtByKey[rtKey]; rt != nil && subKey != "" {
			rt.SubnetKeys = appendUnique(rt.SubnetKeys, subKey)
		}
	case "aws_main_route_table_association":
		rtKey := b.resolveSingle(res.Address, res.Values, unk, "route_table_id", "", -1)
		vpcKey := b.resolveSingle(res.Address, res.Values, unk, "vpc_id", "", -1)
		if rt := b.rtByKey[rtKey]; rt != nil {
			rt.IsMain = true
			if rt.VPCKey == "" && vpcKey != "" {
				rt.VPCKey = vpcKey
			}
		}
	case "aws_network_acl_rule":
		naclKey := b.resolveSingle(res.Address, res.Values, unk, "network_acl_id", "", -1)
		if nacl := b.naclByKey[naclKey]; nacl != nil {
			appendNACLRule(nacl, res.Values, "rule_number", "rule_no", "rule_action", "action", boolVal(res.Values, "egress"))
		}
	case "aws_network_acl_association":
		naclKey := b.resolveSingle(res.Address, res.Values, unk, "network_acl_id", "", -1)
		subKey := b.resolveSingle(res.Address, res.Values, unk, "subnet_id", "", -1)
		if nacl := b.naclByKey[naclKey]; nacl != nil && subKey != "" {
			nacl.SubnetKeys = appendUnique(nacl.SubnetKeys, subKey)
		}
	case "aws_ec2_managed_prefix_list_entry":
		plKey := b.resolveSingle(res.Address, res.Values, unk, "prefix_list_id", "", -1)
		if pl := b.plByKey[plKey]; pl != nil {
			if c := strVal(res.Values, "cidr"); c != "" {
				pl.CIDRs = appendUnique(pl.CIDRs, normalizeCIDROrRaw(c))
			}
		}
	case "aws_security_group_rule":
		if !strings.EqualFold(strVal(res.Values, "type"), "ingress") {
			return
		}
		sgKey := b.resolveSingle(res.Address, res.Values, unk, "security_group_id", "", -1)
		if sg := b.sgByKey[sgKey]; sg != nil {
			b.appendSGRules(sg, res.Address, res.Values, unk, "", -1, "protocol", "source_security_group_id", true, "prefix_list_ids", "cidr_blocks", "ipv6_cidr_blocks")
		}
	case "aws_vpc_security_group_ingress_rule":
		sgKey := b.resolveSingle(res.Address, res.Values, unk, "security_group_id", "", -1)
		if sg := b.sgByKey[sgKey]; sg != nil {
			protoField := "ip_protocol"
			if strVal(res.Values, protoField) == "" && strVal(res.Values, "protocol") != "" {
				protoField = "protocol"
			}
			b.appendVpcSGIngressRule(sg, res.Address, res.Values, unk, protoField)
		}
	case "aws_lb_target_group_attachment", "aws_alb_target_group_attachment":
		tgKey := b.resolveSingle(res.Address, res.Values, unk, "target_group_arn", "", -1)
		tg := b.tgByKey[tgKey]
		if tg == nil {
			return
		}
		targetID := b.resolveSingle(res.Address, res.Values, unk, "target_id", "", -1)
		if targetID == "" {
			return
		}
		target := model.LBTarget{
			ID:   targetID,
			Port: intVal(res.Values, "port"),
		}
		if !slices.Contains(tg.Targets, target) {
			tg.Targets = append(tg.Targets, target)
		}
	case "aws_lb_listener_rule", "aws_alb_listener_rule":
		listenerKey := b.resolveSingle(res.Address, res.Values, unk, "listener_arn", "", -1)
		ref, ok := b.listenerByKey[listenerKey]
		if !ok || ref.lb == nil || ref.idx < 0 || ref.idx >= len(ref.lb.Listeners) {
			return
		}
		for _, tgKey := range b.extractLBActionTargetGroups(res.Address, res.Values, unk, "action") {
			ref.lb.Listeners[ref.idx].RuleTargetGroupKeys = appendUnique(ref.lb.Listeners[ref.idx].RuleTargetGroupKeys, tgKey)
		}
	case "aws_eks_node_group":
		clusterKey := b.resolveSingle(res.Address, res.Values, unk, "cluster_name", "", -1)
		cluster := b.eksByKey[clusterKey]
		if cluster == nil {
			return
		}
		for _, subKey := range b.resolveList(res.Address, res.Values, unk, "subnet_ids", "", -1) {
			cluster.SubnetKeys = appendUnique(cluster.SubnetKeys, subKey)
		}
	case "aws_eip_association":
		allocID := b.resolveSingle(res.Address, res.Values, unk, "allocation_id", "", -1)
		instKey := b.resolveSingle(res.Address, res.Values, unk, "instance_id", "", -1)
		eniKey := b.resolveSingle(res.Address, res.Values, unk, "network_interface_id", "", -1)
		pubIP := strVal(res.Values, "public_ip")

		var eip *model.EIP
		if allocID != "" {
			eip = b.eipByKey[allocID]
		}
		if eip == nil && pubIP != "" {
			eip = b.eipByPublicIP[pubIP]
		}
		if eip == nil {
			eipKey := allocID
			if eipKey == "" {
				eipKey = "tf:" + res.Address
			}
			eip = &model.EIP{
				LogicalKey:       eipKey,
				CloudID:          allocID,
				TerraformAddress: res.Address,
				PublicIP:         pubIP,
				OriginLayer:      b.snap.Layer,
			}
			b.snap.EIPs[eipKey] = eip
			registerAliases(b.eipByKey, eip, eipKey, allocID, res.Address)
			if pubIP != "" {
				b.eipByPublicIP[pubIP] = eip
			}
		}
		if instKey != "" {
			eip.InstanceKey = instKey
		}
		if eniKey != "" {
			eip.ENIKey = eniKey
		}
		if eip.PublicIP == "" && pubIP != "" {
			eip.PublicIP = pubIP
		}
	}
}

func (b *snapshotBuilder) extractLBActionTargetGroups(addr string, vals, unk map[string]any, blockName string) []string {
	var out []string
	actions := mapSliceOrObjectVal(vals, blockName)
	if len(actions) > 0 {
		for i, act := range actions {
			actUnk := nestedUnknownMap(unk, blockName, i)
			actStep := []exprStep{{blockName, i}}
			if tgKey := b.resolveSinglePath(addr, act, actUnk, actStep, "target_group_arn"); tgKey != "" {
				out = appendUnique(out, tgKey)
			}
			fwds := mapSliceOrObjectVal(act, "forward")
			if len(fwds) > 0 {
				for j, fwd := range fwds {
					fwdUnk := nestedUnknownMap(actUnk, "forward", j)
					fwdStep := []exprStep{{blockName, i}, {"forward", j}}
					tgs := mapSliceOrObjectVal(fwd, "target_group")
					needsTGFallback := len(tgs) == 0 || isUnknownAttr(fwdUnk, "target_group")
					for k, tgBlk := range tgs {
						tgUnk := nestedUnknownMap(fwdUnk, "target_group", k)
						if strVal(tgBlk, "arn") == "" || isUnknownAttr(tgUnk, "arn") {
							needsTGFallback = true
						}
						tgStep := []exprStep{{blockName, i}, {"forward", j}, {"target_group", k}}
						if tgKey := b.resolveSinglePath(addr, tgBlk, tgUnk, tgStep, "arn"); tgKey != "" {
							out = appendUnique(out, tgKey)
						}
					}
					if needsTGFallback && b.resolver != nil {
						n := b.resolver.exprBlockCount(addr, fwdStep, "target_group")
						for k := 0; k < n; k++ {
							tgStep := []exprStep{{blockName, i}, {"forward", j}, {"target_group", k}}
							if tgKey := b.resolveSinglePath(addr, nil, map[string]any{"*": true}, tgStep, "arn"); tgKey != "" {
								out = appendUnique(out, tgKey)
							}
						}
					}
				}
			} else if b.resolver != nil {
				fwdCount := b.resolver.exprBlockCount(addr, actStep, "forward")
				for j := 0; j < fwdCount; j++ {
					fwdStep := []exprStep{{blockName, i}, {"forward", j}}
					tgCount := b.resolver.exprBlockCount(addr, fwdStep, "target_group")
					for k := 0; k < tgCount; k++ {
						tgStep := []exprStep{{blockName, i}, {"forward", j}, {"target_group", k}}
						if tgKey := b.resolveSinglePath(addr, nil, map[string]any{"*": true}, tgStep, "arn"); tgKey != "" {
							out = appendUnique(out, tgKey)
						}
					}
				}
			}
		}
		return out
	}

	if b.resolver == nil {
		return out
	}
	actCount := b.resolver.exprBlockCount(addr, nil, blockName)
	for i := 0; i < actCount; i++ {
		actStep := []exprStep{{blockName, i}}
		if tgKey := b.resolveSinglePath(addr, nil, map[string]any{"*": true}, actStep, "target_group_arn"); tgKey != "" {
			out = appendUnique(out, tgKey)
		}
		fwdCount := b.resolver.exprBlockCount(addr, actStep, "forward")
		for j := 0; j < fwdCount; j++ {
			fwdStep := []exprStep{{blockName, i}, {"forward", j}}
			tgCount := b.resolver.exprBlockCount(addr, fwdStep, "target_group")
			for k := 0; k < tgCount; k++ {
				tgStep := []exprStep{{blockName, i}, {"forward", j}, {"target_group", k}}
				if tgKey := b.resolveSinglePath(addr, nil, map[string]any{"*": true}, tgStep, "arn"); tgKey != "" {
					out = appendUnique(out, tgKey)
				}
			}
		}
	}
	return out
}

func appendNACLRule(nacl *model.NetworkACL, vals map[string]any, ruleNoField, fallbackRuleNoField, actionField, fallbackActionField string, egress bool) {
	ruleNo := intVal(vals, ruleNoField)
	if ruleNo == 0 && fallbackRuleNoField != "" {
		ruleNo = intVal(vals, fallbackRuleNoField)
	}
	proto, fromPort, toPort := normalizeRulePorts(strOrNumVal(vals, "protocol"), vals)
	action := strings.ToLower(firstNonEmpty(strVal(vals, actionField), strVal(vals, fallbackActionField)))

	for _, rawCIDR := range []string{strVal(vals, "cidr_block"), strVal(vals, "ipv6_cidr_block")} {
		if rawCIDR == "" {
			continue
		}
		rule := model.NACLRule{
			RuleNumber: ruleNo,
			Protocol:   proto,
			FromPort:   fromPort,
			ToPort:     toPort,
			CIDR:       normalizeCIDROrRaw(rawCIDR),
			Action:     action,
			Egress:     egress,
		}
		if egress {
			if !slices.Contains(nacl.EgressRules, rule) {
				nacl.EgressRules = append(nacl.EgressRules, rule)
			}
		} else {
			if !slices.Contains(nacl.IngressRules, rule) {
				nacl.IngressRules = append(nacl.IngressRules, rule)
			}
		}
	}
}

func sortNACLRules(rules []model.NACLRule) {
	slices.SortFunc(rules, func(a, b model.NACLRule) int {
		if c := cmp.Compare(a.RuleNumber, b.RuleNumber); c != 0 {
			return c
		}
		if c := cmp.Compare(a.CIDR, b.CIDR); c != 0 {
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
		return cmp.Compare(a.Action, b.Action)
	})
}

func (b *snapshotBuilder) appendRoute(rt *model.RouteTable, addr string, vals, unk map[string]any, blockName string, blockIdx int) {
	gwID := firstNonEmpty(
		strVal(vals, "gateway_id"),
		strVal(vals, "egress_only_gateway_id"),
		strVal(vals, "nat_gateway_id"),
	)
	if gwID == "" || isUnknownAttr(unk, "gateway_id") || isUnknownAttr(unk, "egress_only_gateway_id") || isUnknownAttr(unk, "nat_gateway_id") {
		for _, field := range []string{"gateway_id", "egress_only_gateway_id", "nat_gateway_id"} {
			if resolved := b.resolveSingle(addr, vals, unk, field, blockName, blockIdx); resolved != "" {
				gwID = resolved
				break
			}
		}
	}
	state := strVal(vals, "state")
	if state == "" {
		state = "active"
	}

	destV4 := firstNonEmpty(strVal(vals, "destination_cidr_block"), strVal(vals, "cidr_block"))
	destV6 := firstNonEmpty(strVal(vals, "destination_ipv6_cidr_block"), strVal(vals, "ipv6_cidr_block"))
	for _, rawDest := range []string{destV4, destV6} {
		if rawDest == "" {
			continue
		}
		rt.Routes = append(rt.Routes, model.Route{
			DestinationCIDR: normalizeCIDROrRaw(rawDest),
			GatewayID:       gwID,
			State:           state,
		})
	}
}

func (b *snapshotBuilder) appendSGRules(
	sg *model.SecurityGroup,
	addr string,
	vals, unk map[string]any,
	blockName string,
	blockIdx int,
	protoField, sgRefField string,
	sgRefIsScalar bool,
	plField, v4Field, v6Field string,
) {
	proto, fromPort, toPort := normalizeRulePorts(strVal(vals, protoField), vals)
	layer := b.snap.Layer

	var localRules []model.IngressRule
	addRule := func(targetType, canonicalTarget string) {
		canonicalTarget = strings.TrimSpace(canonicalTarget)
		if canonicalTarget == "" {
			return
		}
		r := model.IngressRule{
			SGKey:           sg.LogicalKey,
			Protocol:        proto,
			FromPort:        fromPort,
			ToPort:          toPort,
			TargetType:      targetType,
			CanonicalTarget: canonicalTarget,
			OriginLayer:     layer,
		}
		for _, existing := range localRules {
			if existing == r {
				return
			}
		}
		localRules = append(localRules, r)
	}

	for _, c := range strSliceVal(vals, v4Field) {
		addRule("cidr_v4", normalizeCIDROrRaw(c))
	}
	for _, c := range strSliceVal(vals, v6Field) {
		addRule("cidr_v6", normalizeCIDROrRaw(c))
	}
	if boolVal(vals, "self") {
		addRule("source_sg", sg.LogicalKey)
	}
	if sgRefIsScalar {
		if refSG := b.resolveSingle(addr, vals, unk, sgRefField, blockName, blockIdx); refSG != "" {
			addRule("source_sg", refSG)
		}
	} else {
		for _, refSG := range b.resolveList(addr, vals, unk, sgRefField, blockName, blockIdx) {
			addRule("source_sg", refSG)
		}
	}
	for _, pl := range b.resolveList(addr, vals, unk, plField, blockName, blockIdx) {
		addRule("prefix_list", pl)
	}

	sg.IngressRules = append(sg.IngressRules, localRules...)
}

func (b *snapshotBuilder) appendVpcSGIngressRule(sg *model.SecurityGroup, addr string, vals, unk map[string]any, protoField string) {
	proto, fromPort, toPort := normalizeRulePorts(strVal(vals, protoField), vals)
	layer := b.snap.Layer

	add := func(targetType, target string) {
		target = strings.TrimSpace(target)
		if target == "" {
			return
		}
		sg.IngressRules = append(sg.IngressRules, model.IngressRule{
			SGKey:           sg.LogicalKey,
			Protocol:        proto,
			FromPort:        fromPort,
			ToPort:          toPort,
			TargetType:      targetType,
			CanonicalTarget: target,
			OriginLayer:     layer,
		})
	}

	if v4 := strVal(vals, "cidr_ipv4"); v4 != "" {
		add("cidr_v4", normalizeCIDROrRaw(v4))
	}
	if v6 := strVal(vals, "cidr_ipv6"); v6 != "" {
		add("cidr_v6", normalizeCIDROrRaw(v6))
	}
	if refSG := b.resolveSingle(addr, vals, unk, "referenced_security_group_id", "", -1); refSG != "" {
		add("source_sg", refSG)
	}
	if pl := b.resolveSingle(addr, vals, unk, "prefix_list_id", "", -1); pl != "" {
		add("prefix_list", pl)
	}
}

type exprStep struct {
	block string
	idx   int
}

func (b *snapshotBuilder) resolveSingle(addr string, vals, unk map[string]any, field, blockName string, blockIdx int) string {
	var path []exprStep
	if blockName != "" {
		path = []exprStep{{blockName, blockIdx}}
	}
	return b.resolveSinglePath(addr, vals, unk, path, field)
}

func (b *snapshotBuilder) resolveSinglePath(addr string, vals, unk map[string]any, path []exprStep, field string) string {
	val := strVal(vals, field)
	if val != "" && !isUnknownAttr(unk, field) {
		return val
	}
	if b.resolver == nil {
		return val
	}
	refs := b.resolver.resolveRefsPath(addr, path, field, false)
	if len(refs) == 0 {
		return val
	}
	return b.addressToKey(refs[0])
}

func (b *snapshotBuilder) resolveList(addr string, vals, unk map[string]any, field, blockName string, blockIdx int) []string {
	var path []exprStep
	if blockName != "" {
		path = []exprStep{{blockName, blockIdx}}
	}
	return b.resolveListPath(addr, vals, unk, path, field)
}

func (b *snapshotBuilder) resolveListPath(addr string, vals, unk map[string]any, path []exprStep, field string) []string {
	var out []string
	for _, s := range strSliceVal(vals, field) {
		out = appendUnique(out, s)
	}
	hasUnknown := isUnknownAttr(unk, field)
	rawHasEmpty := sliceHasEmptyElement(vals, field)
	if len(out) > 0 && !hasUnknown && !rawHasEmpty {
		return out
	}
	if b.resolver == nil {
		return out
	}
	for _, refAddr := range b.resolver.resolveRefsPath(addr, path, field, true) {
		out = appendUnique(out, b.addressToKey(refAddr))
	}
	return out
}

func (b *snapshotBuilder) addressToKey(targetAddr string) string {
	if key, ok := b.keyByAddr[targetAddr]; ok && key != "" {
		return key
	}
	return "tf:" + targetAddr
}

type moduleFrame struct {
	mod    *rawConfigModule
	prefix string
	call   *rawModuleCall
}

type configResolver struct {
	root       *rawConfigModule
	knownAddrs map[string]struct{}
	byBaseAddr map[string][]string
}

func newConfigResolver(cfg *rawConfiguration, resources []rawResource) *configResolver {
	if cfg == nil || cfg.RootModule == nil {
		return nil
	}
	r := &configResolver{
		root:       cfg.RootModule,
		knownAddrs: make(map[string]struct{}, len(resources)),
		byBaseAddr: make(map[string][]string),
	}
	for _, res := range resources {
		r.knownAddrs[res.Address] = struct{}{}
		modPrefix, _, relAddr := splitModuleAndResource(res.Address)
		baseRel, _ := splitTrailingIndex(relAddr)
		fullBase := joinModuleAddr(modPrefix, baseRel)
		r.byBaseAddr[fullBase] = appendUnique(r.byBaseAddr[fullBase], res.Address)
	}
	for k := range r.byBaseAddr {
		slices.Sort(r.byBaseAddr[k])
	}
	return r
}

func (r *configResolver) lookupResource(addr string) (*rawConfigResource, string, []moduleFrame) {
	modPrefix, callNames, relAddr := splitModuleAndResource(addr)
	baseRel, _ := splitTrailingIndex(relAddr)
	prefixParts := splitAddressSegments(modPrefix)

	cur := r.root
	var frames []moduleFrame
	curPrefix := ""
	for i, callName := range callNames {
		if cur == nil {
			return nil, "", nil
		}
		mc, ok := cur.ModuleCalls[callName]
		if !ok || mc.Module == nil {
			return nil, "", nil
		}
		seg := "module." + callName
		if 2*i+1 < len(prefixParts) && prefixParts[2*i] == "module" {
			seg = "module." + prefixParts[2*i+1]
		}
		frames = append(frames, moduleFrame{mod: cur, prefix: curPrefix, call: &mc})
		curPrefix = joinModuleAddr(curPrefix, seg)
		cur = mc.Module
	}
	if cur == nil {
		return nil, "", nil
	}
	for i := range cur.Resources {
		res := &cur.Resources[i]
		if res.Address == relAddr || res.Address == baseRel {
			return res, curPrefix, frames
		}
	}
	return nil, "", nil
}

func (r *configResolver) resolveRefsPath(addr string, path []exprStep, field string, multi bool) []string {
	res, modPrefix, frames := r.lookupResource(addr)
	if res == nil || res.Expressions == nil {
		return nil
	}
	expr := lookupExpressionPath(res.Expressions, path, field)
	if expr == nil {
		return nil
	}
	_, _, relAddr := splitModuleAndResource(addr)
	_, selfIdx := splitTrailingIndex(relAddr)
	return r.resolveExpr(expr, modPrefix, frames, selfIdx, multi, 0)
}

func (r *configResolver) exprBlockCount(addr string, path []exprStep, blockName string) int {
	res, _, _ := r.lookupResource(addr)
	if res == nil || res.Expressions == nil {
		return 0
	}
	cur := traverseExprPath(res.Expressions, path)
	if cur == nil {
		return 0
	}
	return len(exprBlocks(cur[blockName]))
}

func (r *configResolver) exprBlockAt(addr string, path []exprStep, blockName string, idx int) map[string]any {
	res, _, _ := r.lookupResource(addr)
	if res == nil || res.Expressions == nil {
		return nil
	}
	cur := traverseExprPath(res.Expressions, path)
	if cur == nil {
		return nil
	}
	blocks := exprBlocks(cur[blockName])
	if idx < 0 || idx >= len(blocks) {
		return nil
	}
	return blocks[idx]
}

func (r *configResolver) matchRouteBlockIndex(addr string, vals map[string]any, fallback int) int {
	res, _, _ := r.lookupResource(addr)
	if res == nil {
		return fallback
	}
	blocks, ok := res.Expressions["route"].([]any)
	if !ok || len(blocks) == 0 {
		return fallback
	}
	wantV4 := firstNonEmpty(strVal(vals, "cidr_block"), strVal(vals, "destination_cidr_block"))
	wantV6 := firstNonEmpty(strVal(vals, "ipv6_cidr_block"), strVal(vals, "destination_ipv6_cidr_block"))
	matches := func(idx int) bool {
		if idx < 0 || idx >= len(blocks) {
			return false
		}
		blk, ok := blocks[idx].(map[string]any)
		if !ok {
			return false
		}
		blkV4 := firstNonEmpty(exprConstantString(blk["cidr_block"]), exprConstantString(blk["destination_cidr_block"]))
		blkV6 := firstNonEmpty(exprConstantString(blk["ipv6_cidr_block"]), exprConstantString(blk["destination_ipv6_cidr_block"]))
		return (wantV4 != "" && blkV4 == wantV4) || (wantV6 != "" && blkV6 == wantV6)
	}
	if matches(fallback) {
		return fallback
	}
	for i := range blocks {
		if matches(i) {
			return i
		}
	}
	if fallback >= 0 && fallback < len(blocks) {
		return fallback
	}
	return -1
}

func (r *configResolver) matchIngressBlockIndex(addr string, vals map[string]any, fallback int) int {
	res, _, _ := r.lookupResource(addr)
	if res == nil {
		return fallback
	}
	blocks, ok := res.Expressions["ingress"].([]any)
	if !ok || len(blocks) == 0 {
		return fallback
	}
	wantProto := model.NormalizeProtocol(strVal(vals, "protocol"))
	wantFrom := intVal(vals, "from_port")
	wantTo := intVal(vals, "to_port")
	matches := func(idx int) bool {
		if idx < 0 || idx >= len(blocks) {
			return false
		}
		blk, ok := blocks[idx].(map[string]any)
		if !ok {
			return false
		}
		return model.NormalizeProtocol(exprConstantString(blk["protocol"])) == wantProto &&
			exprConstantInt(blk["from_port"]) == wantFrom &&
			exprConstantInt(blk["to_port"]) == wantTo
	}
	if matches(fallback) {
		return fallback
	}
	for i := range blocks {
		if matches(i) {
			return i
		}
	}
	if fallback >= 0 && fallback < len(blocks) {
		return fallback
	}
	return -1
}

func (r *configResolver) resolveExpr(expr map[string]any, modPrefix string, frames []moduleFrame, selfIdx string, multi bool, depth int) []string {
	if expr == nil || depth > 8 {
		return nil
	}
	rawRefs, ok := expr["references"].([]any)
	if !ok || len(rawRefs) == 0 {
		return nil
	}

	// Prevent Terraform's trailing unindexed ref (e.g. aws_subnet.pub after aws_subnet.pub[0])
	// from expanding to every sibling instance.
	specificBases := make(map[string]struct{})
	for _, raw := range rawRefs {
		ref, ok := raw.(string)
		if !ok {
			continue
		}
		if target, _, isConcrete := parseResourceRef(ref, modPrefix); isConcrete {
			tMod, _, tRel := splitModuleAndResource(target)
			tBase, _ := splitTrailingIndex(tRel)
			specificBases[joinModuleAddr(tMod, tBase)] = struct{}{}
		}
	}

	var out []string
	for _, raw := range rawRefs {
		ref, ok := raw.(string)
		if !ok {
			continue
		}
		ref = strings.TrimSpace(ref)
		if ref == "" {
			continue
		}
		segs := splitAddressSegments(ref)
		if isIgnoredRefSegments(segs) {
			continue
		}
		if segs[0] == "var" && len(segs) >= 2 && len(frames) > 0 {
			frame := frames[len(frames)-1]
			if frame.call != nil && frame.call.Expressions != nil {
				if varExpr, ok := frame.call.Expressions[segs[1]].(map[string]any); ok {
					for _, a := range r.resolveExpr(varExpr, frame.prefix, frames[:len(frames)-1], selfIdx, multi, depth+1) {
						out = appendUnique(out, a)
					}
				}
			}
			continue
		}

		if outExpr, outPrefix, outFrames, ok := r.lookupModuleOutput(segs, modPrefix, frames); ok {
			for _, a := range r.resolveExpr(outExpr, outPrefix, outFrames, selfIdx, multi, depth+1) {
				out = appendUnique(out, a)
			}
			continue
		}

		target, isSplat, isConcrete := parseResourceRef(ref, modPrefix)
		if target == "" {
			continue
		}
		if isConcrete {
			out = appendUnique(out, target)
			if !multi {
				return out
			}
			continue
		}
		if _, shadowed := specificBases[target]; shadowed && !isSplat {
			continue
		}
		for _, expanded := range r.expandRef(target, selfIdx, multi, isSplat) {
			out = appendUnique(out, expanded)
		}
		if !multi && len(out) > 0 {
			return out
		}
	}
	return out
}

func (r *configResolver) lookupModuleOutput(segs []string, modPrefix string, frames []moduleFrame) (map[string]any, string, []moduleFrame, bool) {
	if len(segs) < 3 || segs[0] != "module" {
		return nil, "", nil, false
	}
	var cur *rawConfigModule
	if len(frames) == 0 {
		cur = r.root
	} else {
		parent := frames[len(frames)-1]
		if parent.call != nil {
			cur = parent.call.Module
		}
	}
	outFrames := slices.Clone(frames)
	curPrefix := modPrefix
	i := 0
	for i+1 < len(segs) && segs[i] == "module" {
		callName := stripIndex(segs[i+1])
		if cur == nil {
			return nil, "", nil, false
		}
		mc, ok := cur.ModuleCalls[callName]
		if !ok || mc.Module == nil {
			return nil, "", nil, false
		}
		callCopy := mc
		outFrames = append(outFrames, moduleFrame{mod: cur, prefix: curPrefix, call: &callCopy})
		curPrefix = joinModuleAddr(curPrefix, "module."+segs[i+1])
		cur = mc.Module
		i += 2
	}
	if len(segs)-i != 1 || cur == nil {
		return nil, "", nil, false
	}
	out, ok := cur.Outputs[segs[i]]
	if !ok || out.Expression == nil {
		return nil, "", nil, false
	}
	return out.Expression, curPrefix, outFrames, true
}

func (r *configResolver) expandRef(baseAddr, selfIdx string, multi, isSplat bool) []string {
	if _, ok := r.knownAddrs[baseAddr]; ok {
		return []string{baseAddr}
	}
	if !multi && !isSplat && selfIdx != "" {
		indexed := baseAddr + selfIdx
		if _, ok := r.knownAddrs[indexed]; ok {
			return []string{indexed}
		}
	}
	matches := r.byBaseAddr[baseAddr]
	if len(matches) == 0 {
		return []string{baseAddr}
	}
	if multi || isSplat || len(matches) == 1 {
		return matches
	}
	return []string{matches[0]}
}

func isIgnoredRefSegments(segs []string) bool {
	if len(segs) == 0 {
		return true
	}
	if _, skip := ignoredRefs[segs[0]]; skip {
		return true
	}
	if segs[0] == "data" {
		return len(segs) < 3 || !isSupportedDataResource(segs[1])
	}
	return false
}

func parseResourceRef(ref, modPrefix string) (target string, isSplat, isConcrete bool) {
	segs := splitAddressSegments(ref)
	if len(segs) < 2 {
		return "", false, false
	}
	var prefixParts []string
	if modPrefix != "" {
		prefixParts = append(prefixParts, modPrefix)
	}
	i := 0
	for i+1 < len(segs) && segs[i] == "module" {
		prefixParts = append(prefixParts, "module."+segs[i+1])
		i += 2
	}
	rest := segs[i:]
	if len(rest) < 2 || isIgnoredRefSegments(rest) {
		return "", false, false
	}
	var resType, rawName string
	if rest[0] == "data" {
		if len(rest) < 3 || !isSupportedDataResource(rest[1]) {
			return "", false, false
		}
		resType = "data." + rest[1]
		rawName = rest[2]
	} else {
		resType = rest[0]
		rawName = rest[1]
	}
	baseName, idx := splitTrailingIndex(rawName)
	fullPrefix := strings.Join(prefixParts, ".")
	switch {
	case idx == "[*]":
		return joinModuleAddr(fullPrefix, resType+"."+baseName), true, false
	case idx == "[count.index]" || idx == "[each.key]" || idx == "":
		return joinModuleAddr(fullPrefix, resType+"."+baseName), false, false
	default:
		return joinModuleAddr(fullPrefix, resType+"."+baseName+idx), false, true
	}
}

func exprBlocks(raw any) []map[string]any {
	switch v := raw.(type) {
	case []any:
		out := make([]map[string]any, 0, len(v))
		for _, elem := range v {
			if m, ok := elem.(map[string]any); ok {
				out = append(out, m)
			}
		}
		return out
	case map[string]any:
		return []map[string]any{v}
	default:
		return nil
	}
}

func traverseExprPath(exprs map[string]any, path []exprStep) map[string]any {
	cur := exprs
	for _, step := range path {
		if cur == nil {
			return nil
		}
		blocks := exprBlocks(cur[step.block])
		if step.idx < 0 || step.idx >= len(blocks) {
			return nil
		}
		cur = blocks[step.idx]
	}
	return cur
}

func lookupExpressionPath(exprs map[string]any, path []exprStep, field string) map[string]any {
	cur := traverseExprPath(exprs, path)
	if cur == nil {
		return nil
	}
	expr, _ := cur[field].(map[string]any)
	return expr
}

func splitModuleAndResource(addr string) (modPrefix string, callNames []string, relAddr string) {
	segs := splitAddressSegments(addr)
	var prefixParts []string
	i := 0
	for i+1 < len(segs) && segs[i] == "module" {
		prefixParts = append(prefixParts, "module."+segs[i+1])
		callNames = append(callNames, stripIndex(segs[i+1]))
		i += 2
	}
	return strings.Join(prefixParts, "."), callNames, strings.Join(segs[i:], ".")
}

func splitAddressSegments(s string) []string {
	if s == "" {
		return nil
	}
	var out []string
	start := 0
	brackets := 0
	inQuote := false
	escaped := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			escaped = false
			continue
		}
		if inQuote {
			if c == '\\' {
				escaped = true
			} else if c == '"' {
				inQuote = false
			}
			continue
		}
		switch c {
		case '"':
			inQuote = true
		case '[':
			brackets++
		case ']':
			if brackets > 0 {
				brackets--
			}
		case '.':
			if brackets == 0 {
				out = append(out, s[start:i])
				start = i + 1
			}
		}
	}
	out = append(out, s[start:])
	return out
}

func splitTrailingIndex(s string) (base, idx string) {
	if !strings.HasSuffix(s, "]") {
		return s, ""
	}
	inQuote := false
	escaped := false
	depth := 0
	openPos := -1
	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			escaped = false
			continue
		}
		if inQuote {
			if c == '\\' {
				escaped = true
			} else if c == '"' {
				inQuote = false
			}
			continue
		}
		switch c {
		case '"':
			inQuote = true
		case '[':
			if depth == 0 {
				openPos = i
			}
			depth++
		case ']':
			depth--
		}
	}
	if openPos >= 0 && depth == 0 {
		return s[:openPos], s[openPos:]
	}
	return s, ""
}

func stripIndex(s string) string {
	base, _ := splitTrailingIndex(s)
	return base
}

func joinModuleAddr(prefix, rel string) string {
	if prefix == "" {
		return rel
	}
	if rel == "" {
		return prefix
	}
	return prefix + "." + rel
}

func normalizeRulePorts(rawProto string, vals map[string]any) (string, int, int) {
	proto := model.NormalizeProtocol(rawProto)
	if proto == "all" {
		return "all", 0, 65535
	}
	return proto, intVal(vals, "from_port"), intVal(vals, "to_port")
}

func normalizeCIDROrRaw(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if norm, err := model.NormalizeCIDR(trimmed); err == nil {
		return norm
	}
	return trimmed
}

func isUnknownAttr(unk map[string]any, field string) bool {
	if unk == nil {
		return false
	}
	return hasAnyUnknown(unk[field]) || hasAnyUnknown(unk["*"])
}

func isExactUnknownAttr(unk map[string]any, field string) bool {
	if unk == nil {
		return false
	}
	return hasAnyUnknown(unk[field])
}

func hasAnyUnknown(v any) bool {
	switch val := v.(type) {
	case bool:
		return val
	case []any:
		for _, elem := range val {
			if hasAnyUnknown(elem) {
				return true
			}
		}
	case map[string]any:
		for _, elem := range val {
			if hasAnyUnknown(elem) {
				return true
			}
		}
	}
	return false
}

func nestedUnknownMap(unk map[string]any, blockName string, idx int) map[string]any {
	if unk == nil {
		return nil
	}
	if all, ok := unk["*"].(bool); ok && all {
		return map[string]any{"*": true}
	}
	if all, ok := unk[blockName].(bool); ok && all {
		return map[string]any{"*": true}
	}
	if m, ok := unk[blockName].(map[string]any); ok {
		return m
	}
	arr, ok := unk[blockName].([]any)
	if !ok || idx < 0 || idx >= len(arr) {
		return nil
	}
	if all, ok := arr[idx].(bool); ok && all {
		return map[string]any{"*": true}
	}
	m, _ := arr[idx].(map[string]any)
	return m
}

func exprConstantString(raw any) string {
	m, ok := raw.(map[string]any)
	if !ok {
		return ""
	}
	s, _ := m["constant_value"].(string)
	return strings.TrimSpace(s)
}

func exprConstantInt(raw any) int {
	m, ok := raw.(map[string]any)
	if !ok {
		return 0
	}
	return intVal(m, "constant_value")
}

func exprConstantBool(raw any) (bool, bool) {
	m, ok := raw.(map[string]any)
	if !ok {
		return false, false
	}
	b, ok := m["constant_value"].(bool)
	return b, ok
}

func exprConstantStringSlice(raw any) []string {
	m, ok := raw.(map[string]any)
	if !ok {
		return nil
	}
	return strSliceVal(m, "constant_value")
}

func strVal(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	s, _ := m[key].(string)
	return strings.TrimSpace(s)
}

func strOrNumVal(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	switch v := m[key].(type) {
	case string:
		return strings.TrimSpace(v)
	case float64:
		return strconv.FormatInt(int64(v), 10)
	case int:
		return strconv.Itoa(v)
	case int64:
		return strconv.FormatInt(v, 10)
	default:
		return ""
	}
}

func boolVal(m map[string]any, key string) bool {
	if m == nil {
		return false
	}
	b, _ := m[key].(bool)
	return b
}

func boolPtrVal(m map[string]any, key string) *bool {
	if m == nil {
		return nil
	}
	b, ok := m[key].(bool)
	if !ok {
		return nil
	}
	v := b
	return &v
}

func intVal(m map[string]any, key string) int {
	if m == nil {
		return 0
	}
	switch v := m[key].(type) {
	case float64:
		return int(v)
	case int:
		return v
	case int64:
		return int(v)
	case string:
		n, _ := strconv.Atoi(strings.TrimSpace(v))
		return n
	default:
		return 0
	}
}

func strSliceVal(m map[string]any, key string) []string {
	if m == nil {
		return nil
	}
	raw, ok := m[key].([]any)
	if !ok {
		return nil
	}
	var out []string
	for _, elem := range raw {
		if s, ok := elem.(string); ok {
			if trimmed := strings.TrimSpace(s); trimmed != "" {
				out = append(out, trimmed)
			}
		}
	}
	return out
}

func sliceHasEmptyElement(m map[string]any, key string) bool {
	if m == nil {
		return false
	}
	raw, ok := m[key].([]any)
	if !ok {
		return false
	}
	for _, elem := range raw {
		s, ok := elem.(string)
		if !ok || strings.TrimSpace(s) == "" {
			return true
		}
	}
	return false
}

func mapSliceVal(m map[string]any, key string) []map[string]any {
	if m == nil {
		return nil
	}
	raw, ok := m[key].([]any)
	if !ok {
		return nil
	}
	out := make([]map[string]any, 0, len(raw))
	for _, elem := range raw {
		if sub, ok := elem.(map[string]any); ok {
			out = append(out, sub)
		}
	}
	return out
}

func mapSliceOrObjectVal(m map[string]any, key string) []map[string]any {
	if m == nil {
		return nil
	}
	switch v := m[key].(type) {
	case []any:
		out := make([]map[string]any, 0, len(v))
		for _, elem := range v {
			if sub, ok := elem.(map[string]any); ok {
				out = append(out, sub)
			}
		}
		return out
	case map[string]any:
		return []map[string]any{v}
	default:
		return nil
	}
}

func registerAliases[T any](index map[string]T, val T, keys ...string) {
	for _, k := range keys {
		trimmed := strings.TrimSpace(k)
		if trimmed != "" {
			index[trimmed] = val
		}
	}
}

func appendUnique(slice []string, item string) []string {
	item = strings.TrimSpace(item)
	if item == "" || slices.Contains(slice, item) {
		return slice
	}
	return append(slice, item)
}

func appendUniqueInt(slice []int, item int) []int {
	if slices.Contains(slice, item) {
		return slice
	}
	return append(slice, item)
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func sortedMapKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}
