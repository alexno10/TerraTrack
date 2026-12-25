package tfplan

import (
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
		"data":      {},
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

func collectManagedResources(mod *rawModule, skip map[string]bool) []rawResource {
	if mod == nil {
		return nil
	}
	var out []rawResource
	for _, res := range mod.Resources {
		if res.Mode != "" && res.Mode != "managed" {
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
		"aws_security_group",
		"aws_eip",
		"aws_instance",
		"aws_db_instance":
		return true
	default:
		return false
	}
}

func registerCloudIDMaps(bundle *PlanBundle, resources []rawResource) {
	for _, res := range resources {
		if !isCloudIDTrackedType(res.Type) {
			continue
		}
		id := strVal(res.Values, "id")
		cloudID := id
		if res.Type == "aws_db_instance" {
			identifier := strVal(res.Values, "identifier")
			if identifier != "" {
				cloudID = identifier
				if identifier != id {
					bundle.AddressByCloudID[identifier] = res.Address
				}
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
		scan(res.Values)
	}
	for _, res := range prior {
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

type snapshotBuilder struct {
	snap          *model.LayerSnapshot
	unknownByAddr map[string]map[string]any
	resolver      *configResolver
	keyByAddr     map[string]string
	sgByKey       map[string]*model.SecurityGroup
	rtByKey       map[string]*model.RouteTable
	eipByKey      map[string]*model.EIP
	eipByPublicIP map[string]*model.EIP
	subnetByKey   map[string]*model.Subnet
	dbGroupByKey  map[string]*model.DBSubnetGroup
}

func buildSnapshot(layer model.Layer, resources []rawResource, unknownByAddr map[string]map[string]any, resolver *configResolver) *model.LayerSnapshot {
	b := &snapshotBuilder{
		snap:          model.NewLayerSnapshot(layer),
		unknownByAddr: unknownByAddr,
		resolver:      resolver,
		keyByAddr:     make(map[string]string, len(resources)),
		sgByKey:       make(map[string]*model.SecurityGroup),
		rtByKey:       make(map[string]*model.RouteTable),
		eipByKey:      make(map[string]*model.EIP),
		eipByPublicIP: make(map[string]*model.EIP),
		subnetByKey:   make(map[string]*model.Subnet),
		dbGroupByKey:  make(map[string]*model.DBSubnetGroup),
	}

	for _, res := range resources {
		b.registerPrimary(res)
	}

	for _, res := range resources {
		b.linkEntity(res)
	}

	for _, grp := range b.snap.DBSubnetGroups {
		if grp.VPCKey == "" && len(grp.SubnetKeys) > 0 {
			if sub := b.subnetByKey[grp.SubnetKeys[0]]; sub != nil {
				grp.VPCKey = sub.VPCKey
			}
		}
	}
	for _, w := range b.snap.Workloads {
		if w.VPCKey != "" {
			continue
		}
		if len(w.SubnetKeys) > 0 {
			if sub := b.subnetByKey[w.SubnetKeys[0]]; sub != nil {
				w.VPCKey = sub.VPCKey
			}
		} else if w.DBSubnetGroupName != "" {
			if grp := b.dbGroupByKey[w.DBSubnetGroupName]; grp != nil {
				w.VPCKey = grp.VPCKey
			}
		}
	}

	return b.snap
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
		if !isUnknownAttr(b.unknownByAddr[res.Address], "associate_public_ip_address") {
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
	}
}

func (b *snapshotBuilder) linkEntity(res rawResource) {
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
	case "aws_eip":
		if eip := b.snap.EIPs[key]; eip != nil {
			if instKey := b.resolveSingle(res.Address, res.Values, unk, "instance", "", -1); instKey != "" {
				eip.InstanceKey = instKey
			}
			if eniKey := b.resolveSingle(res.Address, res.Values, unk, "network_interface", "", -1); eniKey != "" {
				eip.ENIKey = eniKey
			}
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
	for _, pl := range strSliceVal(vals, plField) {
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
	if pl := strVal(vals, "prefix_list_id"); pl != "" {
		add("prefix_list", pl)
	}
}

func (b *snapshotBuilder) resolveSingle(addr string, vals, unk map[string]any, field, blockName string, blockIdx int) string {
	val := strVal(vals, field)
	if val != "" && !isUnknownAttr(unk, field) {
		return val
	}
	if b.resolver == nil {
		return val
	}
	refs := b.resolver.resolveRefs(addr, blockName, blockIdx, field, false)
	if len(refs) == 0 {
		return val
	}
	return b.addressToKey(refs[0])
}

func (b *snapshotBuilder) resolveList(addr string, vals, unk map[string]any, field, blockName string, blockIdx int) []string {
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
	for _, refAddr := range b.resolver.resolveRefs(addr, blockName, blockIdx, field, true) {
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

func (r *configResolver) resolveRefs(addr, blockName string, blockIdx int, field string, multi bool) []string {
	res, modPrefix, frames := r.lookupResource(addr)
	if res == nil || res.Expressions == nil {
		return nil
	}
	expr := lookupExpression(res.Expressions, blockName, blockIdx, field)
	if expr == nil {
		return nil
	}
	_, _, relAddr := splitModuleAndResource(addr)
	_, selfIdx := splitTrailingIndex(relAddr)
	return r.resolveExpr(expr, modPrefix, frames, selfIdx, multi, 0)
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
		if len(segs) == 0 {
			continue
		}
		if _, skip := ignoredRefs[segs[0]]; skip {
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
	if len(rest) < 2 {
		return "", false, false
	}
	if _, skip := ignoredRefs[rest[0]]; skip {
		return "", false, false
	}
	resType := rest[0]
	rawName := rest[1]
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

func lookupExpression(exprs map[string]any, blockName string, blockIdx int, field string) map[string]any {
	if blockName == "" {
		expr, _ := exprs[field].(map[string]any)
		return expr
	}
	blocks, ok := exprs[blockName].([]any)
	if !ok || blockIdx < 0 || blockIdx >= len(blocks) {
		return nil
	}
	blk, ok := blocks[blockIdx].(map[string]any)
	if !ok {
		return nil
	}
	expr, _ := blk[field].(map[string]any)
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
	if all, ok := unk[blockName].(bool); ok && all {
		return map[string]any{
			"gateway_id":             true,
			"egress_only_gateway_id": true,
			"nat_gateway_id":         true,
			"security_groups":        true,
		}
	}
	arr, ok := unk[blockName].([]any)
	if !ok || idx < 0 || idx >= len(arr) {
		return nil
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

func strVal(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	s, _ := m[key].(string)
	return strings.TrimSpace(s)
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
