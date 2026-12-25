package tfstate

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

// StateBundle holds the normalized Terraform state snapshot, extracted AWS metadata,
// and bidirectional CloudID <-> Terraform address mappings.
type StateBundle struct {
	Snapshot         *model.LayerSnapshot
	AccountID        string
	Region           string
	AddressByCloudID map[string]string
	CloudIDByAddress map[string]string
}

var awsARNRegex = regexp.MustCompile(`^arn:aws(?:-[a-z0-9-]+)?:[a-z0-9-]+:([a-z0-9-]*):([0-9]{12}|):`)

type rawState struct {
	Version   *int          `json:"version"`
	Resources []rawResource `json:"resources"`
}

type rawResource struct {
	Module    string        `json:"module"`
	Mode      string        `json:"mode"`
	Type      string        `json:"type"`
	Name      string        `json:"name"`
	Instances []rawInstance `json:"instances"`
}

type rawInstance struct {
	IndexKey   json.RawMessage `json:"index_key"`
	Attributes map[string]any  `json:"attributes"`
}

type stateInstance struct {
	address string
	resType string
	attrs   map[string]any
}

// ParseFile reads and parses a local Terraform v4 state JSON file.
func ParseFile(path string) (*StateBundle, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open terraform state %q: %w", path, err)
	}
	defer f.Close()
	return Parse(f)
}

// Parse parses Terraform v4 state JSON from r into a StateBundle.
func Parse(r io.Reader) (*StateBundle, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, fmt.Errorf("read terraform state: %w", err)
	}
	var raw rawState
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("decode terraform state json: %w", err)
	}
	if raw.Version == nil {
		return nil, fmt.Errorf("invalid terraform state json: missing version")
	}
	if *raw.Version != 4 {
		return nil, fmt.Errorf("unsupported terraform state version %d (expected 4)", *raw.Version)
	}

	var instances []stateInstance
	for _, res := range raw.Resources {
		if res.Mode != "" && res.Mode != "managed" {
			continue
		}
		for _, inst := range res.Instances {
			attrs := inst.Attributes
			if attrs == nil {
				attrs = make(map[string]any)
			}
			instances = append(instances, stateInstance{
				address: formatAddress(res.Module, res.Type, res.Name, inst.IndexKey),
				resType: res.Type,
				attrs:   attrs,
			})
		}
	}

	bundle := &StateBundle{
		Snapshot:         buildSnapshot(instances),
		AddressByCloudID: make(map[string]string),
		CloudIDByAddress: make(map[string]string),
	}

	for _, inst := range instances {
		registerCloudID(bundle, inst)
		if bundle.AccountID == "" || bundle.Region == "" {
			acct, reg := findAWSARNMetadata(inst.attrs)
			if bundle.AccountID == "" && acct != "" {
				bundle.AccountID = acct
			}
			if bundle.Region == "" && reg != "" {
				bundle.Region = reg
			}
		}
	}

	return bundle, nil
}

func formatAddress(module, resType, name string, indexKey json.RawMessage) string {
	addr := resType + "." + name
	if mod := strings.TrimSpace(module); mod != "" {
		addr = mod + "." + addr
	}
	return addr + formatIndexKey(indexKey)
}

func formatIndexKey(raw json.RawMessage) string {
	s := strings.TrimSpace(string(raw))
	if s == "" || s == "null" {
		return ""
	}
	if strings.HasPrefix(s, `"`) {
		var key string
		if err := json.Unmarshal(raw, &key); err == nil {
			return "[" + strconv.Quote(key) + "]"
		}
	}
	if n, err := strconv.ParseInt(s, 10, 64); err == nil {
		return "[" + strconv.FormatInt(n, 10) + "]"
	}
	return "[" + s + "]"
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

func registerCloudID(bundle *StateBundle, inst stateInstance) {
	if !isCloudIDTrackedType(inst.resType) {
		return
	}
	id := strVal(inst.attrs, "id")
	cloudID := id
	if inst.resType == "aws_db_instance" {
		identifier := strVal(inst.attrs, "identifier")
		if identifier != "" {
			cloudID = identifier
			if identifier != id {
				bundle.AddressByCloudID[identifier] = inst.address
			}
		}
	}
	if id != "" {
		bundle.AddressByCloudID[id] = inst.address
	}
	if cloudID != "" && bundle.CloudIDByAddress[inst.address] == "" {
		bundle.CloudIDByAddress[inst.address] = cloudID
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
	keyByAddr     map[string]string
	sgByKey       map[string]*model.SecurityGroup
	rtByKey       map[string]*model.RouteTable
	eipByKey      map[string]*model.EIP
	eipByPublicIP map[string]*model.EIP
	subnetByKey   map[string]*model.Subnet
	dbGroupByKey  map[string]*model.DBSubnetGroup
}

func buildSnapshot(instances []stateInstance) *model.LayerSnapshot {
	b := &snapshotBuilder{
		snap:          model.NewLayerSnapshot(model.LayerState),
		keyByAddr:     make(map[string]string, len(instances)),
		sgByKey:       make(map[string]*model.SecurityGroup),
		rtByKey:       make(map[string]*model.RouteTable),
		eipByKey:      make(map[string]*model.EIP),
		eipByPublicIP: make(map[string]*model.EIP),
		subnetByKey:   make(map[string]*model.Subnet),
		dbGroupByKey:  make(map[string]*model.DBSubnetGroup),
	}

	// Register primary entities before linking so resource order in state JSON does not matter.
	for _, inst := range instances {
		b.registerPrimary(inst)
	}

	for _, inst := range instances {
		b.linkPrimary(inst)
	}

	for _, inst := range instances {
		b.linkAssociationOrRule(inst)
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

func logicalKey(inst stateInstance) string {
	switch inst.resType {
	case "aws_db_subnet_group":
		if name := strVal(inst.attrs, "name"); name != "" {
			return name
		}
		if id := strVal(inst.attrs, "id"); id != "" {
			return id
		}
	case "aws_db_instance":
		if ident := strVal(inst.attrs, "identifier"); ident != "" {
			return ident
		}
		if id := strVal(inst.attrs, "id"); id != "" {
			return id
		}
	default:
		if id := strVal(inst.attrs, "id"); id != "" {
			return id
		}
	}
	return "tf:" + inst.address
}

func (b *snapshotBuilder) registerPrimary(inst stateInstance) {
	key := logicalKey(inst)
	b.keyByAddr[inst.address] = key
	layer := model.LayerState

	switch inst.resType {
	case "aws_vpc":
		b.snap.VPCs[key] = &model.VPC{
			LogicalKey:       key,
			CloudID:          strVal(inst.attrs, "id"),
			TerraformAddress: inst.address,
			CIDRBlock:        strVal(inst.attrs, "cidr_block"),
			OriginLayer:      layer,
		}
	case "aws_subnet":
		sub := &model.Subnet{
			LogicalKey:           key,
			CloudID:              strVal(inst.attrs, "id"),
			TerraformAddress:     inst.address,
			CIDRBlock:            strVal(inst.attrs, "cidr_block"),
			AvailabilityZone:     strVal(inst.attrs, "availability_zone"),
			MapPublicIPOnLaunch:  boolVal(inst.attrs, "map_public_ip_on_launch"),
			AssignIPv6OnCreation: boolVal(inst.attrs, "assign_ipv6_address_on_creation"),
			OriginLayer:          layer,
		}
		b.snap.Subnets[key] = sub
		registerAliases(b.subnetByKey, sub, key, sub.CloudID, inst.address)
	case "aws_internet_gateway", "aws_egress_only_internet_gateway":
		b.snap.InternetGateways[key] = &model.InternetGateway{
			LogicalKey:       key,
			CloudID:          strVal(inst.attrs, "id"),
			TerraformAddress: inst.address,
			IsEgressOnly:     inst.resType == "aws_egress_only_internet_gateway",
			OriginLayer:      layer,
		}
	case "aws_route_table":
		rt := &model.RouteTable{
			LogicalKey:       key,
			CloudID:          strVal(inst.attrs, "id"),
			TerraformAddress: inst.address,
			OriginLayer:      layer,
		}
		b.snap.RouteTables[key] = rt
		registerAliases(b.rtByKey, rt, key, rt.CloudID, inst.address)
	case "aws_security_group":
		sg := &model.SecurityGroup{
			LogicalKey:       key,
			CloudID:          strVal(inst.attrs, "id"),
			TerraformAddress: inst.address,
			Name:             strVal(inst.attrs, "name"),
			OriginLayer:      layer,
		}
		b.snap.SecurityGroups[key] = sg
		registerAliases(b.sgByKey, sg, key, sg.CloudID, inst.address)
	case "aws_db_subnet_group":
		name := firstNonEmpty(strVal(inst.attrs, "name"), strVal(inst.attrs, "id"))
		grp := &model.DBSubnetGroup{
			LogicalKey:       key,
			Name:             name,
			TerraformAddress: inst.address,
			OriginLayer:      layer,
		}
		b.snap.DBSubnetGroups[key] = grp
		registerAliases(b.dbGroupByKey, grp, key, grp.Name, inst.address)
	case "aws_eip":
		eip := &model.EIP{
			LogicalKey:       key,
			CloudID:          strVal(inst.attrs, "id"),
			TerraformAddress: inst.address,
			PublicIP:         strVal(inst.attrs, "public_ip"),
			OriginLayer:      layer,
		}
		b.snap.EIPs[key] = eip
		registerAliases(b.eipByKey, eip, key, eip.CloudID, inst.address)
		if eip.PublicIP != "" {
			b.eipByPublicIP[eip.PublicIP] = eip
		}
	case "aws_instance":
		b.snap.Workloads[key] = &model.Workload{
			LogicalKey:        key,
			TerraformAddress:  inst.address,
			CloudID:           strVal(inst.attrs, "id"),
			Kind:              "ec2",
			AssociatePublicIP: boolPtrVal(inst.attrs, "associate_public_ip_address"),
			PublicIP:          strVal(inst.attrs, "public_ip"),
			IPv6Addresses:     strSliceVal(inst.attrs, "ipv6_addresses"),
			OriginLayer:       layer,
		}
	case "aws_db_instance":
		cloudID := firstNonEmpty(strVal(inst.attrs, "identifier"), strVal(inst.attrs, "id"))
		endpoint := firstNonEmpty(strVal(inst.attrs, "endpoint"), strVal(inst.attrs, "address"))
		b.snap.Workloads[key] = &model.Workload{
			LogicalKey:         key,
			TerraformAddress:   inst.address,
			CloudID:            cloudID,
			Kind:               "rds",
			PubliclyAccessible: boolVal(inst.attrs, "publicly_accessible"),
			Port:               intVal(inst.attrs, "port"),
			Endpoint:           endpoint,
			OriginLayer:        layer,
		}
	}
}

func (b *snapshotBuilder) linkPrimary(inst stateInstance) {
	key := b.keyByAddr[inst.address]

	switch inst.resType {
	case "aws_subnet":
		if sub := b.snap.Subnets[key]; sub != nil {
			if vpcID := strVal(inst.attrs, "vpc_id"); vpcID != "" {
				sub.VPCKey = vpcID
			}
		}
	case "aws_internet_gateway", "aws_egress_only_internet_gateway":
		if igw := b.snap.InternetGateways[key]; igw != nil {
			if vpcID := strVal(inst.attrs, "vpc_id"); vpcID != "" {
				igw.VPCKey = vpcID
			}
		}
	case "aws_route_table":
		rt := b.snap.RouteTables[key]
		if rt == nil {
			return
		}
		if vpcID := strVal(inst.attrs, "vpc_id"); vpcID != "" {
			rt.VPCKey = vpcID
		}
		for _, rMap := range mapSliceVal(inst.attrs, "route") {
			appendRoute(rt, rMap)
		}
	case "aws_security_group":
		sg := b.snap.SecurityGroups[key]
		if sg == nil {
			return
		}
		if vpcID := strVal(inst.attrs, "vpc_id"); vpcID != "" {
			sg.VPCKey = vpcID
		}
		for _, ing := range mapSliceVal(inst.attrs, "ingress") {
			appendSGRules(sg, ing, "security_groups", false)
		}
	case "aws_db_subnet_group":
		if grp := b.snap.DBSubnetGroups[key]; grp != nil {
			if vpcID := strVal(inst.attrs, "vpc_id"); vpcID != "" {
				grp.VPCKey = vpcID
			}
			for _, subID := range strSliceVal(inst.attrs, "subnet_ids") {
				grp.SubnetKeys = appendUnique(grp.SubnetKeys, subID)
			}
		}
	case "aws_instance":
		w := b.snap.Workloads[key]
		if w == nil {
			return
		}
		if vpcID := strVal(inst.attrs, "vpc_id"); vpcID != "" {
			w.VPCKey = vpcID
		}
		if subID := strVal(inst.attrs, "subnet_id"); subID != "" {
			w.SubnetKeys = appendUnique(w.SubnetKeys, subID)
		}
		sgKeys := strSliceVal(inst.attrs, "vpc_security_group_ids")
		if len(sgKeys) == 0 {
			sgKeys = strSliceVal(inst.attrs, "security_groups")
		}
		for _, sgID := range sgKeys {
			w.AttachedSGKeys = appendUnique(w.AttachedSGKeys, sgID)
		}
	case "aws_db_instance":
		w := b.snap.Workloads[key]
		if w == nil {
			return
		}
		if vpcID := strVal(inst.attrs, "vpc_id"); vpcID != "" {
			w.VPCKey = vpcID
		}
		if grpName := strVal(inst.attrs, "db_subnet_group_name"); grpName != "" {
			w.DBSubnetGroupName = grpName
		}
		for _, sgID := range strSliceVal(inst.attrs, "vpc_security_group_ids") {
			w.AttachedSGKeys = appendUnique(w.AttachedSGKeys, sgID)
		}
	case "aws_eip":
		if eip := b.snap.EIPs[key]; eip != nil {
			if instID := strVal(inst.attrs, "instance"); instID != "" {
				eip.InstanceKey = instID
			}
			if eniID := strVal(inst.attrs, "network_interface"); eniID != "" {
				eip.ENIKey = eniID
			}
		}
	}
}

func (b *snapshotBuilder) linkAssociationOrRule(inst stateInstance) {
	switch inst.resType {
	case "aws_route":
		rtID := strVal(inst.attrs, "route_table_id")
		if rt := b.rtByKey[rtID]; rt != nil {
			appendRoute(rt, inst.attrs)
		}
	case "aws_route_table_association":
		rtID := strVal(inst.attrs, "route_table_id")
		subID := strVal(inst.attrs, "subnet_id")
		if rt := b.rtByKey[rtID]; rt != nil && subID != "" {
			rt.SubnetKeys = appendUnique(rt.SubnetKeys, subID)
		}
	case "aws_main_route_table_association":
		rtID := strVal(inst.attrs, "route_table_id")
		vpcID := strVal(inst.attrs, "vpc_id")
		if rt := b.rtByKey[rtID]; rt != nil {
			rt.IsMain = true
			if rt.VPCKey == "" && vpcID != "" {
				rt.VPCKey = vpcID
			}
		}
	case "aws_security_group_rule":
		if !strings.EqualFold(strVal(inst.attrs, "type"), "ingress") {
			return
		}
		sgID := strVal(inst.attrs, "security_group_id")
		if sg := b.sgByKey[sgID]; sg != nil {
			appendSGRules(sg, inst.attrs, "source_security_group_id", true)
		}
	case "aws_vpc_security_group_ingress_rule":
		sgID := strVal(inst.attrs, "security_group_id")
		if sg := b.sgByKey[sgID]; sg != nil {
			appendVpcSGIngressRule(sg, inst.attrs)
		}
	case "aws_eip_association":
		allocID := strVal(inst.attrs, "allocation_id")
		instID := strVal(inst.attrs, "instance_id")
		eniID := strVal(inst.attrs, "network_interface_id")
		pubIP := strVal(inst.attrs, "public_ip")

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
				eipKey = "tf:" + inst.address
			}
			eip = &model.EIP{
				LogicalKey:       eipKey,
				CloudID:          allocID,
				TerraformAddress: inst.address,
				PublicIP:         pubIP,
				OriginLayer:      model.LayerState,
			}
			b.snap.EIPs[eipKey] = eip
			registerAliases(b.eipByKey, eip, eipKey, allocID, inst.address)
			if pubIP != "" {
				b.eipByPublicIP[pubIP] = eip
			}
		}
		if instID != "" {
			eip.InstanceKey = instID
		}
		if eniID != "" {
			eip.ENIKey = eniID
		}
		if eip.PublicIP == "" && pubIP != "" {
			eip.PublicIP = pubIP
		}
	}
}

func appendRoute(rt *model.RouteTable, attrs map[string]any) {
	gwID := firstNonEmpty(
		strVal(attrs, "gateway_id"),
		strVal(attrs, "egress_only_gateway_id"),
		strVal(attrs, "nat_gateway_id"),
	)
	state := strVal(attrs, "state")
	if state == "" {
		state = "active"
	}

	destV4 := firstNonEmpty(strVal(attrs, "destination_cidr_block"), strVal(attrs, "cidr_block"))
	destV6 := firstNonEmpty(strVal(attrs, "destination_ipv6_cidr_block"), strVal(attrs, "ipv6_cidr_block"))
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

func appendSGRules(sg *model.SecurityGroup, attrs map[string]any, sgRefField string, sgRefIsScalar bool) {
	proto, fromPort, toPort := normalizeRulePorts(strVal(attrs, "protocol"), attrs)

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
			OriginLayer:     model.LayerState,
		}
		for _, existing := range localRules {
			if existing == r {
				return
			}
		}
		localRules = append(localRules, r)
	}

	for _, c := range strSliceVal(attrs, "cidr_blocks") {
		addRule("cidr_v4", normalizeCIDROrRaw(c))
	}
	for _, c := range strSliceVal(attrs, "ipv6_cidr_blocks") {
		addRule("cidr_v6", normalizeCIDROrRaw(c))
	}
	if boolVal(attrs, "self") {
		addRule("source_sg", sg.LogicalKey)
	}
	if sgRefIsScalar {
		if refSG := strVal(attrs, sgRefField); refSG != "" {
			addRule("source_sg", refSG)
		}
	} else {
		for _, refSG := range strSliceVal(attrs, sgRefField) {
			addRule("source_sg", refSG)
		}
	}
	for _, pl := range strSliceVal(attrs, "prefix_list_ids") {
		addRule("prefix_list", pl)
	}

	sg.IngressRules = append(sg.IngressRules, localRules...)
}

func appendVpcSGIngressRule(sg *model.SecurityGroup, attrs map[string]any) {
	protoField := "ip_protocol"
	if strVal(attrs, protoField) == "" && strVal(attrs, "protocol") != "" {
		protoField = "protocol"
	}
	proto, fromPort, toPort := normalizeRulePorts(strVal(attrs, protoField), attrs)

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
			OriginLayer:     model.LayerState,
		})
	}

	if v4 := strVal(attrs, "cidr_ipv4"); v4 != "" {
		add("cidr_v4", normalizeCIDROrRaw(v4))
	}
	if v6 := strVal(attrs, "cidr_ipv6"); v6 != "" {
		add("cidr_v6", normalizeCIDROrRaw(v6))
	}
	if refSG := strVal(attrs, "referenced_security_group_id"); refSG != "" {
		add("source_sg", refSG)
	}
	if pl := strVal(attrs, "prefix_list_id"); pl != "" {
		add("prefix_list", pl)
	}
}

func normalizeRulePorts(rawProto string, attrs map[string]any) (string, int, int) {
	proto := model.NormalizeProtocol(rawProto)
	if proto == "all" {
		return "all", 0, 65535
	}
	return proto, intVal(attrs, "from_port"), intVal(attrs, "to_port")
}

func normalizeCIDROrRaw(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if norm, err := model.NormalizeCIDR(trimmed); err == nil {
		return norm
	}
	return trimmed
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
