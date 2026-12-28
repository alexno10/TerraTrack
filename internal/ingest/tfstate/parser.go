package tfstate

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
	mode    string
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
		if res.Mode != "" && res.Mode != "managed" && !(res.Mode == "data" && isSupportedDataResource(res.Type)) {
			continue
		}
		for _, inst := range res.Instances {
			attrs := inst.Attributes
			if attrs == nil {
				attrs = make(map[string]any)
			}
			instances = append(instances, stateInstance{
				address: formatAddress(res.Module, res.Mode, res.Type, res.Name, inst.IndexKey),
				mode:    res.Mode,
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
		if inst.mode == "data" {
			continue
		}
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

func isSupportedDataResource(resType string) bool {
	return resType == "aws_ec2_managed_prefix_list" || resType == "aws_prefix_list"
}

func formatAddress(module, mode, resType, name string, indexKey json.RawMessage) string {
	addr := resType + "." + name
	if mode == "data" {
		addr = "data." + addr
	}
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

func registerCloudID(bundle *StateBundle, inst stateInstance) {
	if inst.mode == "data" || !isCloudIDTrackedType(inst.resType) {
		return
	}
	id := strVal(inst.attrs, "id")
	cloudID := id
	switch inst.resType {
	case "aws_db_instance":
		identifier := strVal(inst.attrs, "identifier")
		if identifier != "" {
			cloudID = identifier
			if identifier != id {
				bundle.AddressByCloudID[identifier] = inst.address
			}
		}
	case "aws_default_network_acl":
		defID := strVal(inst.attrs, "default_network_acl_id")
		if defID != "" {
			if cloudID == "" {
				cloudID = defID
			}
			if defID != id {
				bundle.AddressByCloudID[defID] = inst.address
			}
		}
	case "aws_lb", "aws_alb", "aws_lb_target_group", "aws_alb_target_group":
		arn := strVal(inst.attrs, "arn")
		if arn != "" {
			cloudID = arn
			if arn != id {
				bundle.AddressByCloudID[arn] = inst.address
			}
		}
	case "aws_ecs_service":
		name := strVal(inst.attrs, "name")
		if cloudID == "" && name != "" {
			cloudID = name
		}
		if name != "" && name != id {
			if _, exists := bundle.AddressByCloudID[name]; !exists {
				bundle.AddressByCloudID[name] = inst.address
			}
		}
	case "aws_eks_cluster":
		name := strVal(inst.attrs, "name")
		if name != "" {
			cloudID = name
			if name != id {
				bundle.AddressByCloudID[name] = inst.address
			}
		}
		if arn := strVal(inst.attrs, "arn"); arn != "" && arn != id && arn != name {
			bundle.AddressByCloudID[arn] = inst.address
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

type lbListenerRef struct {
	lb  *model.LoadBalancer
	idx int
}

type snapshotBuilder struct {
	snap             *model.LayerSnapshot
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

func buildSnapshot(instances []stateInstance) *model.LayerSnapshot {
	b := &snapshotBuilder{
		snap:             model.NewLayerSnapshot(model.LayerState),
		keyByAddr:        make(map[string]string, len(instances)),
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
	case "aws_default_network_acl":
		if id := strVal(inst.attrs, "id"); id != "" {
			return id
		}
		if defID := strVal(inst.attrs, "default_network_acl_id"); defID != "" {
			return defID
		}
	case "aws_lb", "aws_alb", "aws_lb_target_group", "aws_alb_target_group", "aws_lb_listener", "aws_alb_listener":
		if arn := strVal(inst.attrs, "arn"); arn != "" {
			return arn
		}
		if id := strVal(inst.attrs, "id"); id != "" {
			return id
		}
	case "aws_eks_cluster":
		if name := strVal(inst.attrs, "name"); name != "" {
			return name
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
		if defNACL := strVal(inst.attrs, "default_network_acl_id"); defNACL != "" {
			b.defaultNACLToVPC[defNACL] = key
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
	case "aws_network_acl", "aws_default_network_acl":
		id := strVal(inst.attrs, "id")
		defID := strVal(inst.attrs, "default_network_acl_id")
		cloudID := firstNonEmpty(id, defID)
		isDefault := inst.resType == "aws_default_network_acl" || (defID != "" && (id == "" || id == defID)) || boolVal(inst.attrs, "is_default")
		nacl := &model.NetworkACL{
			LogicalKey:       key,
			CloudID:          cloudID,
			TerraformAddress: inst.address,
			IsDefault:        isDefault,
			OriginLayer:      layer,
		}
		b.snap.NetworkACLs[key] = nacl
		registerAliases(b.naclByKey, nacl, key, id, defID, inst.address)
	case "aws_ec2_managed_prefix_list", "aws_prefix_list":
		id := strVal(inst.attrs, "id")
		name := strVal(inst.attrs, "name")
		addrFamily := strVal(inst.attrs, "address_family")
		if existing := b.snap.ManagedPrefixLists[key]; existing != nil {
			if inst.mode != "data" {
				existing.TerraformAddress = inst.address
			} else if existing.TerraformAddress == "" {
				existing.TerraformAddress = inst.address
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
			registerAliases(b.plByKey, existing, key, id, inst.address)
			return
		}
		pl := &model.ManagedPrefixList{
			LogicalKey:       key,
			CloudID:          id,
			TerraformAddress: inst.address,
			Name:             name,
			AddressFamily:    addrFamily,
			OriginLayer:      layer,
		}
		b.snap.ManagedPrefixLists[key] = pl
		registerAliases(b.plByKey, pl, key, id, inst.address)
	case "aws_lb", "aws_alb":
		arn := strVal(inst.attrs, "arn")
		id := strVal(inst.attrs, "id")
		lbType := strings.ToLower(strVal(inst.attrs, "load_balancer_type"))
		if lbType == "" {
			lbType = "application"
		}
		scheme := "internet-facing"
		if boolVal(inst.attrs, "internal") {
			scheme = "internal"
		}
		lb := &model.LoadBalancer{
			LogicalKey:       key,
			CloudID:          firstNonEmpty(arn, id),
			TerraformAddress: inst.address,
			Name:             strVal(inst.attrs, "name"),
			Type:             lbType,
			Scheme:           scheme,
			DNSName:          strVal(inst.attrs, "dns_name"),
			OriginLayer:      layer,
		}
		b.snap.LoadBalancers[key] = lb
		registerAliases(b.lbByKey, lb, key, arn, id, inst.address)
	case "aws_lb_target_group", "aws_alb_target_group":
		arn := strVal(inst.attrs, "arn")
		id := strVal(inst.attrs, "id")
		targetType := strings.ToLower(strVal(inst.attrs, "target_type"))
		if targetType == "" {
			targetType = "instance"
		}
		tg := &model.TargetGroup{
			LogicalKey:       key,
			CloudID:          firstNonEmpty(arn, id),
			TerraformAddress: inst.address,
			Name:             strVal(inst.attrs, "name"),
			Port:             intVal(inst.attrs, "port"),
			Protocol:         strings.ToUpper(strVal(inst.attrs, "protocol")),
			TargetType:       targetType,
			OriginLayer:      layer,
		}
		b.snap.TargetGroups[key] = tg
		registerAliases(b.tgByKey, tg, key, arn, id, inst.address)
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
	case "aws_ecs_service":
		cloudID := firstNonEmpty(strVal(inst.attrs, "id"), strVal(inst.attrs, "name"))
		b.snap.Workloads[key] = &model.Workload{
			LogicalKey:       key,
			TerraformAddress: inst.address,
			CloudID:          cloudID,
			Kind:             "ecs",
			ClusterName:      strVal(inst.attrs, "cluster"),
			OriginLayer:      layer,
		}
	case "aws_eks_cluster":
		name := strVal(inst.attrs, "name")
		cloudID := firstNonEmpty(name, strVal(inst.attrs, "id"))
		w := &model.Workload{
			LogicalKey:           key,
			TerraformAddress:     inst.address,
			CloudID:              cloudID,
			Kind:                 "eks",
			Port:                 6443,
			Endpoint:             strVal(inst.attrs, "endpoint"),
			ClusterName:          name,
			EndpointPublicAccess: true,
			OriginLayer:          layer,
		}
		b.snap.Workloads[key] = w
		registerAliases(b.eksByKey, w, key, cloudID, name, strVal(inst.attrs, "id"), inst.address)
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
	case "aws_network_acl", "aws_default_network_acl":
		nacl := b.snap.NetworkACLs[key]
		if nacl == nil {
			return
		}
		if vpcID := strVal(inst.attrs, "vpc_id"); vpcID != "" {
			nacl.VPCKey = vpcID
		}
		for _, subID := range strSliceVal(inst.attrs, "subnet_ids") {
			nacl.SubnetKeys = appendUnique(nacl.SubnetKeys, subID)
		}
		for _, ing := range mapSliceVal(inst.attrs, "ingress") {
			appendNACLRule(nacl, ing, "rule_no", "rule_number", "action", "rule_action", false)
		}
		for _, eg := range mapSliceVal(inst.attrs, "egress") {
			appendNACLRule(nacl, eg, "rule_no", "rule_number", "action", "rule_action", true)
		}
	case "aws_ec2_managed_prefix_list", "aws_prefix_list":
		pl := b.snap.ManagedPrefixLists[key]
		if pl == nil {
			return
		}
		for _, entry := range mapSliceVal(inst.attrs, "entry") {
			if c := strVal(entry, "cidr"); c != "" {
				pl.CIDRs = appendUnique(pl.CIDRs, normalizeCIDROrRaw(c))
			}
		}
		for _, entry := range mapSliceVal(inst.attrs, "entries") {
			if c := strVal(entry, "cidr"); c != "" {
				pl.CIDRs = appendUnique(pl.CIDRs, normalizeCIDROrRaw(c))
			}
		}
		for _, c := range strSliceVal(inst.attrs, "cidr_blocks") {
			pl.CIDRs = appendUnique(pl.CIDRs, normalizeCIDROrRaw(c))
		}
	case "aws_lb", "aws_alb":
		lb := b.snap.LoadBalancers[key]
		if lb == nil {
			return
		}
		if vpcID := strVal(inst.attrs, "vpc_id"); vpcID != "" {
			lb.VPCKey = vpcID
		}
		for _, subID := range strSliceVal(inst.attrs, "subnets") {
			lb.SubnetKeys = appendUnique(lb.SubnetKeys, subID)
		}
		for _, sm := range mapSliceOrObjectVal(inst.attrs, "subnet_mapping") {
			if subID := strVal(sm, "subnet_id"); subID != "" {
				lb.SubnetKeys = appendUnique(lb.SubnetKeys, subID)
			}
		}
		for _, sgID := range strSliceVal(inst.attrs, "security_groups") {
			lb.SecurityGroupKeys = appendUnique(lb.SecurityGroupKeys, sgID)
		}
	case "aws_lb_target_group", "aws_alb_target_group":
		if tg := b.snap.TargetGroups[key]; tg != nil {
			if vpcID := strVal(inst.attrs, "vpc_id"); vpcID != "" {
				tg.VPCKey = vpcID
			}
		}
	case "aws_lb_listener", "aws_alb_listener":
		lbARN := strVal(inst.attrs, "load_balancer_arn")
		lb := b.lbByKey[lbARN]
		if lb == nil {
			return
		}
		arn := strVal(inst.attrs, "arn")
		id := strVal(inst.attrs, "id")
		listener := model.LBListener{
			LogicalKey:             key,
			CloudID:                firstNonEmpty(arn, id),
			Port:                   intVal(inst.attrs, "port"),
			Protocol:               strings.ToUpper(strVal(inst.attrs, "protocol")),
			DefaultTargetGroupKeys: extractLBActionTargetGroups(inst.attrs, "default_action"),
		}
		lb.Listeners = append(lb.Listeners, listener)
		ref := lbListenerRef{lb: lb, idx: len(lb.Listeners) - 1}
		registerAliases(b.listenerByKey, ref, key, arn, id, inst.address)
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
	case "aws_ecs_service":
		w := b.snap.Workloads[key]
		if w == nil {
			return
		}
		for _, nc := range mapSliceOrObjectVal(inst.attrs, "network_configuration") {
			for _, subID := range strSliceVal(nc, "subnets") {
				w.SubnetKeys = appendUnique(w.SubnetKeys, subID)
			}
			for _, sgID := range strSliceVal(nc, "security_groups") {
				w.AttachedSGKeys = appendUnique(w.AttachedSGKeys, sgID)
			}
			if ptr := boolPtrVal(nc, "assign_public_ip"); ptr != nil {
				w.AssociatePublicIP = ptr
			}
		}
		for _, lbBlk := range mapSliceOrObjectVal(inst.attrs, "load_balancer") {
			if tgARN := strVal(lbBlk, "target_group_arn"); tgARN != "" {
				w.TargetGroupKeys = appendUnique(w.TargetGroupKeys, tgARN)
			}
			if p := intVal(lbBlk, "container_port"); p > 0 {
				w.ContainerPorts = appendUniqueInt(w.ContainerPorts, p)
			}
		}
	case "aws_eks_cluster":
		w := b.snap.Workloads[key]
		if w == nil {
			return
		}
		for _, vc := range mapSliceOrObjectVal(inst.attrs, "vpc_config") {
			if vpcID := strVal(vc, "vpc_id"); vpcID != "" {
				w.VPCKey = vpcID
			}
			for _, subID := range strSliceVal(vc, "subnet_ids") {
				w.SubnetKeys = appendUnique(w.SubnetKeys, subID)
			}
			for _, sgID := range strSliceVal(vc, "security_group_ids") {
				w.AttachedSGKeys = appendUnique(w.AttachedSGKeys, sgID)
			}
			if clusterSG := strVal(vc, "cluster_security_group_id"); clusterSG != "" {
				w.AttachedSGKeys = appendUnique(w.AttachedSGKeys, clusterSG)
			}
			if ptr := boolPtrVal(vc, "endpoint_public_access"); ptr != nil {
				w.EndpointPublicAccess = *ptr
			}
			for _, c := range strSliceVal(vc, "public_access_cidrs") {
				w.PublicAccessCIDRs = appendUnique(w.PublicAccessCIDRs, normalizeCIDROrRaw(c))
			}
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
	case "aws_network_acl_rule":
		naclID := strVal(inst.attrs, "network_acl_id")
		if nacl := b.naclByKey[naclID]; nacl != nil {
			appendNACLRule(nacl, inst.attrs, "rule_number", "rule_no", "rule_action", "action", boolVal(inst.attrs, "egress"))
		}
	case "aws_network_acl_association":
		naclID := strVal(inst.attrs, "network_acl_id")
		subID := strVal(inst.attrs, "subnet_id")
		if nacl := b.naclByKey[naclID]; nacl != nil && subID != "" {
			nacl.SubnetKeys = appendUnique(nacl.SubnetKeys, subID)
		}
	case "aws_ec2_managed_prefix_list_entry":
		plID := strVal(inst.attrs, "prefix_list_id")
		if pl := b.plByKey[plID]; pl != nil {
			if c := strVal(inst.attrs, "cidr"); c != "" {
				pl.CIDRs = appendUnique(pl.CIDRs, normalizeCIDROrRaw(c))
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
	case "aws_lb_target_group_attachment", "aws_alb_target_group_attachment":
		tgARN := strVal(inst.attrs, "target_group_arn")
		tg := b.tgByKey[tgARN]
		if tg == nil {
			return
		}
		targetID := strVal(inst.attrs, "target_id")
		if targetID == "" {
			return
		}
		target := model.LBTarget{
			ID:   targetID,
			Port: intVal(inst.attrs, "port"),
		}
		if !slices.Contains(tg.Targets, target) {
			tg.Targets = append(tg.Targets, target)
		}
	case "aws_lb_listener_rule", "aws_alb_listener_rule":
		listenerARN := strVal(inst.attrs, "listener_arn")
		ref, ok := b.listenerByKey[listenerARN]
		if !ok || ref.lb == nil || ref.idx < 0 || ref.idx >= len(ref.lb.Listeners) {
			return
		}
		for _, tgKey := range extractLBActionTargetGroups(inst.attrs, "action") {
			ref.lb.Listeners[ref.idx].RuleTargetGroupKeys = appendUnique(ref.lb.Listeners[ref.idx].RuleTargetGroupKeys, tgKey)
		}
	case "aws_eks_node_group":
		clusterName := strVal(inst.attrs, "cluster_name")
		cluster := b.eksByKey[clusterName]
		if cluster == nil {
			return
		}
		for _, subID := range strSliceVal(inst.attrs, "subnet_ids") {
			cluster.SubnetKeys = appendUnique(cluster.SubnetKeys, subID)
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

func extractLBActionTargetGroups(attrs map[string]any, blockName string) []string {
	var out []string
	for _, act := range mapSliceOrObjectVal(attrs, blockName) {
		if tgARN := strVal(act, "target_group_arn"); tgARN != "" {
			out = appendUnique(out, tgARN)
		}
		for _, fwd := range mapSliceOrObjectVal(act, "forward") {
			for _, tgBlk := range mapSliceOrObjectVal(fwd, "target_group") {
				if arn := strVal(tgBlk, "arn"); arn != "" {
					out = appendUnique(out, arn)
				}
			}
		}
	}
	return out
}

func appendNACLRule(nacl *model.NetworkACL, attrs map[string]any, ruleNoField, fallbackRuleNoField, actionField, fallbackActionField string, egress bool) {
	ruleNo := intVal(attrs, ruleNoField)
	if ruleNo == 0 && fallbackRuleNoField != "" {
		ruleNo = intVal(attrs, fallbackRuleNoField)
	}
	proto, fromPort, toPort := normalizeRulePorts(strOrNumVal(attrs, "protocol"), attrs)
	action := strings.ToLower(firstNonEmpty(strVal(attrs, actionField), strVal(attrs, fallbackActionField)))

	for _, rawCIDR := range []string{strVal(attrs, "cidr_block"), strVal(attrs, "ipv6_cidr_block")} {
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
