package model

import (
	"fmt"
	"strings"
)

type VPC struct {
	LogicalKey       string
	CloudID          string
	TerraformAddress string
	CIDRBlock        string
	OriginLayer      Layer
}

type Subnet struct {
	LogicalKey           string
	CloudID              string
	TerraformAddress     string
	VPCKey               string
	CIDRBlock            string
	AvailabilityZone     string
	MapPublicIPOnLaunch  bool
	AssignIPv6OnCreation bool
	OriginLayer          Layer
}

type InternetGateway struct {
	LogicalKey       string
	CloudID          string
	TerraformAddress string
	VPCKey           string
	IsEgressOnly     bool
	OriginLayer      Layer
}

type Route struct {
	DestinationCIDR string
	GatewayID       string
	State           string
}

type RouteTable struct {
	LogicalKey       string
	CloudID          string
	TerraformAddress string
	VPCKey           string
	IsMain           bool
	SubnetKeys       []string
	Routes           []Route
	OriginLayer      Layer
}

type EIP struct {
	LogicalKey       string
	CloudID          string
	TerraformAddress string
	PublicIP         string
	InstanceKey      string
	ENIKey           string
	OriginLayer      Layer
}

type DBSubnetGroup struct {
	LogicalKey       string
	Name             string
	TerraformAddress string
	VPCKey           string
	SubnetKeys       []string
	OriginLayer      Layer
}

type ENI struct {
	ID                   string
	SubnetID             string
	AvailabilityZone     string
	PrivateIP            string
	PublicIP             string
	IPv6Addresses        []string
	SecurityGroupIDs     []string
	Description          string
	AttachmentInstanceID string
}

type PublicAddressing struct {
	HasPublic bool
	Reasons   []string
}

type Workload struct {
	LogicalKey         string
	TerraformAddress   string
	CloudID            string
	Kind               string // "ec2" | "rds"
	VPCKey             string
	SubnetKeys         []string
	AttachedSGKeys     []string
	ResolvedENIs       []ENI
	ENIMatchConfidence string // "exact" | "ambiguous" | "none"
	AssociatePublicIP  *bool
	PublicIP           string
	IPv6Addresses      []string
	PubliclyAccessible bool
	DBSubnetGroupName  string
	Port               int
	Endpoint           string
	PublicAddressing   PublicAddressing
	OriginLayer        Layer
}

type IngressRule struct {
	SGKey           string
	Protocol        string
	FromPort        int
	ToPort          int
	TargetType      string // "cidr_v4" | "cidr_v6" | "source_sg" | "prefix_list"
	CanonicalTarget string
	OriginLayer     Layer
}

// CanonicalKey returns a layer- and SG-independent key for cross-layer rule diffing.
func (r IngressRule) CanonicalKey() string {
	proto := NormalizeProtocol(r.Protocol)
	from, to := r.FromPort, r.ToPort
	if proto == "all" {
		from, to = 0, 65535
	}
	target := strings.TrimSpace(r.CanonicalTarget)
	if r.TargetType == "cidr_v4" || r.TargetType == "cidr_v6" {
		if norm, err := NormalizeCIDR(target); err == nil {
			target = norm
		}
	}
	return fmt.Sprintf("%s:%d-%d:%s:%s", proto, from, to, r.TargetType, target)
}

func (r IngressRule) Covers(proto string, port int) bool {
	if port < 0 || port > 65535 {
		return false
	}
	ruleProto := NormalizeProtocol(r.Protocol)
	if ruleProto == "all" {
		return true
	}
	wantProto := NormalizeProtocol(proto)
	return ruleProto == wantProto && r.FromPort <= port && port <= r.ToPort
}

type SecurityGroup struct {
	LogicalKey       string
	CloudID          string
	TerraformAddress string
	Name             string
	VPCKey           string
	IngressRules     []IngressRule
	OriginLayer      Layer
}

// LayerSnapshot holds all normalized resources observed in a single assurance layer.
type LayerSnapshot struct {
	Layer            Layer
	VPCs             map[string]*VPC
	Subnets          map[string]*Subnet
	InternetGateways map[string]*InternetGateway
	RouteTables      map[string]*RouteTable
	EIPs             map[string]*EIP
	DBSubnetGroups   map[string]*DBSubnetGroup
	SecurityGroups   map[string]*SecurityGroup
	Workloads        map[string]*Workload
	FlowLogCoverages []FlowLogCoverage
}

func NewLayerSnapshot(layer Layer) *LayerSnapshot {
	return &LayerSnapshot{
		Layer:            layer,
		VPCs:             make(map[string]*VPC),
		Subnets:          make(map[string]*Subnet),
		InternetGateways: make(map[string]*InternetGateway),
		RouteTables:      make(map[string]*RouteTable),
		EIPs:             make(map[string]*EIP),
		DBSubnetGroups:   make(map[string]*DBSubnetGroup),
		SecurityGroups:   make(map[string]*SecurityGroup),
		Workloads:        make(map[string]*Workload),
	}
}
