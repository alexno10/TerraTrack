package tfstate_test

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/alexno10/TerraTrack/internal/graph"
	"github.com/alexno10/TerraTrack/internal/ingest/tfstate"
	"github.com/alexno10/TerraTrack/internal/model"
)

func TestParseStateV4FullResources(t *testing.T) {
	const stateJSON = `{
		"version": 4,
		"terraform_version": "1.9.5",
		"serial": 7,
		"lineage": "11111111-2222-3333-4444-555555555555",
		"resources": [
			{
				"module": "module.app",
				"mode": "data",
				"type": "aws_vpc",
				"name": "ignored",
				"instances": [
					{
						"schema_version": 0,
						"attributes": {
							"id": "vpc-data-only",
							"arn": "arn:aws:ec2:eu-west-1:999999999999:vpc/vpc-data-only",
							"cidr_block": "192.168.0.0/16"
						}
					}
				]
			},
			{
				"module": "module.app",
				"mode": "managed",
				"type": "aws_iam_role",
				"name": "global_role",
				"instances": [
					{
						"schema_version": 0,
						"attributes": {
							"id": "app-role",
							"arn": "arn:aws:iam::123456789012:role/app-role"
						}
					}
				]
			},
			{
				"module": "module.app",
				"mode": "managed",
				"type": "aws_vpc",
				"name": "main",
				"instances": [
					{
						"schema_version": 1,
						"attributes": {
							"id": "vpc-001",
							"arn": "arn:aws:ec2:us-east-1:123456789012:vpc/vpc-001",
							"cidr_block": "10.0.0.0/16"
						}
					}
				]
			},
			{
				"module": "module.app",
				"mode": "managed",
				"type": "aws_subnet",
				"name": "pub",
				"instances": [
					{
						"index_key": 0,
						"schema_version": 1,
						"attributes": {
							"id": "subnet-pub-0",
							"vpc_id": "vpc-001",
							"cidr_block": "10.0.1.0/24",
							"availability_zone": "us-east-1a",
							"map_public_ip_on_launch": true,
							"assign_ipv6_address_on_creation": true
						}
					},
					{
						"index_key": "primary",
						"schema_version": 1,
						"attributes": {
							"id": "subnet-priv-primary",
							"vpc_id": "vpc-001",
							"cidr_block": "10.0.2.0/24",
							"availability_zone": "us-east-1b",
							"map_public_ip_on_launch": false
						}
					}
				]
			},
			{
				"module": "module.app",
				"mode": "managed",
				"type": "aws_internet_gateway",
				"name": "igw",
				"instances": [
					{
						"schema_version": 0,
						"attributes": {
							"id": "igw-001",
							"vpc_id": "vpc-001"
						}
					}
				]
			},
			{
				"module": "module.app",
				"mode": "managed",
				"type": "aws_egress_only_internet_gateway",
				"name": "eigw",
				"instances": [
					{
						"schema_version": 0,
						"attributes": {
							"id": "eigw-001",
							"vpc_id": "vpc-001"
						}
					}
				]
			},
			{
				"module": "module.app",
				"mode": "managed",
				"type": "aws_route_table",
				"name": "pub",
				"instances": [
					{
						"schema_version": 0,
						"attributes": {
							"id": "rtb-pub",
							"vpc_id": "vpc-001",
							"route": [
								{
									"cidr_block": "0.0.0.0/0",
									"gateway_id": "igw-001"
								}
							]
						}
					}
				]
			},
			{
				"module": "module.app",
				"mode": "managed",
				"type": "aws_route",
				"name": "pub_v6",
				"instances": [
					{
						"schema_version": 0,
						"attributes": {
							"route_table_id": "rtb-pub",
							"destination_ipv6_cidr_block": "::/0",
							"gateway_id": "igw-001"
						}
					}
				]
			},
			{
				"module": "module.app",
				"mode": "managed",
				"type": "aws_route_table_association",
				"name": "pub",
				"instances": [
					{
						"index_key": 0,
						"schema_version": 0,
						"attributes": {
							"route_table_id": "rtb-pub",
							"subnet_id": "subnet-pub-0"
						}
					}
				]
			},
			{
				"module": "module.app",
				"mode": "managed",
				"type": "aws_route_table",
				"name": "main",
				"instances": [
					{
						"schema_version": 0,
						"attributes": {
							"id": "rtb-main",
							"vpc_id": "vpc-001",
							"route": [
								{
									"ipv6_cidr_block": "::/0",
									"egress_only_gateway_id": "eigw-001"
								}
							]
						}
					}
				]
			},
			{
				"module": "module.app",
				"mode": "managed",
				"type": "aws_main_route_table_association",
				"name": "main",
				"instances": [
					{
						"schema_version": 0,
						"attributes": {
							"vpc_id": "vpc-001",
							"route_table_id": "rtb-main"
						}
					}
				]
			},
			{
				"module": "module.app",
				"mode": "managed",
				"type": "aws_db_subnet_group",
				"name": "db",
				"instances": [
					{
						"schema_version": 0,
						"attributes": {
							"id": "app-db-subnets",
							"name": "app-db-subnets",
							"subnet_ids": ["subnet-pub-0", "subnet-priv-primary"]
						}
					}
				]
			},
			{
				"module": "module.app",
				"mode": "managed",
				"type": "aws_security_group",
				"name": "app",
				"instances": [
					{
						"schema_version": 1,
						"attributes": {
							"id": "sg-app",
							"name": "app-sg",
							"vpc_id": "vpc-001",
							"ingress": [
								{
									"protocol": "6",
									"from_port": 443,
									"to_port": 443,
									"cidr_blocks": ["10.0.1.5/24"],
									"ipv6_cidr_blocks": ["2001:db8::1/32"],
									"security_groups": ["sg-bastion"],
									"prefix_list_ids": ["pl-123456"],
									"self": true
								}
							]
						}
					}
				]
			},
			{
				"module": "module.app",
				"mode": "managed",
				"type": "aws_security_group_rule",
				"name": "app_ingress",
				"instances": [
					{
						"index_key": "primary",
						"schema_version": 2,
						"attributes": {
							"id": "sgrule-1",
							"type": "ingress",
							"security_group_id": "sg-app",
							"protocol": "tcp",
							"from_port": 22,
							"to_port": 22,
							"source_security_group_id": "sg-admin"
						}
					},
					{
						"index_key": "egress_ignored",
						"schema_version": 2,
						"attributes": {
							"id": "sgrule-2",
							"type": "egress",
							"security_group_id": "sg-app",
							"protocol": "-1",
							"from_port": 0,
							"to_port": 0,
							"cidr_blocks": ["0.0.0.0/0"]
						}
					}
				]
			},
			{
				"module": "module.app",
				"mode": "managed",
				"type": "aws_vpc_security_group_ingress_rule",
				"name": "app_v4_all",
				"instances": [
					{
						"schema_version": 0,
						"attributes": {
							"id": "sgr-001",
							"security_group_id": "sg-app",
							"ip_protocol": "all",
							"from_port": 0,
							"to_port": 0,
							"cidr_ipv4": "0.0.0.0/0"
						}
					}
				]
			},
			{
				"module": "module.app",
				"mode": "managed",
				"type": "aws_vpc_security_group_ingress_rule",
				"name": "app_v6_ref",
				"instances": [
					{
						"schema_version": 0,
						"attributes": {
							"id": "sgr-002",
							"security_group_id": "sg-app",
							"ip_protocol": "tcp",
							"from_port": 5432,
							"to_port": 5432,
							"cidr_ipv6": "::/0",
							"referenced_security_group_id": "sg-peer",
							"prefix_list_id": "pl-654321"
						}
					}
				]
			},
			{
				"module": "module.app",
				"mode": "managed",
				"type": "aws_instance",
				"name": "web",
				"instances": [
					{
						"index_key": 0,
						"schema_version": 1,
						"attributes": {
							"id": "i-web0",
							"subnet_id": "subnet-pub-0",
							"vpc_security_group_ids": ["sg-app"],
							"associate_public_ip_address": false,
							"public_ip": "198.51.100.10",
							"ipv6_addresses": ["2001:db8::10"]
						}
					}
				]
			},
			{
				"module": "module.app",
				"mode": "managed",
				"type": "aws_eip",
				"name": "web",
				"instances": [
					{
						"index_key": "primary",
						"schema_version": 0,
						"attributes": {
							"id": "eipalloc-001",
							"public_ip": "203.0.113.20"
						}
					}
				]
			},
			{
				"module": "module.app",
				"mode": "managed",
				"type": "aws_eip_association",
				"name": "web",
				"instances": [
					{
						"schema_version": 0,
						"attributes": {
							"id": "eipassoc-001",
							"allocation_id": "eipalloc-001",
							"instance_id": "i-web0",
							"network_interface_id": "eni-web0"
						}
					}
				]
			},
			{
				"module": "module.app",
				"mode": "managed",
				"type": "aws_db_instance",
				"name": "orders",
				"instances": [
					{
						"index_key": "primary",
						"schema_version": 2,
						"attributes": {
							"id": "db-INTERNAL123",
							"identifier": "orders-db",
							"arn": "arn:aws:rds:us-east-1:123456789012:db:orders-db",
							"publicly_accessible": true,
							"db_subnet_group_name": "app-db-subnets",
							"vpc_security_group_ids": ["sg-app"],
							"port": 5432,
							"endpoint": "orders-db.abc.us-east-1.rds.amazonaws.com:5432"
						}
					}
				]
			}
		]
	}`

	bundle, err := tfstate.Parse(strings.NewReader(stateJSON))
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	if bundle.AccountID != "123456789012" {
		t.Errorf("AccountID = %q, want 123456789012", bundle.AccountID)
	}
	if bundle.Region != "us-east-1" {
		t.Errorf("Region = %q, want us-east-1", bundle.Region)
	}
	if bundle.Snapshot == nil || bundle.Snapshot.Layer != model.LayerState {
		t.Fatalf("Snapshot = %+v, want LayerState", bundle.Snapshot)
	}

	snap := bundle.Snapshot
	if _, exists := snap.VPCs["vpc-data-only"]; exists {
		t.Errorf("data source aws_vpc.ignored must be skipped")
	}
	if _, exists := bundle.AddressByCloudID["vpc-data-only"]; exists {
		t.Errorf("data source cloud ID must not be registered")
	}

	vpc := snap.VPCs["vpc-001"]
	if vpc == nil || vpc.TerraformAddress != "module.app.aws_vpc.main" || vpc.OriginLayer != model.LayerState {
		t.Fatalf("unexpected VPC: %+v", vpc)
	}

	sub0 := snap.Subnets["subnet-pub-0"]
	if sub0 == nil || sub0.TerraformAddress != "module.app.aws_subnet.pub[0]" || !sub0.MapPublicIPOnLaunch || !sub0.AssignIPv6OnCreation || sub0.OriginLayer != model.LayerState {
		t.Fatalf("unexpected subnet-pub-0: %+v", sub0)
	}
	subPrim := snap.Subnets["subnet-priv-primary"]
	if subPrim == nil || subPrim.TerraformAddress != `module.app.aws_subnet.pub["primary"]` || subPrim.MapPublicIPOnLaunch {
		t.Fatalf("unexpected subnet-priv-primary: %+v", subPrim)
	}

	igw := snap.InternetGateways["igw-001"]
	if igw == nil || igw.IsEgressOnly || igw.VPCKey != "vpc-001" || igw.OriginLayer != model.LayerState {
		t.Fatalf("unexpected IGW: %+v", igw)
	}
	eigw := snap.InternetGateways["eigw-001"]
	if eigw == nil || !eigw.IsEgressOnly || eigw.VPCKey != "vpc-001" || eigw.OriginLayer != model.LayerState {
		t.Fatalf("unexpected EIGW: %+v", eigw)
	}

	rtPub := snap.RouteTables["rtb-pub"]
	if rtPub == nil || !slices.Equal(rtPub.SubnetKeys, []string{"subnet-pub-0"}) || len(rtPub.Routes) != 2 {
		t.Fatalf("unexpected rtb-pub: %+v", rtPub)
	}
	rtMain := snap.RouteTables["rtb-main"]
	if rtMain == nil || !rtMain.IsMain || rtMain.VPCKey != "vpc-001" || len(rtMain.Routes) != 1 || rtMain.Routes[0].GatewayID != "eigw-001" {
		t.Fatalf("unexpected rtb-main: %+v", rtMain)
	}

	grp := snap.DBSubnetGroups["app-db-subnets"]
	if grp == nil || grp.VPCKey != "vpc-001" || !slices.Equal(grp.SubnetKeys, []string{"subnet-pub-0", "subnet-priv-primary"}) || grp.OriginLayer != model.LayerState {
		t.Fatalf("unexpected DBSubnetGroup: %+v", grp)
	}

	sg := snap.SecurityGroups["sg-app"]
	if sg == nil || sg.OriginLayer != model.LayerState || sg.VPCKey != "vpc-001" {
		t.Fatalf("unexpected SG: %+v", sg)
	}
	wantRules := []model.IngressRule{
		{SGKey: "sg-app", Protocol: "tcp", FromPort: 443, ToPort: 443, TargetType: "cidr_v4", CanonicalTarget: "10.0.1.0/24", OriginLayer: model.LayerState},
		{SGKey: "sg-app", Protocol: "tcp", FromPort: 443, ToPort: 443, TargetType: "cidr_v6", CanonicalTarget: "2001:db8::/32", OriginLayer: model.LayerState},
		{SGKey: "sg-app", Protocol: "tcp", FromPort: 443, ToPort: 443, TargetType: "source_sg", CanonicalTarget: "sg-app", OriginLayer: model.LayerState},
		{SGKey: "sg-app", Protocol: "tcp", FromPort: 443, ToPort: 443, TargetType: "source_sg", CanonicalTarget: "sg-bastion", OriginLayer: model.LayerState},
		{SGKey: "sg-app", Protocol: "tcp", FromPort: 443, ToPort: 443, TargetType: "prefix_list", CanonicalTarget: "pl-123456", OriginLayer: model.LayerState},
		{SGKey: "sg-app", Protocol: "tcp", FromPort: 22, ToPort: 22, TargetType: "source_sg", CanonicalTarget: "sg-admin", OriginLayer: model.LayerState},
		{SGKey: "sg-app", Protocol: "all", FromPort: 0, ToPort: 65535, TargetType: "cidr_v4", CanonicalTarget: "0.0.0.0/0", OriginLayer: model.LayerState},
		{SGKey: "sg-app", Protocol: "tcp", FromPort: 5432, ToPort: 5432, TargetType: "cidr_v6", CanonicalTarget: "::/0", OriginLayer: model.LayerState},
		{SGKey: "sg-app", Protocol: "tcp", FromPort: 5432, ToPort: 5432, TargetType: "source_sg", CanonicalTarget: "sg-peer", OriginLayer: model.LayerState},
		{SGKey: "sg-app", Protocol: "tcp", FromPort: 5432, ToPort: 5432, TargetType: "prefix_list", CanonicalTarget: "pl-654321", OriginLayer: model.LayerState},
	}
	if len(sg.IngressRules) != len(wantRules) {
		t.Fatalf("len(sg.IngressRules) = %d, want %d\ngot: %+v", len(sg.IngressRules), len(wantRules), sg.IngressRules)
	}
	for _, want := range wantRules {
		if !slices.Contains(sg.IngressRules, want) {
			t.Errorf("missing rule %+v in %+v", want, sg.IngressRules)
		}
	}

	ec2 := snap.Workloads["i-web0"]
	if ec2 == nil {
		t.Fatalf("missing EC2 workload i-web0")
	}
	if ec2.TerraformAddress != "module.app.aws_instance.web[0]" || ec2.Kind != "ec2" || ec2.VPCKey != "vpc-001" || ec2.OriginLayer != model.LayerState {
		t.Errorf("unexpected EC2: %+v", ec2)
	}
	if ec2.AssociatePublicIP == nil || *ec2.AssociatePublicIP != false {
		t.Errorf("EC2 AssociatePublicIP = %v, want false", ec2.AssociatePublicIP)
	}
	if ec2.PublicIP != "198.51.100.10" || !slices.Equal(ec2.IPv6Addresses, []string{"2001:db8::10"}) {
		t.Errorf("unexpected EC2 IPs: pub=%q v6=%v", ec2.PublicIP, ec2.IPv6Addresses)
	}

	eip := snap.EIPs["eipalloc-001"]
	if eip == nil || eip.TerraformAddress != `module.app.aws_eip.web["primary"]` || eip.InstanceKey != "i-web0" || eip.ENIKey != "eni-web0" || eip.PublicIP != "203.0.113.20" || eip.OriginLayer != model.LayerState {
		t.Fatalf("unexpected EIP: %+v", eip)
	}

	rds := snap.Workloads["orders-db"]
	if rds == nil {
		t.Fatalf("missing RDS workload orders-db")
	}
	if rds.TerraformAddress != `module.app.aws_db_instance.orders["primary"]` || rds.CloudID != "orders-db" || rds.Kind != "rds" || rds.VPCKey != "vpc-001" || !rds.PubliclyAccessible || rds.Port != 5432 || rds.DBSubnetGroupName != "app-db-subnets" || rds.OriginLayer != model.LayerState {
		t.Errorf("unexpected RDS: %+v", rds)
	}

	wantAddrByID := map[string]string{
		"vpc-001":             "module.app.aws_vpc.main",
		"subnet-pub-0":        "module.app.aws_subnet.pub[0]",
		"subnet-priv-primary": `module.app.aws_subnet.pub["primary"]`,
		"igw-001":             "module.app.aws_internet_gateway.igw",
		"eigw-001":            "module.app.aws_egress_only_internet_gateway.eigw",
		"rtb-pub":             "module.app.aws_route_table.pub",
		"rtb-main":            "module.app.aws_route_table.main",
		"sg-app":              "module.app.aws_security_group.app",
		"i-web0":              "module.app.aws_instance.web[0]",
		"eipalloc-001":        `module.app.aws_eip.web["primary"]`,
		"orders-db":           `module.app.aws_db_instance.orders["primary"]`,
		"db-INTERNAL123":      `module.app.aws_db_instance.orders["primary"]`,
	}
	for id, wantAddr := range wantAddrByID {
		if got := bundle.AddressByCloudID[id]; got != wantAddr {
			t.Errorf("AddressByCloudID[%q] = %q, want %q", id, got, wantAddr)
		}
	}
	for _, excludedID := range []string{"sgrule-1", "app-db-subnets", "app-role"} {
		if got, exists := bundle.AddressByCloudID[excludedID]; exists {
			t.Errorf("AddressByCloudID[%q] = %q, want absent", excludedID, got)
		}
	}
	if got := bundle.CloudIDByAddress[`module.app.aws_db_instance.orders["primary"]`]; got != "orders-db" {
		t.Errorf("CloudIDByAddress[orders] = %q, want orders-db", got)
	}
	if got := bundle.CloudIDByAddress["module.app.aws_instance.web[0]"]; got != "i-web0" {
		t.Errorf("CloudIDByAddress[web[0]] = %q, want i-web0", got)
	}

	topo := graph.NewTopology(snap)
	if !topo.IsPublicSubnet("subnet-pub-0").IsPublic {
		t.Errorf("subnet-pub-0 should be public")
	}
	if topo.IsPublicSubnet("subnet-priv-primary").IsPublic {
		t.Errorf("subnet-priv-primary should not be public (egress-only IGW)")
	}
	exp := topo.ResolveWorkloadExposure(*rds)
	if !exp.EffectivePublic {
		t.Errorf("orders-db EffectivePublic = false, want true (%+v)", exp)
	}
}

func TestOrderIndependenceAndEmptyFieldGuards(t *testing.T) {
	const stateJSON = `{
		"version": 4,
		"resources": [
			{
				"mode": "managed",
				"type": "aws_route",
				"name": "def",
				"instances": [
					{
						"attributes": {
							"route_table_id": "rtb-1",
							"destination_cidr_block": "0.0.0.0/0",
							"gateway_id": "igw-1"
						}
					}
				]
			},
			{
				"mode": "managed",
				"type": "aws_route_table_association",
				"name": "sub",
				"instances": [
					{
						"attributes": {
							"route_table_id": "rtb-1",
							"subnet_id": "subnet-1"
						}
					}
				]
			},
			{
				"mode": "managed",
				"type": "aws_main_route_table_association",
				"name": "main",
				"instances": [
					{
						"attributes": {
							"route_table_id": "rtb-1",
							"vpc_id": ""
						}
					}
				]
			},
			{
				"mode": "managed",
				"type": "aws_security_group_rule",
				"name": "ssh",
				"instances": [
					{
						"attributes": {
							"type": "ingress",
							"security_group_id": "sg-1",
							"protocol": "tcp",
							"from_port": 22,
							"to_port": 22,
							"cidr_blocks": ["0.0.0.0/0"]
						}
					}
				]
			},
			{
				"mode": "managed",
				"type": "aws_vpc_security_group_ingress_rule",
				"name": "pg",
				"instances": [
					{
						"attributes": {
							"security_group_id": "sg-1",
							"ip_protocol": "tcp",
							"from_port": 5432,
							"to_port": 5432,
							"referenced_security_group_id": "sg-app"
						}
					}
				]
			},
			{
				"mode": "managed",
				"type": "aws_eip_association",
				"name": "assoc_first",
				"instances": [
					{
						"attributes": {
							"allocation_id": "eipalloc-1",
							"instance_id": "i-1",
							"network_interface_id": "eni-1",
							"public_ip": "198.51.100.1"
						}
					}
				]
			},
			{
				"mode": "managed",
				"type": "aws_eip_association",
				"name": "assoc_empty",
				"instances": [
					{
						"attributes": {
							"allocation_id": "eipalloc-2",
							"instance_id": "",
							"network_interface_id": ""
						}
					}
				]
			},
			{
				"mode": "managed",
				"type": "aws_eip_association",
				"name": "assoc_unmanaged",
				"instances": [
					{
						"attributes": {
							"allocation_id": "eipalloc-external",
							"instance_id": "i-ext",
							"public_ip": "203.0.113.99"
						}
					}
				]
			},
			{
				"mode": "managed",
				"type": "aws_vpc",
				"name": "main",
				"instances": [{"attributes": {"id": "vpc-1", "cidr_block": "10.1.0.0/16"}}]
			},
			{
				"mode": "managed",
				"type": "aws_subnet",
				"name": "s1",
				"instances": [{"attributes": {"id": "subnet-1", "vpc_id": "vpc-1", "cidr_block": "10.1.1.0/24"}}]
			},
			{
				"mode": "managed",
				"type": "aws_internet_gateway",
				"name": "igw",
				"instances": [{"attributes": {"id": "igw-1", "vpc_id": "vpc-1"}}]
			},
			{
				"mode": "managed",
				"type": "aws_route_table",
				"name": "rt1",
				"instances": [{"attributes": {"id": "rtb-1", "vpc_id": "vpc-1"}}]
			},
			{
				"mode": "managed",
				"type": "aws_security_group",
				"name": "sg1",
				"instances": [{"attributes": {"id": "sg-1", "vpc_id": "vpc-1", "name": "sg1"}}]
			},
			{
				"mode": "managed",
				"type": "aws_eip",
				"name": "e1",
				"instances": [{"attributes": {"id": "eipalloc-1", "instance": "", "network_interface": ""}}]
			},
			{
				"mode": "managed",
				"type": "aws_eip",
				"name": "e2",
				"instances": [{"attributes": {"id": "eipalloc-2", "instance": "i-2", "network_interface": "eni-2"}}]
			}
		]
	}`

	bundle, err := tfstate.Parse(strings.NewReader(stateJSON))
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	snap := bundle.Snapshot

	rt := snap.RouteTables["rtb-1"]
	if rt == nil || !rt.IsMain || rt.VPCKey != "vpc-1" || len(rt.Routes) != 1 || !slices.Equal(rt.SubnetKeys, []string{"subnet-1"}) {
		t.Fatalf("unexpected rtb-1: %+v", rt)
	}
	sg := snap.SecurityGroups["sg-1"]
	if sg == nil || len(sg.IngressRules) != 2 {
		t.Fatalf("unexpected sg-1: %+v", sg)
	}
	e1 := snap.EIPs["eipalloc-1"]
	if e1 == nil || e1.InstanceKey != "i-1" || e1.ENIKey != "eni-1" || e1.PublicIP != "198.51.100.1" {
		t.Fatalf("unexpected eipalloc-1: %+v", e1)
	}
	e2 := snap.EIPs["eipalloc-2"]
	if e2 == nil || e2.InstanceKey != "i-2" || e2.ENIKey != "eni-2" {
		t.Fatalf("empty aws_eip_association must not overwrite aws_eip links: %+v", e2)
	}
	eExt := snap.EIPs["eipalloc-external"]
	if eExt == nil || eExt.InstanceKey != "i-ext" || eExt.PublicIP != "203.0.113.99" || eExt.OriginLayer != model.LayerState {
		t.Fatalf("expected synthetic EIP for unmanaged allocation: %+v", eExt)
	}
}

func TestParseFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "terraform.tfstate")
	data := `{"version":4,"resources":[{"mode":"managed","type":"aws_vpc","name":"main","instances":[{"attributes":{"id":"vpc-file","arn":"arn:aws:ec2:us-west-2:123456789012:vpc/vpc-file","cidr_block":"10.2.0.0/16"}}]}]}`
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatalf("WriteFile error = %v", err)
	}

	bundle, err := tfstate.ParseFile(path)
	if err != nil {
		t.Fatalf("ParseFile() error = %v", err)
	}
	if bundle.AccountID != "123456789012" || bundle.Region != "us-west-2" || bundle.Snapshot.VPCs["vpc-file"] == nil {
		t.Fatalf("unexpected bundle: %+v", bundle)
	}

	if _, err := tfstate.ParseFile(filepath.Join(dir, "missing.tfstate")); err == nil {
		t.Fatalf("expected error for missing file")
	}
}

func TestUnsupportedStateVersionAndCorruptJSON(t *testing.T) {
	tests := []struct {
		name  string
		input string
	}{
		{
			name:  "version_3",
			input: `{"version": 3, "resources": []}`,
		},
		{
			name:  "version_5",
			input: `{"version": 5, "resources": []}`,
		},
		{
			name:  "missing_version",
			input: `{"resources": []}`,
		},
		{
			name:  "corrupt_json",
			input: `{"version": 4, "resources": [`,
		},
		{
			name:  "empty_input",
			input: ``,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := tfstate.Parse(strings.NewReader(tc.input)); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

func TestCloudIDRegistrationScopedAndCollisionSafe(t *testing.T) {
	tests := []struct {
		name      string
		resources string
	}{
		{
			name: "rds_before_colliding_resources",
			resources: `[
				{
					"mode": "managed",
					"type": "aws_db_instance",
					"name": "orders",
					"instances": [{"attributes": {"id": "db-INTERNAL123", "identifier": "orders-db", "arn": "arn:aws:rds:us-east-1:123456789012:db:orders-db"}}]
				},
				{
					"mode": "managed",
					"type": "aws_db_subnet_group",
					"name": "orders",
					"instances": [{"attributes": {"id": "orders-db", "name": "orders-db"}}]
				},
				{
					"mode": "managed",
					"type": "aws_iam_role",
					"name": "orders",
					"instances": [{"attributes": {"id": "orders-db", "arn": "arn:aws:iam::123456789012:role/orders-db"}}]
				}
			]`,
		},
		{
			name: "colliding_resources_before_rds",
			resources: `[
				{
					"mode": "managed",
					"type": "aws_iam_role",
					"name": "orders",
					"instances": [{"attributes": {"id": "orders-db", "arn": "arn:aws:iam::123456789012:role/orders-db"}}]
				},
				{
					"mode": "managed",
					"type": "aws_db_subnet_group",
					"name": "orders",
					"instances": [{"attributes": {"id": "orders-db", "name": "orders-db"}}]
				},
				{
					"mode": "managed",
					"type": "aws_db_instance",
					"name": "orders",
					"instances": [{"attributes": {"id": "db-INTERNAL123", "identifier": "orders-db", "arn": "arn:aws:rds:us-east-1:123456789012:db:orders-db"}}]
				}
			]`,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			stateJSON := `{"version": 4, "resources": ` + tc.resources + `}`
			bundle, err := tfstate.Parse(strings.NewReader(stateJSON))
			if err != nil {
				t.Fatalf("Parse() error = %v", err)
			}
			if got := bundle.AddressByCloudID["orders-db"]; got != "aws_db_instance.orders" {
				t.Errorf("AddressByCloudID[orders-db] = %q, want aws_db_instance.orders", got)
			}
			if got := bundle.AddressByCloudID["db-INTERNAL123"]; got != "aws_db_instance.orders" {
				t.Errorf("AddressByCloudID[db-INTERNAL123] = %q, want aws_db_instance.orders", got)
			}
			if got := bundle.CloudIDByAddress["aws_db_instance.orders"]; got != "orders-db" {
				t.Errorf("CloudIDByAddress[aws_db_instance.orders] = %q, want orders-db", got)
			}
			for _, addr := range []string{"aws_db_subnet_group.orders", "aws_iam_role.orders"} {
				if got, exists := bundle.CloudIDByAddress[addr]; exists {
					t.Errorf("CloudIDByAddress[%q] = %q, want absent", addr, got)
				}
			}
			if bundle.AccountID != "123456789012" || bundle.Region != "us-east-1" {
				t.Errorf("metadata = (%q, %q), want (123456789012, us-east-1)", bundle.AccountID, bundle.Region)
			}
		})
	}
}

func TestParseStateV4V020Resources(t *testing.T) {
	const stateJSON = `{
		"version": 4,
		"terraform_version": "1.9.5",
		"resources": [
			{
				"module": "module.net",
				"mode": "data",
				"type": "aws_ec2_managed_prefix_list",
				"name": "cloudfront",
				"instances": [
					{
						"attributes": {
							"id": "pl-cf999",
							"arn": "arn:aws:ec2:eu-west-1:999999999999:prefix-list/pl-cf999",
							"name": "com.amazonaws.global.cloudfront.origin-facing",
							"address_family": "IPv4",
							"entries": [
								{"cidr": "120.52.22.97/27"},
								{"cidr": "130.176.0.0/16"}
							]
						}
					}
				]
			},
			{
				"module": "module.net",
				"mode": "data",
				"type": "aws_prefix_list",
				"name": "s3",
				"instances": [
					{
						"attributes": {
							"id": "pl-s3999",
							"name": "com.amazonaws.us-east-1.s3",
							"cidr_blocks": ["52.216.0.9/15"]
						}
					}
				]
			},
			{
				"mode": "managed",
				"type": "aws_vpc",
				"name": "main",
				"instances": [
					{
						"attributes": {
							"id": "vpc-v2",
							"arn": "arn:aws:ec2:us-east-1:123456789012:vpc/vpc-v2",
							"cidr_block": "10.5.0.0/16",
							"default_network_acl_id": "acl-vpc-def"
						}
					}
				]
			},
			{
				"mode": "managed",
				"type": "aws_subnet",
				"name": "pub",
				"instances": [
					{
						"attributes": {
							"id": "subnet-v2-pub",
							"vpc_id": "vpc-v2",
							"cidr_block": "10.5.1.0/24"
						}
					}
				]
			},
			{
				"mode": "managed",
				"type": "aws_subnet",
				"name": "priv",
				"instances": [
					{
						"attributes": {
							"id": "subnet-v2-priv",
							"vpc_id": "vpc-v2",
							"cidr_block": "10.5.2.0/24"
						}
					}
				]
			},
			{
				"mode": "managed",
				"type": "aws_security_group",
				"name": "alb",
				"instances": [
					{
						"attributes": {
							"id": "sg-v2-alb",
							"vpc_id": "vpc-v2",
							"name": "alb-sg"
						}
					}
				]
			},
			{
				"mode": "managed",
				"type": "aws_network_acl",
				"name": "custom",
				"instances": [
					{
						"attributes": {
							"id": "acl-custom",
							"vpc_id": "vpc-v2",
							"subnet_ids": ["subnet-v2-pub"],
							"ingress": [
								{
									"rule_no": 200,
									"protocol": "6",
									"from_port": 443,
									"to_port": 443,
									"cidr_block": "10.5.1.9/24",
									"action": "ALLOW"
								}
							],
							"egress": [
								{
									"rule_no": 100,
									"protocol": "-1",
									"from_port": 0,
									"to_port": 0,
									"cidr_block": "0.0.0.0/0",
									"action": "allow"
								}
							]
						}
					}
				]
			},
			{
				"mode": "managed",
				"type": "aws_network_acl",
				"name": "matched_default",
				"instances": [
					{
						"attributes": {
							"id": "acl-vpc-def",
							"vpc_id": "vpc-v2"
						}
					}
				]
			},
			{
				"mode": "managed",
				"type": "aws_default_network_acl",
				"name": "def",
				"instances": [
					{
						"attributes": {
							"id": "acl-def-explicit",
							"default_network_acl_id": "acl-def-explicit",
							"vpc_id": "vpc-v2",
							"subnet_ids": ["subnet-v2-priv"]
						}
					}
				]
			},
			{
				"mode": "managed",
				"type": "aws_network_acl_rule",
				"name": "deny_ssh",
				"instances": [
					{
						"attributes": {
							"network_acl_id": "acl-custom",
							"rule_number": 100,
							"egress": false,
							"protocol": "tcp",
							"from_port": 22,
							"to_port": 22,
							"cidr_block": "0.0.0.0/0",
							"rule_action": "DENY"
						}
					}
				]
			},
			{
				"mode": "managed",
				"type": "aws_network_acl_rule",
				"name": "v6_eg",
				"instances": [
					{
						"attributes": {
							"network_acl_id": "acl-custom",
							"rule_number": 50,
							"egress": true,
							"protocol": "tcp",
							"from_port": 443,
							"to_port": 443,
							"ipv6_cidr_block": "2001:db8::5/32",
							"rule_action": "allow"
						}
					}
				]
			},
			{
				"mode": "managed",
				"type": "aws_network_acl_association",
				"name": "priv",
				"instances": [
					{
						"attributes": {
							"network_acl_id": "acl-custom",
							"subnet_id": "subnet-v2-priv"
						}
					}
				]
			},
			{
				"mode": "managed",
				"type": "aws_ec2_managed_prefix_list",
				"name": "corp",
				"instances": [
					{
						"attributes": {
							"id": "pl-corp01",
							"name": "corp-ips",
							"address_family": "IPv4",
							"entry": [{"cidr": "198.51.100.7/24"}]
						}
					}
				]
			},
			{
				"mode": "managed",
				"type": "aws_ec2_managed_prefix_list_entry",
				"name": "extra",
				"instances": [
					{
						"attributes": {
							"prefix_list_id": "pl-corp01",
							"cidr": "203.0.113.8/24"
						}
					}
				]
			},
			{
				"mode": "managed",
				"type": "aws_lb",
				"name": "web",
				"instances": [
					{
						"attributes": {
							"id": "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/web/111",
							"arn": "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/web/111",
							"name": "web",
							"internal": false,
							"subnets": ["subnet-v2-pub"],
							"security_groups": ["sg-v2-alb"],
							"dns_name": "web-111.us-east-1.elb.amazonaws.com"
						}
					}
				]
			},
			{
				"mode": "managed",
				"type": "aws_alb",
				"name": "internal",
				"instances": [
					{
						"attributes": {
							"id": "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/internal/222",
							"arn": "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/internal/222",
							"name": "internal",
							"internal": true,
							"subnet_mapping": [{"subnet_id": "subnet-v2-priv"}]
						}
					}
				]
			},
			{
				"mode": "managed",
				"type": "aws_lb",
				"name": "nlb",
				"instances": [
					{
						"attributes": {
							"id": "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/net/edge/333",
							"arn": "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/net/edge/333",
							"name": "edge",
							"load_balancer_type": "network",
							"internal": false,
							"subnet_mapping": [{"subnet_id": "subnet-v2-pub"}]
						}
					}
				]
			},
			{
				"mode": "managed",
				"type": "aws_lb_target_group",
				"name": "app",
				"instances": [
					{
						"attributes": {
							"id": "arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/app/111",
							"arn": "arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/app/111",
							"name": "app",
							"vpc_id": "vpc-v2",
							"port": 8080,
							"protocol": "http"
						}
					}
				]
			},
			{
				"mode": "managed",
				"type": "aws_alb_target_group",
				"name": "canary",
				"instances": [
					{
						"attributes": {
							"id": "arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/canary/222",
							"arn": "arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/canary/222",
							"name": "canary",
							"vpc_id": "vpc-v2",
							"port": 8081,
							"protocol": "HTTP",
							"target_type": "ip"
						}
					}
				]
			},
			{
				"mode": "managed",
				"type": "aws_lb_target_group_attachment",
				"name": "app",
				"instances": [
					{
						"attributes": {
							"target_group_arn": "arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/app/111",
							"target_id": "i-app01",
							"port": 8443
						}
					}
				]
			},
			{
				"mode": "managed",
				"type": "aws_alb_target_group_attachment",
				"name": "canary",
				"instances": [
					{
						"attributes": {
							"target_group_arn": "arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/canary/222",
							"target_id": "10.5.2.50"
						}
					}
				]
			},
			{
				"mode": "managed",
				"type": "aws_lb_listener",
				"name": "http",
				"instances": [
					{
						"attributes": {
							"id": "arn:aws:elasticloadbalancing:us-east-1:123456789012:listener/app/web/111/l1",
							"arn": "arn:aws:elasticloadbalancing:us-east-1:123456789012:listener/app/web/111/l1",
							"load_balancer_arn": "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/web/111",
							"port": 80,
							"protocol": "http",
							"default_action": [
								{
									"type": "forward",
									"target_group_arn": "arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/app/111"
								}
							]
						}
					}
				]
			},
			{
				"mode": "managed",
				"type": "aws_alb_listener",
				"name": "weighted",
				"instances": [
					{
						"attributes": {
							"id": "arn:aws:elasticloadbalancing:us-east-1:123456789012:listener/app/web/111/l2",
							"arn": "arn:aws:elasticloadbalancing:us-east-1:123456789012:listener/app/web/111/l2",
							"load_balancer_arn": "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/web/111",
							"port": 443,
							"protocol": "HTTPS",
							"default_action": [
								{
									"type": "forward",
									"forward": [
										{
											"target_group": [
												{"arn": "arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/app/111", "weight": 80},
												{"arn": "arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/canary/222", "weight": 20}
											]
										}
									]
								}
							]
						}
					}
				]
			},
			{
				"mode": "managed",
				"type": "aws_lb_listener_rule",
				"name": "api",
				"instances": [
					{
						"attributes": {
							"listener_arn": "arn:aws:elasticloadbalancing:us-east-1:123456789012:listener/app/web/111/l1",
							"action": [
								{
									"type": "forward",
									"target_group_arn": "arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/canary/222"
								}
							]
						}
					}
				]
			},
			{
				"mode": "managed",
				"type": "aws_alb_listener_rule",
				"name": "split",
				"instances": [
					{
						"attributes": {
							"listener_arn": "arn:aws:elasticloadbalancing:us-east-1:123456789012:listener/app/web/111/l2",
							"action": [
								{
									"type": "forward",
									"forward": {
										"target_group": [
											{"arn": "arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/app/111"}
										]
									}
								}
							]
						}
					}
				]
			},
			{
				"mode": "managed",
				"type": "aws_ecs_service",
				"name": "api",
				"instances": [
					{
						"attributes": {
							"id": "arn:aws:ecs:us-east-1:123456789012:service/prod/api",
							"name": "api",
							"cluster": "prod",
							"network_configuration": [
								{
									"subnets": ["subnet-v2-pub"],
									"security_groups": ["sg-v2-alb"],
									"assign_public_ip": true
								}
							],
							"load_balancer": [
								{
									"target_group_arn": "arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/app/111",
									"container_port": 8080
								}
							]
						}
					}
				]
			},
			{
				"mode": "managed",
				"type": "aws_ecs_service",
				"name": "worker",
				"instances": [
					{
						"attributes": {
							"id": "arn:aws:ecs:us-east-1:123456789012:service/prod/worker",
							"name": "worker",
							"cluster": "prod",
							"network_configuration": {
								"security_groups": ["sg-v2-alb"],
								"assign_public_ip": false
							}
						}
					}
				]
			},
			{
				"mode": "managed",
				"type": "aws_eks_cluster",
				"name": "prod",
				"instances": [
					{
						"attributes": {
							"id": "prod-eks",
							"name": "prod-eks",
							"arn": "arn:aws:eks:us-east-1:123456789012:cluster/prod-eks",
							"endpoint": "https://XYZ.gr7.us-east-1.eks.amazonaws.com",
							"vpc_config": [
								{
									"subnet_ids": ["subnet-v2-pub"],
									"security_group_ids": ["sg-v2-alb"],
									"cluster_security_group_id": "sg-eks-auto",
									"public_access_cidrs": ["203.0.113.5/24"]
								}
							]
						}
					}
				]
			},
			{
				"mode": "managed",
				"type": "aws_eks_cluster",
				"name": "priv",
				"instances": [
					{
						"attributes": {
							"id": "priv-eks",
							"name": "priv-eks",
							"vpc_config": {
								"vpc_id": "vpc-v2",
								"subnet_ids": ["subnet-v2-priv"],
								"endpoint_public_access": false
							}
						}
					}
				]
			},
			{
				"mode": "managed",
				"type": "aws_eks_node_group",
				"name": "nodes",
				"instances": [
					{
						"attributes": {
							"cluster_name": "prod-eks",
							"subnet_ids": ["subnet-v2-priv"]
						}
					}
				]
			}
		]
	}`

	bundle, err := tfstate.Parse(strings.NewReader(stateJSON))
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	if bundle.AccountID != "123456789012" || bundle.Region != "us-east-1" {
		t.Errorf("metadata = (%q, %q), want (123456789012, us-east-1)", bundle.AccountID, bundle.Region)
	}

	snap := bundle.Snapshot

	// Network ACLs.
	nacl := snap.NetworkACLs["acl-custom"]
	if nacl == nil {
		t.Fatalf("missing acl-custom")
	}
	if nacl.VPCKey != "vpc-v2" || nacl.IsDefault || !slices.Equal(nacl.SubnetKeys, []string{"subnet-v2-pub", "subnet-v2-priv"}) {
		t.Errorf("unexpected acl-custom: %+v", nacl)
	}
	wantIn := []model.NACLRule{
		{RuleNumber: 100, Protocol: "tcp", FromPort: 22, ToPort: 22, CIDR: "0.0.0.0/0", Action: "deny", Egress: false},
		{RuleNumber: 200, Protocol: "tcp", FromPort: 443, ToPort: 443, CIDR: "10.5.1.0/24", Action: "allow", Egress: false},
	}
	wantEg := []model.NACLRule{
		{RuleNumber: 50, Protocol: "tcp", FromPort: 443, ToPort: 443, CIDR: "2001:db8::/32", Action: "allow", Egress: true},
		{RuleNumber: 100, Protocol: "all", FromPort: 0, ToPort: 65535, CIDR: "0.0.0.0/0", Action: "allow", Egress: true},
	}
	if !slices.Equal(nacl.IngressRules, wantIn) || !slices.Equal(nacl.EgressRules, wantEg) {
		t.Errorf("acl-custom rules mismatch:\ningress=%+v\negress=%+v", nacl.IngressRules, nacl.EgressRules)
	}
	if matchedDef := snap.NetworkACLs["acl-vpc-def"]; matchedDef == nil || !matchedDef.IsDefault {
		t.Errorf("expected acl-vpc-def IsDefault=true, got %+v", matchedDef)
	}
	if explicitDef := snap.NetworkACLs["acl-def-explicit"]; explicitDef == nil || !explicitDef.IsDefault || !slices.Equal(explicitDef.SubnetKeys, []string{"subnet-v2-priv"}) {
		t.Errorf("unexpected acl-def-explicit: %+v", explicitDef)
	}

	// Managed Prefix Lists.
	corpPL := snap.ManagedPrefixLists["pl-corp01"]
	if corpPL == nil || corpPL.Name != "corp-ips" || corpPL.AddressFamily != "IPv4" || !slices.Equal(corpPL.CIDRs, []string{"198.51.100.0/24", "203.0.113.0/24"}) {
		t.Fatalf("unexpected pl-corp01: %+v", corpPL)
	}
	cfPL := snap.ManagedPrefixLists["pl-cf999"]
	if cfPL == nil || cfPL.TerraformAddress != "module.net.data.aws_ec2_managed_prefix_list.cloudfront" || !slices.Equal(cfPL.CIDRs, []string{"120.52.22.96/27", "130.176.0.0/16"}) {
		t.Fatalf("unexpected pl-cf999: %+v", cfPL)
	}
	s3PL := snap.ManagedPrefixLists["pl-s3999"]
	if s3PL == nil || s3PL.TerraformAddress != "module.net.data.aws_prefix_list.s3" || !slices.Equal(s3PL.CIDRs, []string{"52.216.0.0/15"}) {
		t.Fatalf("unexpected pl-s3999: %+v", s3PL)
	}
	if _, exists := bundle.AddressByCloudID["pl-cf999"]; exists {
		t.Errorf("data prefix list pl-cf999 must not be registered in AddressByCloudID")
	}

	// Load Balancers, Listeners, Rules, Target Groups.
	webARN := "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/web/111"
	appTGARN := "arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/app/111"
	canaryTGARN := "arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/canary/222"

	webLB := snap.LoadBalancers[webARN]
	if webLB == nil || webLB.Type != "application" || webLB.Scheme != "internet-facing" || webLB.VPCKey != "vpc-v2" || webLB.DNSName != "web-111.us-east-1.elb.amazonaws.com" {
		t.Fatalf("unexpected webLB: %+v", webLB)
	}
	if !slices.Equal(webLB.SubnetKeys, []string{"subnet-v2-pub"}) || !slices.Equal(webLB.SecurityGroupKeys, []string{"sg-v2-alb"}) {
		t.Errorf("unexpected webLB subnets/SGs: %v / %v", webLB.SubnetKeys, webLB.SecurityGroupKeys)
	}
	if len(webLB.Listeners) != 2 {
		t.Fatalf("len(webLB.Listeners) = %d, want 2", len(webLB.Listeners))
	}
	if webLB.Listeners[0].Port != 80 || webLB.Listeners[0].Protocol != "HTTP" || !slices.Equal(webLB.Listeners[0].DefaultTargetGroupKeys, []string{appTGARN}) || !slices.Equal(webLB.Listeners[0].RuleTargetGroupKeys, []string{canaryTGARN}) {
		t.Errorf("unexpected listener 0: %+v", webLB.Listeners[0])
	}
	if webLB.Listeners[1].Port != 443 || webLB.Listeners[1].Protocol != "HTTPS" || !slices.Equal(webLB.Listeners[1].DefaultTargetGroupKeys, []string{appTGARN, canaryTGARN}) || !slices.Equal(webLB.Listeners[1].RuleTargetGroupKeys, []string{appTGARN}) {
		t.Errorf("unexpected listener 1: %+v", webLB.Listeners[1])
	}

	intALB := snap.LoadBalancers["arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/internal/222"]
	if intALB == nil || intALB.Type != "application" || intALB.Scheme != "internal" || intALB.VPCKey != "vpc-v2" || !slices.Equal(intALB.SubnetKeys, []string{"subnet-v2-priv"}) {
		t.Errorf("unexpected intALB: %+v", intALB)
	}
	nlb := snap.LoadBalancers["arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/net/edge/333"]
	if nlb == nil || nlb.Type != "network" || nlb.Scheme != "internet-facing" || nlb.VPCKey != "vpc-v2" {
		t.Errorf("unexpected nlb: %+v", nlb)
	}

	appTG := snap.TargetGroups[appTGARN]
	if appTG == nil || appTG.TargetType != "instance" || appTG.Port != 8080 || appTG.Protocol != "HTTP" || !slices.Equal(appTG.Targets, []model.LBTarget{{ID: "i-app01", Port: 8443}}) {
		t.Fatalf("unexpected appTG: %+v", appTG)
	}
	canaryTG := snap.TargetGroups[canaryTGARN]
	if canaryTG == nil || canaryTG.TargetType != "ip" || !slices.Equal(canaryTG.Targets, []model.LBTarget{{ID: "10.5.2.50", Port: 0}}) {
		t.Fatalf("unexpected canaryTG: %+v", canaryTG)
	}

	// ECS & EKS.
	ecsAPI := snap.Workloads["arn:aws:ecs:us-east-1:123456789012:service/prod/api"]
	if ecsAPI == nil || ecsAPI.Kind != "ecs" || ecsAPI.ClusterName != "prod" || ecsAPI.VPCKey != "vpc-v2" || ecsAPI.AssociatePublicIP == nil || !*ecsAPI.AssociatePublicIP {
		t.Fatalf("unexpected ecsAPI: %+v", ecsAPI)
	}
	if !slices.Equal(ecsAPI.TargetGroupKeys, []string{appTGARN}) || !slices.Equal(ecsAPI.ContainerPorts, []int{8080}) {
		t.Errorf("unexpected ecsAPI TG/ports: %v / %v", ecsAPI.TargetGroupKeys, ecsAPI.ContainerPorts)
	}

	ecsWorker := snap.Workloads["arn:aws:ecs:us-east-1:123456789012:service/prod/worker"]
	if ecsWorker == nil || ecsWorker.VPCKey != "vpc-v2" || ecsWorker.AssociatePublicIP == nil || *ecsWorker.AssociatePublicIP {
		t.Fatalf("unexpected ecsWorker: %+v", ecsWorker)
	}

	eksProd := snap.Workloads["prod-eks"]
	if eksProd == nil || eksProd.Kind != "eks" || eksProd.Port != 6443 || eksProd.VPCKey != "vpc-v2" || !eksProd.EndpointPublicAccess {
		t.Fatalf("unexpected eksProd: %+v", eksProd)
	}
	if !slices.Equal(eksProd.SubnetKeys, []string{"subnet-v2-pub", "subnet-v2-priv"}) || !slices.Equal(eksProd.AttachedSGKeys, []string{"sg-v2-alb", "sg-eks-auto"}) || !slices.Equal(eksProd.PublicAccessCIDRs, []string{"203.0.113.0/24"}) {
		t.Errorf("unexpected eksProd details: subnets=%v sgs=%v cidrs=%v", eksProd.SubnetKeys, eksProd.AttachedSGKeys, eksProd.PublicAccessCIDRs)
	}

	eksPriv := snap.Workloads["priv-eks"]
	if eksPriv == nil || eksPriv.EndpointPublicAccess || eksPriv.VPCKey != "vpc-v2" {
		t.Fatalf("unexpected eksPriv: %+v", eksPriv)
	}

	// CloudID map checks.
	wantAddrByID := map[string]string{
		"acl-custom":       "aws_network_acl.custom",
		"acl-vpc-def":      "aws_network_acl.matched_default",
		"acl-def-explicit": "aws_default_network_acl.def",
		"pl-corp01":        "aws_ec2_managed_prefix_list.corp",
		webARN:             "aws_lb.web",
		"arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/internal/222": "aws_alb.internal",
		"arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/net/edge/333":     "aws_lb.nlb",
		appTGARN:    "aws_lb_target_group.app",
		canaryTGARN: "aws_alb_target_group.canary",
		"arn:aws:ecs:us-east-1:123456789012:service/prod/api":    "aws_ecs_service.api",
		"arn:aws:ecs:us-east-1:123456789012:service/prod/worker": "aws_ecs_service.worker",
		"prod-eks": "aws_eks_cluster.prod",
		"priv-eks": "aws_eks_cluster.priv",
	}
	for id, wantAddr := range wantAddrByID {
		if got := bundle.AddressByCloudID[id]; got != wantAddr {
			t.Errorf("AddressByCloudID[%q] = %q, want %q", id, got, wantAddr)
		}
		if got := bundle.CloudIDByAddress[wantAddr]; got != id {
			t.Errorf("CloudIDByAddress[%q] = %q, want %q", wantAddr, got, id)
		}
	}
}

func TestParseStateV4V020OrderIndependence(t *testing.T) {
	const stateJSON = `{
		"version": 4,
		"resources": [
			{
				"mode": "managed",
				"type": "aws_lb_listener_rule",
				"name": "rule_first",
				"instances": [
					{
						"attributes": {
							"listener_arn": "arn:aws:elasticloadbalancing:us-east-1:123456789012:listener/app/web/1/l1",
							"action": [{"type": "forward", "target_group_arn": "arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/app/1"}]
						}
					}
				]
			},
			{
				"mode": "managed",
				"type": "aws_lb_listener",
				"name": "listener_second",
				"instances": [
					{
						"attributes": {
							"arn": "arn:aws:elasticloadbalancing:us-east-1:123456789012:listener/app/web/1/l1",
							"load_balancer_arn": "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/web/1",
							"port": 443,
							"protocol": "HTTPS"
						}
					}
				]
			},
			{
				"mode": "managed",
				"type": "aws_lb_target_group_attachment",
				"name": "att_first",
				"instances": [
					{
						"attributes": {
							"target_group_arn": "arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/app/1",
							"target_id": "i-123"
						}
					}
				]
			},
			{
				"mode": "managed",
				"type": "aws_network_acl_rule",
				"name": "rule_first",
				"instances": [
					{
						"attributes": {
							"network_acl_id": "acl-1",
							"rule_number": 100,
							"protocol": "tcp",
							"from_port": 443,
							"to_port": 443,
							"cidr_block": "0.0.0.0/0",
							"rule_action": "allow"
						}
					}
				]
			},
			{
				"mode": "managed",
				"type": "aws_network_acl_association",
				"name": "assoc_first",
				"instances": [
					{
						"attributes": {
							"network_acl_id": "acl-1",
							"subnet_id": "subnet-1"
						}
					}
				]
			},
			{
				"mode": "managed",
				"type": "aws_ec2_managed_prefix_list_entry",
				"name": "entry_first",
				"instances": [
					{
						"attributes": {
							"prefix_list_id": "pl-1",
							"cidr": "10.0.0.0/8"
						}
					}
				]
			},
			{
				"mode": "managed",
				"type": "aws_eks_node_group",
				"name": "ng_first",
				"instances": [
					{
						"attributes": {
							"cluster_name": "eks-1",
							"subnet_ids": ["subnet-1"]
						}
					}
				]
			},
			{
				"mode": "managed",
				"type": "aws_lb",
				"name": "web_last",
				"instances": [
					{
						"attributes": {
							"arn": "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/web/1",
							"name": "web"
						}
					}
				]
			},
			{
				"mode": "managed",
				"type": "aws_lb_target_group",
				"name": "tg_last",
				"instances": [
					{
						"attributes": {
							"arn": "arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/app/1",
							"name": "app",
							"port": 80,
							"protocol": "HTTP"
						}
					}
				]
			},
			{
				"mode": "managed",
				"type": "aws_network_acl",
				"name": "nacl_last",
				"instances": [
					{
						"attributes": {
							"id": "acl-1",
							"vpc_id": "vpc-1"
						}
					}
				]
			},
			{
				"mode": "managed",
				"type": "aws_ec2_managed_prefix_list",
				"name": "pl_last",
				"instances": [
					{
						"attributes": {
							"id": "pl-1",
							"name": "corp",
							"address_family": "IPv4"
						}
					}
				]
			},
			{
				"mode": "managed",
				"type": "aws_eks_cluster",
				"name": "eks_last",
				"instances": [
					{
						"attributes": {
							"id": "eks-1",
							"name": "eks-1"
						}
					}
				]
			}
		]
	}`

	bundle, err := tfstate.Parse(strings.NewReader(stateJSON))
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	snap := bundle.Snapshot

	lb := snap.LoadBalancers["arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/web/1"]
	if lb == nil || len(lb.Listeners) != 1 || !slices.Equal(lb.Listeners[0].RuleTargetGroupKeys, []string{"arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/app/1"}) {
		t.Fatalf("listener rule failed out-of-order linking: %+v", lb)
	}
	tg := snap.TargetGroups["arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/app/1"]
	if tg == nil || !slices.Equal(tg.Targets, []model.LBTarget{{ID: "i-123", Port: 0}}) {
		t.Fatalf("target group attachment failed out-of-order linking: %+v", tg)
	}
	nacl := snap.NetworkACLs["acl-1"]
	if nacl == nil || len(nacl.IngressRules) != 1 || !slices.Equal(nacl.SubnetKeys, []string{"subnet-1"}) {
		t.Fatalf("NACL rule/assoc failed out-of-order linking: %+v", nacl)
	}
	pl := snap.ManagedPrefixLists["pl-1"]
	if pl == nil || !slices.Equal(pl.CIDRs, []string{"10.0.0.0/8"}) {
		t.Fatalf("prefix list entry failed out-of-order linking: %+v", pl)
	}
	eks := snap.Workloads["eks-1"]
	if eks == nil || !slices.Equal(eks.SubnetKeys, []string{"subnet-1"}) {
		t.Fatalf("EKS node group failed out-of-order linking: %+v", eks)
	}
}
