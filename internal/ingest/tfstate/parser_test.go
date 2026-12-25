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
