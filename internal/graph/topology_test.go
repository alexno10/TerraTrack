package graph_test

import (
	"testing"
	"time"

	"github.com/alexno10/TerraTrack/internal/graph"
	"github.com/alexno10/TerraTrack/internal/model"
)

func boolPtr(v bool) *bool { return &v }

func TestMainRouteTableFallback(t *testing.T) {
	snap := model.NewLayerSnapshot(model.LayerDeclared)
	snap.VPCs["tf:aws_vpc.main"] = &model.VPC{
		LogicalKey: "tf:aws_vpc.main",
		CloudID:    "vpc-1",
	}
	snap.Subnets["tf:aws_subnet.unassociated"] = &model.Subnet{
		LogicalKey: "tf:aws_subnet.unassociated",
		CloudID:    "subnet-main",
		VPCKey:     "tf:aws_vpc.main",
	}
	snap.Subnets["tf:aws_subnet.explicit"] = &model.Subnet{
		LogicalKey: "tf:aws_subnet.explicit",
		CloudID:    "subnet-explicit",
		VPCKey:     "vpc-1",
	}
	snap.InternetGateways["tf:aws_internet_gateway.igw"] = &model.InternetGateway{
		LogicalKey: "tf:aws_internet_gateway.igw",
		CloudID:    "igw-1",
		VPCKey:     "vpc-1",
	}
	snap.RouteTables["rtb-main"] = &model.RouteTable{
		LogicalKey: "rtb-main",
		CloudID:    "rtb-main",
		VPCKey:     "vpc-1",
		IsMain:     true,
		Routes: []model.Route{
			{DestinationCIDR: "0.0.0.0/0", GatewayID: "igw-1", State: "active"},
		},
	}
	snap.RouteTables["rtb-priv"] = &model.RouteTable{
		LogicalKey: "rtb-priv",
		CloudID:    "rtb-priv",
		VPCKey:     "vpc-1",
		IsMain:     false,
		SubnetKeys: []string{"subnet-explicit"},
		Routes: []model.Route{
			{DestinationCIDR: "10.0.0.0/16", GatewayID: "local", State: "active"},
		},
	}

	topo := graph.NewTopology(snap)

	rt, viaMain := topo.EffectiveRouteTable("tf:aws_subnet.unassociated")
	if rt == nil || rt.LogicalKey != "rtb-main" || !viaMain {
		t.Fatalf("EffectiveRouteTable(unassociated) = (%v, %v), want (rtb-main, true)", rt, viaMain)
	}

	ev := topo.IsPublicSubnet("subnet-main")
	if !ev.IsPublic || !ev.ViaMainRouteTable || ev.RouteTableKey != "rtb-main" || ev.GatewayID != "igw-1" || ev.DestinationCIDR != "0.0.0.0/0" {
		t.Fatalf("IsPublicSubnet(subnet-main) = %+v, want IsPublic=true ViaMainRouteTable=true RouteTableKey=rtb-main GatewayID=igw-1 DestinationCIDR=0.0.0.0/0", ev)
	}

	explicitEv := topo.IsPublicSubnet("tf:aws_subnet.explicit")
	if explicitEv.IsPublic || explicitEv.ViaMainRouteTable || explicitEv.RouteTableKey != "rtb-priv" {
		t.Fatalf("IsPublicSubnet(explicit) = %+v, want IsPublic=false ViaMainRouteTable=false RouteTableKey=rtb-priv", explicitEv)
	}
}

func TestBlackholeAndEgressOnlyIGWNotPublic(t *testing.T) {
	snap := model.NewLayerSnapshot(model.LayerLive)
	snap.VPCs["vpc-1"] = &model.VPC{LogicalKey: "vpc-1", CloudID: "vpc-1"}
	snap.InternetGateways["igw-1"] = &model.InternetGateway{LogicalKey: "igw-1", CloudID: "igw-1", VPCKey: "vpc-1"}
	snap.InternetGateways["tf:aws_internet_gateway.planned"] = &model.InternetGateway{
		LogicalKey: "tf:aws_internet_gateway.planned",
		VPCKey:     "vpc-1",
	}
	snap.InternetGateways["eigw-1"] = &model.InternetGateway{
		LogicalKey:   "eigw-1",
		CloudID:      "eigw-1",
		VPCKey:       "vpc-1",
		IsEgressOnly: true,
	}
	snap.InternetGateways["tf:aws_egress_only_igw.planned"] = &model.InternetGateway{
		LogicalKey:   "tf:aws_egress_only_igw.planned",
		VPCKey:       "vpc-1",
		IsEgressOnly: true,
	}
	snap.InternetGateways["igw-flagged-egress"] = &model.InternetGateway{
		LogicalKey:   "igw-flagged-egress",
		CloudID:      "igw-flagged-egress",
		VPCKey:       "vpc-1",
		IsEgressOnly: true,
	}

	cases := []struct {
		name     string
		route    model.Route
		wantPub  bool
		wantDest string
		wantGW   string
	}{
		{
			name:    "blackhole ipv4 igw",
			route:   model.Route{DestinationCIDR: "0.0.0.0/0", GatewayID: "igw-1", State: "blackhole"},
			wantPub: false,
		},
		{
			name:    "egress only ipv6 eigw prefix",
			route:   model.Route{DestinationCIDR: "::/0", GatewayID: "eigw-1", State: "active"},
			wantPub: false,
		},
		{
			name:    "egress only logical key",
			route:   model.Route{DestinationCIDR: "::/0", GatewayID: "tf:aws_egress_only_igw.planned", State: ""},
			wantPub: false,
		},
		{
			name:    "igw marked IsEgressOnly",
			route:   model.Route{DestinationCIDR: "0.0.0.0/0", GatewayID: "igw-flagged-egress", State: "active"},
			wantPub: false,
		},
		{
			name:    "nat gateway not public",
			route:   model.Route{DestinationCIDR: "0.0.0.0/0", GatewayID: "nat-1", State: "active"},
			wantPub: false,
		},
		{
			name:     "active ipv6 igw",
			route:    model.Route{DestinationCIDR: "::/0", GatewayID: "igw-1", State: "active"},
			wantPub:  true,
			wantDest: "::/0",
			wantGW:   "igw-1",
		},
		{
			name:     "empty state planned logical igw",
			route:    model.Route{DestinationCIDR: "0.0.0.0/0", GatewayID: "tf:aws_internet_gateway.planned", State: ""},
			wantPub:  true,
			wantDest: "0.0.0.0/0",
			wantGW:   "tf:aws_internet_gateway.planned",
		},
	}

	for _, tc := range cases {
		subKey := "subnet-" + tc.name
		rtKey := "rtb-" + tc.name
		snap.Subnets[subKey] = &model.Subnet{LogicalKey: subKey, CloudID: subKey, VPCKey: "vpc-1"}
		snap.RouteTables[rtKey] = &model.RouteTable{
			LogicalKey: rtKey,
			CloudID:    rtKey,
			VPCKey:     "vpc-1",
			SubnetKeys: []string{subKey},
			Routes:     []model.Route{tc.route},
		}
	}

	topo := graph.NewTopology(snap)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ev := topo.IsPublicSubnet("subnet-" + tc.name)
			if ev.IsPublic != tc.wantPub {
				t.Fatalf("IsPublic = %v, want %v (evidence: %+v)", ev.IsPublic, tc.wantPub, ev)
			}
			if tc.wantPub {
				if ev.DestinationCIDR != tc.wantDest || ev.GatewayID != tc.wantGW {
					t.Fatalf("evidence = %+v, want dest=%q gw=%q", ev, tc.wantDest, tc.wantGW)
				}
			}
		})
	}
}

func TestEC2IndirectPublicAddressing(t *testing.T) {
	snap := model.NewLayerSnapshot(model.LayerDeclared)
	snap.VPCs["vpc-1"] = &model.VPC{LogicalKey: "vpc-1", CloudID: "vpc-1"}
	snap.InternetGateways["igw-1"] = &model.InternetGateway{LogicalKey: "igw-1", CloudID: "igw-1", VPCKey: "vpc-1"}
	snap.InternetGateways["eigw-1"] = &model.InternetGateway{LogicalKey: "eigw-1", CloudID: "eigw-1", VPCKey: "vpc-1", IsEgressOnly: true}
	snap.Subnets["sub-pub-autolaunch"] = &model.Subnet{
		LogicalKey:          "sub-pub-autolaunch",
		CloudID:             "subnet-pub-1",
		VPCKey:              "vpc-1",
		MapPublicIPOnLaunch: true,
	}
	snap.Subnets["sub-pub-noauto"] = &model.Subnet{
		LogicalKey: "sub-pub-noauto",
		CloudID:    "subnet-pub-2",
		VPCKey:     "vpc-1",
	}
	snap.Subnets["sub-dual-eigw"] = &model.Subnet{
		LogicalKey: "sub-dual-eigw",
		CloudID:    "subnet-dual-eigw",
		VPCKey:     "vpc-1",
	}
	snap.Subnets["sub-ipv6-igw"] = &model.Subnet{
		LogicalKey: "sub-ipv6-igw",
		CloudID:    "subnet-ipv6-igw",
		VPCKey:     "vpc-1",
	}
	snap.RouteTables["rtb-pub"] = &model.RouteTable{
		LogicalKey: "rtb-pub",
		VPCKey:     "vpc-1",
		SubnetKeys: []string{"sub-pub-autolaunch", "sub-pub-noauto"},
		Routes:     []model.Route{{DestinationCIDR: "0.0.0.0/0", GatewayID: "igw-1", State: "active"}},
	}
	snap.RouteTables["rtb-dual-eigw"] = &model.RouteTable{
		LogicalKey: "rtb-dual-eigw",
		VPCKey:     "vpc-1",
		SubnetKeys: []string{"sub-dual-eigw"},
		Routes: []model.Route{
			{DestinationCIDR: "0.0.0.0/0", GatewayID: "igw-1", State: "active"},
			{DestinationCIDR: "::/0", GatewayID: "eigw-1", State: "active"},
		},
	}
	snap.RouteTables["rtb-ipv6-igw"] = &model.RouteTable{
		LogicalKey: "rtb-ipv6-igw",
		VPCKey:     "vpc-1",
		SubnetKeys: []string{"sub-ipv6-igw"},
		Routes:     []model.Route{{DestinationCIDR: "::/0", GatewayID: "igw-1", State: "active"}},
	}
	snap.EIPs["eip-1"] = &model.EIP{
		LogicalKey:  "eip-1",
		CloudID:     "eipalloc-1",
		PublicIP:    "198.51.100.10",
		InstanceKey: "tf:aws_instance.eip_host",
	}
	snap.EIPs["eip-eni"] = &model.EIP{
		LogicalKey: "eip-eni",
		CloudID:    "eipalloc-2",
		PublicIP:   "198.51.100.11",
		ENIKey:     "eni-eip-1",
	}

	topo := graph.NewTopology(snap)

	t.Run("nil associate_public_ip inherits map_public_ip_on_launch", func(t *testing.T) {
		exp := topo.ResolveWorkloadExposure(model.Workload{
			LogicalKey:        "tf:aws_instance.auto",
			Kind:              "ec2",
			VPCKey:            "vpc-1",
			SubnetKeys:        []string{"sub-pub-autolaunch"},
			AssociatePublicIP: nil,
			OriginLayer:       model.LayerDeclared,
		})
		if !exp.HasPublicAddressing || !exp.HasPublicSubnet || !exp.EffectivePublic {
			t.Fatalf("exposure = %+v, want HasPublicAddressing=true HasPublicSubnet=true EffectivePublic=true", exp)
		}
		if !containsString(exp.PublicAddressingReasons, "map_public_ip_on_launch") {
			t.Fatalf("reasons = %v, want map_public_ip_on_launch", exp.PublicAddressingReasons)
		}
	})

	t.Run("explicit false overridden by eip association on instance", func(t *testing.T) {
		exp := topo.ResolveWorkloadExposure(model.Workload{
			LogicalKey:        "tf:aws_instance.eip_host",
			Kind:              "ec2",
			VPCKey:            "vpc-1",
			SubnetKeys:        []string{"sub-pub-noauto"},
			AssociatePublicIP: boolPtr(false),
			OriginLayer:       model.LayerDeclared,
		})
		if !exp.HasPublicAddressing || !exp.EffectivePublic {
			t.Fatalf("exposure = %+v, want HasPublicAddressing=true EffectivePublic=true", exp)
		}
		if !containsString(exp.PublicAddressingReasons, "eip_association") {
			t.Fatalf("reasons = %v, want eip_association", exp.PublicAddressingReasons)
		}
	})

	t.Run("explicit false overridden by eip association on ENI", func(t *testing.T) {
		exp := topo.ResolveWorkloadExposure(model.Workload{
			LogicalKey:        "tf:aws_instance.eni_eip_host",
			Kind:              "ec2",
			VPCKey:            "vpc-1",
			SubnetKeys:        []string{"sub-pub-noauto"},
			ResolvedENIs:      []model.ENI{{ID: "eni-eip-1", SubnetID: "subnet-pub-2"}},
			AssociatePublicIP: boolPtr(false),
			OriginLayer:       model.LayerLive,
		})
		if !exp.HasPublicAddressing || !exp.EffectivePublic {
			t.Fatalf("exposure = %+v, want HasPublicAddressing=true EffectivePublic=true", exp)
		}
		if !containsString(exp.PublicAddressingReasons, "eip_association") {
			t.Fatalf("reasons = %v, want eip_association", exp.PublicAddressingReasons)
		}
	})

	t.Run("explicit false without eip is not publicly addressed", func(t *testing.T) {
		exp := topo.ResolveWorkloadExposure(model.Workload{
			LogicalKey:        "tf:aws_instance.private_ip",
			Kind:              "ec2",
			VPCKey:            "vpc-1",
			SubnetKeys:        []string{"sub-pub-autolaunch"},
			AssociatePublicIP: boolPtr(false),
			OriginLayer:       model.LayerDeclared,
		})
		if exp.HasPublicAddressing || exp.EffectivePublic {
			t.Fatalf("exposure = %+v, want HasPublicAddressing=false EffectivePublic=false", exp)
		}
	})

	t.Run("explicit public IP and live ENI public IP", func(t *testing.T) {
		exp := topo.ResolveWorkloadExposure(model.Workload{
			LogicalKey:   "i-live",
			Kind:         "ec2",
			VPCKey:       "vpc-1",
			SubnetKeys:   []string{"subnet-pub-2"},
			ResolvedENIs: []model.ENI{{ID: "eni-1", SubnetID: "subnet-pub-2", PublicIP: "203.0.113.5"}},
			OriginLayer:  model.LayerLive,
		})
		if !exp.HasPublicAddressing || !exp.EffectivePublic {
			t.Fatalf("exposure = %+v, want HasPublicAddressing=true EffectivePublic=true", exp)
		}
	})

	t.Run("live ENI without public IP does not inherit map_public_ip_on_launch", func(t *testing.T) {
		exp := topo.ResolveWorkloadExposure(model.Workload{
			LogicalKey:   "i-live-priv",
			Kind:         "ec2",
			VPCKey:       "vpc-1",
			ResolvedENIs: []model.ENI{{ID: "eni-2", SubnetID: "subnet-pub-1"}},
			OriginLayer:  model.LayerLive,
		})
		if exp.HasPublicAddressing || exp.EffectivePublic {
			t.Fatalf("exposure = %+v, want HasPublicAddressing=false EffectivePublic=false", exp)
		}
	})

	t.Run("public IPv6 in IPv6 IGW subnet is effective public", func(t *testing.T) {
		exp := topo.ResolveWorkloadExposure(model.Workload{
			LogicalKey:    "tf:aws_instance.v6",
			Kind:          "ec2",
			VPCKey:        "vpc-1",
			SubnetKeys:    []string{"sub-ipv6-igw"},
			IPv6Addresses: []string{"2600:1f18::10"},
			OriginLayer:   model.LayerDeclared,
		})
		if !exp.HasPublicAddressing || !exp.HasPublicSubnet || !exp.EffectivePublic {
			t.Fatalf("exposure = %+v, want EffectivePublic=true", exp)
		}
	})

	t.Run("public IPv6 with only EIGW route is not public addressing", func(t *testing.T) {
		exp := topo.ResolveWorkloadExposure(model.Workload{
			LogicalKey:    "tf:aws_instance.v6_eigw",
			Kind:          "ec2",
			VPCKey:        "vpc-1",
			SubnetKeys:    []string{"sub-dual-eigw"},
			IPv6Addresses: []string{"2600:1f18::20"},
			OriginLayer:   model.LayerDeclared,
		})
		if exp.HasPublicAddressing || exp.EffectivePublic {
			t.Fatalf("exposure = %+v, want HasPublicAddressing=false EffectivePublic=false", exp)
		}
	})
}

func TestRDSMultiSubnetExposure(t *testing.T) {
	snap := model.NewLayerSnapshot(model.LayerDeclared)
	snap.VPCs["vpc-1"] = &model.VPC{LogicalKey: "vpc-1", CloudID: "vpc-1"}
	snap.InternetGateways["igw-1"] = &model.InternetGateway{LogicalKey: "igw-1", CloudID: "igw-1", VPCKey: "vpc-1"}
	snap.Subnets["sub-pub"] = &model.Subnet{LogicalKey: "sub-pub", CloudID: "subnet-pub", VPCKey: "vpc-1"}
	snap.Subnets["sub-priv-a"] = &model.Subnet{LogicalKey: "sub-priv-a", CloudID: "subnet-priv-a", VPCKey: "vpc-1"}
	snap.Subnets["sub-priv-b"] = &model.Subnet{LogicalKey: "sub-priv-b", CloudID: "subnet-priv-b", VPCKey: "vpc-1"}
	snap.RouteTables["rtb-pub"] = &model.RouteTable{
		LogicalKey: "rtb-pub",
		VPCKey:     "vpc-1",
		SubnetKeys: []string{"sub-pub"},
		Routes:     []model.Route{{DestinationCIDR: "0.0.0.0/0", GatewayID: "igw-1", State: "active"}},
	}
	snap.RouteTables["rtb-priv"] = &model.RouteTable{
		LogicalKey: "rtb-priv",
		VPCKey:     "vpc-1",
		IsMain:     true,
		Routes:     []model.Route{{DestinationCIDR: "10.0.0.0/16", GatewayID: "local", State: "active"}},
	}
	snap.DBSubnetGroups["tf:aws_db_subnet_group.mixed"] = &model.DBSubnetGroup{
		LogicalKey: "tf:aws_db_subnet_group.mixed",
		Name:       "mixed-group",
		VPCKey:     "vpc-1",
		SubnetKeys: []string{"sub-pub", "sub-priv-a"},
	}
	snap.DBSubnetGroups["tf:aws_db_subnet_group.private"] = &model.DBSubnetGroup{
		LogicalKey: "tf:aws_db_subnet_group.private",
		Name:       "private-group",
		VPCKey:     "vpc-1",
		SubnetKeys: []string{"sub-priv-a", "sub-priv-b"},
	}

	topo := graph.NewTopology(snap)

	t.Run("mixed subnet group is effectively public when publicly_accessible", func(t *testing.T) {
		exp := topo.ResolveWorkloadExposure(model.Workload{
			LogicalKey:         "tf:aws_db_instance.mixed",
			Kind:               "rds",
			VPCKey:             "vpc-1",
			DBSubnetGroupName:  "mixed-group",
			PubliclyAccessible: true,
			OriginLayer:        model.LayerDeclared,
		})
		if !exp.HasPublicSubnet || !exp.HasPublicAddressing || !exp.EffectivePublic {
			t.Fatalf("exposure = %+v, want EffectivePublic=true", exp)
		}
		if len(exp.PublicSubnetKeys) != 1 || exp.PublicSubnetKeys[0] != "sub-pub" {
			t.Fatalf("PublicSubnetKeys = %v, want [sub-pub]", exp.PublicSubnetKeys)
		}
	})

	t.Run("all private subnet group is not effectively public", func(t *testing.T) {
		exp := topo.ResolveWorkloadExposure(model.Workload{
			LogicalKey:         "tf:aws_db_instance.private",
			Kind:               "rds",
			VPCKey:             "vpc-1",
			DBSubnetGroupName:  "private-group",
			PubliclyAccessible: true,
			OriginLayer:        model.LayerDeclared,
		})
		if exp.HasPublicSubnet || !exp.HasPublicAddressing || exp.EffectivePublic {
			t.Fatalf("exposure = %+v, want HasPublicSubnet=false HasPublicAddressing=true EffectivePublic=false", exp)
		}
	})

	t.Run("live exact ENI match overrides mixed subnet group", func(t *testing.T) {
		exp := topo.ResolveWorkloadExposure(model.Workload{
			LogicalKey:         "rds-orders",
			CloudID:            "rds-orders",
			Kind:               "rds",
			VPCKey:             "vpc-1",
			DBSubnetGroupName:  "mixed-group",
			SubnetKeys:         []string{"sub-pub", "sub-priv-a"},
			ResolvedENIs:       []model.ENI{{ID: "eni-rds-1", SubnetID: "subnet-priv-a"}},
			ENIMatchConfidence: "exact",
			PubliclyAccessible: true,
			OriginLayer:        model.LayerLive,
		})
		if exp.HasPublicSubnet || exp.EffectivePublic {
			t.Fatalf("exposure = %+v, want HasPublicSubnet=false EffectivePublic=false", exp)
		}
	})

	t.Run("live exact ENI in public subnet exposes RDS", func(t *testing.T) {
		exp := topo.ResolveWorkloadExposure(model.Workload{
			LogicalKey:         "rds-public",
			CloudID:            "rds-public",
			Kind:               "rds",
			VPCKey:             "vpc-1",
			DBSubnetGroupName:  "mixed-group",
			ResolvedENIs:       []model.ENI{{ID: "eni-rds-pub", SubnetID: "subnet-pub"}},
			ENIMatchConfidence: "exact",
			PubliclyAccessible: true,
			OriginLayer:        model.LayerLive,
		})
		if !exp.HasPublicSubnet || !exp.EffectivePublic {
			t.Fatalf("exposure = %+v, want HasPublicSubnet=true EffectivePublic=true", exp)
		}
	})
}

func TestFlowLogCoverageHierarchyAndAge(t *testing.T) {
	snap := model.NewLayerSnapshot(model.LayerLive)
	snap.VPCs["tf:aws_vpc.main"] = &model.VPC{LogicalKey: "tf:aws_vpc.main", CloudID: "vpc-1"}
	snap.Subnets["tf:aws_subnet.app"] = &model.Subnet{LogicalKey: "tf:aws_subnet.app", CloudID: "subnet-1", VPCKey: "tf:aws_vpc.main"}
	topo := graph.NewTopology(snap)

	windowStart := time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC)
	minWindow := 7 * 24 * time.Hour
	oldTime := windowStart.Add(-48 * time.Hour)
	newTime := windowStart.Add(24 * time.Hour)

	w := model.Workload{
		LogicalKey:   "tf:aws_instance.app",
		CloudID:      "i-1",
		Kind:         "ec2",
		VPCKey:       "tf:aws_vpc.main",
		SubnetKeys:   []string{"tf:aws_subnet.app"},
		ResolvedENIs: []model.ENI{{ID: "eni-1", SubnetID: "subnet-1"}},
	}

	t.Run("ENI level preferred over subnet and VPC", func(t *testing.T) {
		covs := []model.FlowLogCoverage{
			{ResourceID: "vpc-1", ResourceType: "vpc", Active: true, TrafficType: "ALL", CreatedAt: &oldTime},
			{ResourceID: "subnet-1", ResourceType: "subnet", Active: true, TrafficType: "ACCEPT", CreatedAt: &oldTime},
			{ResourceID: "eni-1", ResourceType: "eni", Active: true, TrafficType: "ACCEPT", CreatedAt: &oldTime, HasFlowDirection: true, HasTCPFlags: true},
		}
		res := topo.EvaluateFlowCoverage(w, covs, minWindow, windowStart)
		if !res.Covered || !res.MeetsMinWindow || res.MatchedResourceType != "eni" || res.MatchedResourceID != "eni-1" || !res.HasFlowDirection || !res.HasTCPFlags {
			t.Fatalf("coverage = %+v, want ENI eni-1 covered meeting min window with v5 flags", res)
		}
	})

	t.Run("subnet level matches via cloud ID when workload uses logical key", func(t *testing.T) {
		covs := []model.FlowLogCoverage{
			{ResourceID: "vpc-1", ResourceType: "vpc", Active: true, TrafficType: "ALL", CreatedAt: &oldTime},
			{ResourceID: "subnet-1", ResourceType: "subnet", Active: true, TrafficType: "ACCEPT", CreatedAt: &oldTime},
		}
		res := topo.EvaluateFlowCoverage(w, covs, minWindow, windowStart)
		if !res.Covered || !res.MeetsMinWindow || res.MatchedResourceType != "subnet" || res.MatchedResourceID != "subnet-1" {
			t.Fatalf("coverage = %+v, want subnet subnet-1 covered meeting min window", res)
		}
	})

	t.Run("VPC level satisfies coverage when ENI and subnet absent", func(t *testing.T) {
		covs := []model.FlowLogCoverage{
			{ResourceID: "vpc-1", ResourceType: "vpc", Active: true, TrafficType: "ALL", CreatedAt: &oldTime},
		}
		res := topo.EvaluateFlowCoverage(w, covs, minWindow, windowStart)
		if !res.Covered || !res.MeetsMinWindow || res.MatchedResourceType != "vpc" || res.MatchedResourceID != "vpc-1" {
			t.Fatalf("coverage = %+v, want vpc vpc-1 covered meeting min window", res)
		}
	})

	t.Run("REJECT only flow log is not covered", func(t *testing.T) {
		covs := []model.FlowLogCoverage{
			{ResourceID: "vpc-1", ResourceType: "vpc", Active: true, TrafficType: "REJECT", CreatedAt: &oldTime},
		}
		res := topo.EvaluateFlowCoverage(w, covs, minWindow, windowStart)
		if res.Covered || res.Reason == "" {
			t.Fatalf("coverage = %+v, want Covered=false with non-empty Reason", res)
		}
	})

	t.Run("inactive flow log is not covered", func(t *testing.T) {
		covs := []model.FlowLogCoverage{
			{ResourceID: "eni-1", ResourceType: "eni", Active: false, TrafficType: "ALL", CreatedAt: &oldTime},
		}
		res := topo.EvaluateFlowCoverage(w, covs, minWindow, windowStart)
		if res.Covered || res.Reason == "" {
			t.Fatalf("coverage = %+v, want Covered=false with non-empty Reason", res)
		}
	})

	t.Run("flow log newer than windowStart gives Covered true MeetsMinWindow false", func(t *testing.T) {
		covs := []model.FlowLogCoverage{
			{ResourceID: "vpc-1", ResourceType: "vpc", Active: true, TrafficType: "ALL", CreatedAt: &newTime},
		}
		res := topo.EvaluateFlowCoverage(w, covs, minWindow, windowStart)
		if !res.Covered || res.MeetsMinWindow || res.MatchedResourceID != "vpc-1" {
			t.Fatalf("coverage = %+v, want Covered=true MeetsMinWindow=false MatchedResourceID=vpc-1", res)
		}
	})

	t.Run("older subnet coverage meeting minWindow beats newer ENI coverage", func(t *testing.T) {
		covs := []model.FlowLogCoverage{
			{ResourceID: "eni-1", ResourceType: "eni", Active: true, TrafficType: "ALL", CreatedAt: &newTime},
			{ResourceID: "subnet-1", ResourceType: "subnet", Active: true, TrafficType: "ALL", CreatedAt: &oldTime},
		}
		res := topo.EvaluateFlowCoverage(w, covs, minWindow, windowStart)
		if !res.Covered || !res.MeetsMinWindow || res.MatchedResourceType != "subnet" || res.MatchedResourceID != "subnet-1" {
			t.Fatalf("coverage = %+v, want subnet-1 (meets min window) preferred over newer eni-1", res)
		}
	})

	t.Run("workload without network identifiers returns not covered with reason", func(t *testing.T) {
		res := topo.EvaluateFlowCoverage(model.Workload{Kind: "ec2"}, []model.FlowLogCoverage{
			{ResourceID: "vpc-1", ResourceType: "vpc", Active: true, TrafficType: "ALL"},
		}, minWindow, windowStart)
		if res.Covered || res.Reason == "" {
			t.Fatalf("coverage = %+v, want Covered=false with non-empty Reason", res)
		}
	})
}

func TestNilSnapshotAndEmptySubnetSafe(t *testing.T) {
	topo := graph.NewTopology(nil)
	if rt, viaMain := topo.EffectiveRouteTable("subnet-missing"); rt != nil || viaMain {
		t.Fatalf("EffectiveRouteTable on nil snapshot = (%v, %v), want (nil, false)", rt, viaMain)
	}
	if ev := topo.IsPublicSubnet(""); ev.IsPublic {
		t.Fatalf("IsPublicSubnet empty = %+v, want IsPublic=false", ev)
	}
	exp := topo.ResolveWorkloadExposure(model.Workload{Kind: "ec2"})
	if exp.HasPublicSubnet || exp.HasPublicAddressing || exp.EffectivePublic {
		t.Fatalf("ResolveWorkloadExposure empty = %+v, want all false", exp)
	}
}

func TestCrossSubnetAndCrossENICorrelation(t *testing.T) {
	snap := model.NewLayerSnapshot(model.LayerDeclared)
	snap.VPCs["vpc-1"] = &model.VPC{LogicalKey: "vpc-1", CloudID: "vpc-1"}
	snap.InternetGateways["igw-1"] = &model.InternetGateway{LogicalKey: "igw-1", CloudID: "igw-1", VPCKey: "vpc-1"}

	snap.Subnets["sub-v6-pub"] = &model.Subnet{LogicalKey: "sub-v6-pub", CloudID: "subnet-v6-pub", VPCKey: "vpc-1"}
	snap.Subnets["sub-v4-pub"] = &model.Subnet{LogicalKey: "sub-v4-pub", CloudID: "subnet-v4-pub", VPCKey: "vpc-1"}
	snap.Subnets["sub-priv"] = &model.Subnet{LogicalKey: "sub-priv", CloudID: "subnet-priv", VPCKey: "vpc-1"}
	snap.Subnets["sub-priv-auto"] = &model.Subnet{
		LogicalKey:          "sub-priv-auto",
		CloudID:             "subnet-priv-auto",
		VPCKey:              "vpc-1",
		MapPublicIPOnLaunch: true,
	}
	snap.Subnets["sub-v6-pub-auto"] = &model.Subnet{
		LogicalKey:          "sub-v6-pub-auto",
		CloudID:             "subnet-v6-pub-auto",
		VPCKey:              "vpc-1",
		MapPublicIPOnLaunch: true,
	}
	snap.Subnets["sub-priv-v6auto"] = &model.Subnet{
		LogicalKey:           "sub-priv-v6auto",
		CloudID:              "subnet-priv-v6auto",
		VPCKey:               "vpc-1",
		AssignIPv6OnCreation: true,
	}

	snap.RouteTables["rtb-v6-pub"] = &model.RouteTable{
		LogicalKey: "rtb-v6-pub",
		VPCKey:     "vpc-1",
		SubnetKeys: []string{"sub-v6-pub", "sub-v6-pub-auto"},
		Routes:     []model.Route{{DestinationCIDR: "::/0", GatewayID: "igw-1", State: "active"}},
	}
	snap.RouteTables["rtb-v4-pub"] = &model.RouteTable{
		LogicalKey: "rtb-v4-pub",
		VPCKey:     "vpc-1",
		SubnetKeys: []string{"sub-v4-pub"},
		Routes:     []model.Route{{DestinationCIDR: "0.0.0.0/0", GatewayID: "igw-1", State: "active"}},
	}
	snap.RouteTables["rtb-priv"] = &model.RouteTable{
		LogicalKey: "rtb-priv",
		VPCKey:     "vpc-1",
		IsMain:     true,
		Routes:     []model.Route{{DestinationCIDR: "10.0.0.0/16", GatewayID: "local", State: "active"}},
	}
	snap.EIPs["eip-priv-eni"] = &model.EIP{
		LogicalKey: "eip-priv-eni",
		CloudID:    "eipalloc-priv",
		PublicIP:   "198.51.100.55",
		ENIKey:     "eni-priv-eip",
	}

	topo := graph.NewTopology(snap)

	t.Run("ENI ipv6 in private subnet does not pair with other ENI ipv6 IGW subnet", func(t *testing.T) {
		exp := topo.ResolveWorkloadExposure(model.Workload{
			LogicalKey: "i-multi-v6",
			Kind:       "ec2",
			VPCKey:     "vpc-1",
			ResolvedENIs: []model.ENI{
				{ID: "eni-pub", SubnetID: "subnet-v6-pub"},
				{ID: "eni-priv", SubnetID: "subnet-priv", IPv6Addresses: []string{"2600:1f18::99"}},
			},
			OriginLayer: model.LayerLive,
		})
		if !exp.HasPublicSubnet {
			t.Fatalf("HasPublicSubnet = false, want true")
		}
		if exp.HasPublicAddressing || exp.EffectivePublic {
			t.Fatalf("exposure = %+v, want HasPublicAddressing=false EffectivePublic=false", exp)
		}
	})

	t.Run("workload-level ipv6 falls back to union of candidate subnets", func(t *testing.T) {
		exp := topo.ResolveWorkloadExposure(model.Workload{
			LogicalKey:    "tf:aws_instance.wl_v6",
			Kind:          "ec2",
			VPCKey:        "vpc-1",
			SubnetKeys:    []string{"sub-priv", "sub-v6-pub"},
			IPv6Addresses: []string{"2600:1f18::100"},
			OriginLayer:   model.LayerDeclared,
		})
		if !exp.HasPublicSubnet || !exp.HasPublicAddressing || !exp.EffectivePublic {
			t.Fatalf("exposure = %+v, want EffectivePublic=true", exp)
		}
	})

	t.Run("private subnet map_public_ip_on_launch does not pair with separate public subnet", func(t *testing.T) {
		exp := topo.ResolveWorkloadExposure(model.Workload{
			LogicalKey:        "tf:aws_instance.mixed_auto",
			Kind:              "ec2",
			VPCKey:            "vpc-1",
			SubnetKeys:        []string{"sub-priv-auto", "sub-v4-pub"},
			AssociatePublicIP: nil,
			OriginLayer:       model.LayerDeclared,
		})
		if !exp.HasPublicSubnet {
			t.Fatalf("HasPublicSubnet = false, want true")
		}
		if exp.EffectivePublic {
			t.Fatalf("exposure = %+v, want EffectivePublic=false", exp)
		}
	})

	t.Run("ipv4 addressing on ipv6-only IGW subnet is not effective public", func(t *testing.T) {
		exp := topo.ResolveWorkloadExposure(model.Workload{
			LogicalKey:        "tf:aws_instance.v4_on_v6_only",
			Kind:              "ec2",
			VPCKey:            "vpc-1",
			SubnetKeys:        []string{"sub-v6-pub-auto"},
			PublicIP:          "203.0.113.20",
			AssociatePublicIP: boolPtr(true),
			OriginLayer:       model.LayerDeclared,
		})
		if !exp.HasPublicSubnet {
			t.Fatalf("HasPublicSubnet = false, want true")
		}
		if exp.EffectivePublic {
			t.Fatalf("exposure = %+v, want EffectivePublic=false", exp)
		}
	})

	t.Run("ipv6 address on ipv4-only IGW subnet is not effective public", func(t *testing.T) {
		exp := topo.ResolveWorkloadExposure(model.Workload{
			LogicalKey:    "tf:aws_instance.v6_on_v4_only",
			Kind:          "ec2",
			VPCKey:        "vpc-1",
			SubnetKeys:    []string{"sub-v4-pub"},
			IPv6Addresses: []string{"2600:1f18::101"},
			OriginLayer:   model.LayerDeclared,
		})
		if !exp.HasPublicSubnet {
			t.Fatalf("HasPublicSubnet = false, want true")
		}
		if exp.HasPublicAddressing || exp.EffectivePublic {
			t.Fatalf("exposure = %+v, want HasPublicAddressing=false EffectivePublic=false", exp)
		}
	})

	t.Run("private subnet assign_ipv6_on_creation does not pair with separate ipv6 IGW subnet", func(t *testing.T) {
		exp := topo.ResolveWorkloadExposure(model.Workload{
			LogicalKey:  "tf:aws_instance.mixed_v6auto",
			Kind:        "ec2",
			VPCKey:      "vpc-1",
			SubnetKeys:  []string{"sub-priv-v6auto", "sub-v6-pub"},
			OriginLayer: model.LayerDeclared,
		})
		if !exp.HasPublicSubnet {
			t.Fatalf("HasPublicSubnet = false, want true")
		}
		if exp.HasPublicAddressing || exp.EffectivePublic {
			t.Fatalf("exposure = %+v, want HasPublicAddressing=false EffectivePublic=false", exp)
		}
	})

	t.Run("ENI public IP and ENI EIP in private subnet do not pair with other public ENI", func(t *testing.T) {
		exp := topo.ResolveWorkloadExposure(model.Workload{
			LogicalKey: "i-multi-v4",
			Kind:       "ec2",
			VPCKey:     "vpc-1",
			ResolvedENIs: []model.ENI{
				{ID: "eni-pub-noip", SubnetID: "subnet-v4-pub"},
				{ID: "eni-priv-eip", SubnetID: "subnet-priv", PublicIP: "203.0.113.30"},
			},
			OriginLayer: model.LayerLive,
		})
		if !exp.HasPublicSubnet {
			t.Fatalf("HasPublicSubnet = false, want true")
		}
		if exp.EffectivePublic {
			t.Fatalf("exposure = %+v, want EffectivePublic=false", exp)
		}
	})
}

func TestAmbiguousENIGuardNonRDS(t *testing.T) {
	snap := model.NewLayerSnapshot(model.LayerLive)
	snap.VPCs["vpc-1"] = &model.VPC{LogicalKey: "vpc-1", CloudID: "vpc-1"}
	snap.InternetGateways["igw-1"] = &model.InternetGateway{LogicalKey: "igw-1", CloudID: "igw-1", VPCKey: "vpc-1"}
	snap.Subnets["sub-pub"] = &model.Subnet{LogicalKey: "sub-pub", CloudID: "subnet-pub", VPCKey: "vpc-1"}
	snap.Subnets["sub-priv"] = &model.Subnet{LogicalKey: "sub-priv", CloudID: "subnet-priv", VPCKey: "vpc-1"}
	snap.RouteTables["rtb-pub"] = &model.RouteTable{
		LogicalKey: "rtb-pub",
		VPCKey:     "vpc-1",
		SubnetKeys: []string{"sub-pub"},
		Routes: []model.Route{
			{DestinationCIDR: "0.0.0.0/0", GatewayID: "igw-1", State: "active"},
			{DestinationCIDR: "::/0", GatewayID: "igw-1", State: "active"},
		},
	}
	snap.RouteTables["rtb-priv"] = &model.RouteTable{
		LogicalKey: "rtb-priv",
		VPCKey:     "vpc-1",
		IsMain:     true,
		Routes:     []model.Route{{DestinationCIDR: "10.0.0.0/16", GatewayID: "local", State: "active"}},
	}
	snap.EIPs["eip-ambig"] = &model.EIP{
		LogicalKey: "eip-ambig",
		CloudID:    "eipalloc-ambig",
		PublicIP:   "198.51.100.77",
		ENIKey:     "eni-ambig",
	}

	topo := graph.NewTopology(snap)
	exp := topo.ResolveWorkloadExposure(model.Workload{
		LogicalKey:         "i-ambig",
		Kind:               "ec2",
		VPCKey:             "vpc-1",
		SubnetKeys:         []string{"sub-priv"},
		ENIMatchConfidence: "ambiguous",
		ResolvedENIs: []model.ENI{
			{
				ID:            "eni-ambig",
				SubnetID:      "subnet-pub",
				PublicIP:      "203.0.113.88",
				IPv6Addresses: []string{"2600:1f18::88"},
			},
		},
		OriginLayer: model.LayerLive,
	})
	if exp.HasPublicSubnet || exp.HasPublicAddressing || exp.EffectivePublic {
		t.Fatalf("exposure with ambiguous ENIs = %+v, want all false", exp)
	}
}

func containsString(ss []string, want string) bool {
	for _, s := range ss {
		if s == want {
			return true
		}
	}
	return false
}

func TestNACLEvaluation(t *testing.T) {
	t.Run("no NACL modeled preserves v0.1.0 allowed behavior", func(t *testing.T) {
		snap := model.NewLayerSnapshot(model.LayerDeclared)
		snap.VPCs["vpc-1"] = &model.VPC{LogicalKey: "vpc-1", CloudID: "vpc-1"}
		snap.Subnets["sub-pub"] = &model.Subnet{LogicalKey: "sub-pub", CloudID: "subnet-pub", VPCKey: "vpc-1"}
		topo := graph.NewTopology(snap)

		if nacl, ok := topo.EffectiveNetworkACL("sub-pub"); ok || nacl != nil {
			t.Fatalf("EffectiveNetworkACL without NACLs = (%v, %v), want (nil, false)", nacl, ok)
		}
		d := topo.EvaluateSubnetNACLForCIDR("sub-pub", "tcp", 22, "0.0.0.0/0")
		if d.HasNACL || !d.Allowed {
			t.Fatalf("decision without NACL = %+v, want HasNACL=false Allowed=true", d)
		}
		d2 := topo.EvaluateSubnetNACL("sub-pub", "tcp", 22)
		if d2.HasNACL || !d2.Allowed {
			t.Fatalf("EvaluateSubnetNACL without NACL = %+v, want HasNACL=false Allowed=true", d2)
		}
	})

	t.Run("explicit deny before allow and unsorted rule order", func(t *testing.T) {
		snap := model.NewLayerSnapshot(model.LayerLive)
		snap.VPCs["vpc-1"] = &model.VPC{LogicalKey: "vpc-1", CloudID: "vpc-1"}
		snap.Subnets["sub-pub"] = &model.Subnet{LogicalKey: "sub-pub", CloudID: "subnet-pub", VPCKey: "vpc-1"}
		// Intentionally put rule 200 before rule 100 to verify ascending RuleNumber evaluation.
		snap.NetworkACLs["acl-custom"] = &model.NetworkACL{
			LogicalKey: "acl-custom",
			CloudID:    "acl-custom",
			VPCKey:     "vpc-1",
			SubnetKeys: []string{"subnet-pub"},
			IngressRules: []model.NACLRule{
				{RuleNumber: 200, Protocol: "all", FromPort: 0, ToPort: 65535, CIDR: "0.0.0.0/0", Action: "allow"},
				{RuleNumber: 100, Protocol: "tcp", FromPort: 22, ToPort: 22, CIDR: "0.0.0.0/0", Action: "deny"},
			},
			EgressRules: []model.NACLRule{
				{RuleNumber: 100, Protocol: "all", FromPort: 0, ToPort: 65535, CIDR: "0.0.0.0/0", Action: "allow", Egress: true},
			},
		}

		topo := graph.NewTopology(snap)

		sshDec := topo.EvaluateSubnetNACLForCIDR("sub-pub", "tcp", 22, "0.0.0.0/0")
		if !sshDec.HasNACL || sshDec.Allowed || sshDec.MatchedRuleNumber != 100 || sshDec.Direction != "ingress" || sshDec.NACLKey != "acl-custom" {
			t.Fatalf("SSH decision = %+v, want HasNACL=true Allowed=false MatchedRuleNumber=100 Direction=ingress NACLKey=acl-custom", sshDec)
		}

		httpsDec := topo.EvaluateSubnetNACLForCIDR("sub-pub", "tcp", 443, "0.0.0.0/0")
		if !httpsDec.HasNACL || !httpsDec.Allowed || httpsDec.MatchedRuleNumber != 200 || httpsDec.Direction != "ingress" {
			t.Fatalf("HTTPS decision = %+v, want HasNACL=true Allowed=true MatchedRuleNumber=200 Direction=ingress", httpsDec)
		}

		// Verify wildcard port 0 is not blocked solely by a single-port deny (port 22).
		wildDec := topo.EvaluateSubnetNACLForCIDR("sub-pub", "tcp", 0, "0.0.0.0/0")
		if !wildDec.HasNACL || !wildDec.Allowed || wildDec.MatchedRuleNumber != 200 {
			t.Fatalf("wildcard TCP decision = %+v, want Allowed=true MatchedRuleNumber=200", wildDec)
		}

		// Verify input slice was not mutated in place.
		if snap.NetworkACLs["acl-custom"].IngressRules[0].RuleNumber != 200 {
			t.Fatalf("EvaluateSubnetNACLForCIDR mutated snapshot IngressRules order")
		}
	})

	t.Run("private-only allow blocks 0.0.0.0/0 but allows overlapping private CIDR", func(t *testing.T) {
		snap := model.NewLayerSnapshot(model.LayerDeclared)
		snap.VPCs["vpc-1"] = &model.VPC{LogicalKey: "vpc-1", CloudID: "vpc-1"}
		snap.Subnets["sub-1"] = &model.Subnet{LogicalKey: "sub-1", CloudID: "subnet-1", VPCKey: "vpc-1"}
		snap.NetworkACLs["acl-priv"] = &model.NetworkACL{
			LogicalKey: "acl-priv",
			VPCKey:     "vpc-1",
			SubnetKeys: []string{"sub-1"},
			IngressRules: []model.NACLRule{
				{RuleNumber: 100, Protocol: "tcp", FromPort: 5432, ToPort: 5432, CIDR: "10.0.0.0/8", Action: "allow"},
				{RuleNumber: 110, Protocol: "tcp", FromPort: 5432, ToPort: 5432, CIDR: "100.64.0.0/10", Action: "allow"},
			},
		}
		topo := graph.NewTopology(snap)

		pubDec := topo.EvaluateSubnetNACLForCIDR("sub-1", "tcp", 5432, "0.0.0.0/0")
		if !pubDec.HasNACL || pubDec.Allowed || pubDec.MatchedRuleNumber != 0 || pubDec.Direction != "ingress" {
			t.Fatalf("public decision = %+v, want HasNACL=true Allowed=false MatchedRuleNumber=0 Direction=ingress", pubDec)
		}

		privDec := topo.EvaluateSubnetNACLForCIDR("sub-1", "tcp", 5432, "10.20.0.0/16")
		if !privDec.HasNACL || !privDec.Allowed || privDec.MatchedRuleNumber != 100 {
			t.Fatalf("private CIDR decision = %+v, want HasNACL=true Allowed=true MatchedRuleNumber=100", privDec)
		}

		specificPubDec := topo.EvaluateSubnetNACLForCIDR("sub-1", "tcp", 5432, "203.0.113.10/32")
		if !specificPubDec.HasNACL || specificPubDec.Allowed {
			t.Fatalf("specific public CIDR decision = %+v, want Allowed=false", specificPubDec)
		}
	})

	t.Run("default VPC NACL fallback and explicit association precedence", func(t *testing.T) {
		snap := model.NewLayerSnapshot(model.LayerDeclared)
		snap.VPCs["tf:aws_vpc.main"] = &model.VPC{LogicalKey: "tf:aws_vpc.main", CloudID: "vpc-1"}
		snap.Subnets["sub-unassoc"] = &model.Subnet{LogicalKey: "sub-unassoc", CloudID: "subnet-unassoc", VPCKey: "vpc-1"}
		snap.Subnets["sub-explicit"] = &model.Subnet{LogicalKey: "sub-explicit", CloudID: "subnet-explicit", VPCKey: "tf:aws_vpc.main"}

		snap.NetworkACLs["acl-default"] = &model.NetworkACL{
			LogicalKey: "acl-default",
			CloudID:    "acl-default",
			VPCKey:     "tf:aws_vpc.main",
			IsDefault:  true,
			IngressRules: []model.NACLRule{
				{RuleNumber: 100, Protocol: "all", FromPort: 0, ToPort: 65535, CIDR: "0.0.0.0/0", Action: "allow"},
			},
			EgressRules: []model.NACLRule{
				{RuleNumber: 100, Protocol: "all", FromPort: 0, ToPort: 65535, CIDR: "0.0.0.0/0", Action: "allow", Egress: true},
			},
		}
		snap.NetworkACLs["acl-strict"] = &model.NetworkACL{
			LogicalKey: "acl-strict",
			CloudID:    "acl-strict",
			VPCKey:     "vpc-1",
			IsDefault:  false,
			SubnetKeys: []string{"subnet-explicit"},
			IngressRules: []model.NACLRule{
				{RuleNumber: 50, Protocol: "tcp", FromPort: 22, ToPort: 22, CIDR: "0.0.0.0/0", Action: "deny"},
				{RuleNumber: 100, Protocol: "all", FromPort: 0, ToPort: 65535, CIDR: "0.0.0.0/0", Action: "allow"},
			},
		}

		topo := graph.NewTopology(snap)

		naclDef, ok := topo.EffectiveNetworkACL("sub-unassoc")
		if !ok || naclDef == nil || naclDef.LogicalKey != "acl-default" {
			t.Fatalf("EffectiveNetworkACL(sub-unassoc) = (%v, %v), want acl-default", naclDef, ok)
		}
		defDec := topo.EvaluateSubnetNACLForCIDR("sub-unassoc", "tcp", 22, "")
		if !defDec.HasNACL || !defDec.Allowed || defDec.NACLKey != "acl-default" {
			t.Fatalf("default NACL decision = %+v, want Allowed=true NACLKey=acl-default", defDec)
		}

		naclExp, ok := topo.EffectiveNetworkACL("sub-explicit")
		if !ok || naclExp == nil || naclExp.LogicalKey != "acl-strict" {
			t.Fatalf("EffectiveNetworkACL(sub-explicit) = (%v, %v), want acl-strict", naclExp, ok)
		}
		expDec := topo.EvaluateSubnetNACLForCIDR("sub-explicit", "tcp", 22, "0.0.0.0/0")
		if !expDec.HasNACL || expDec.Allowed || expDec.NACLKey != "acl-strict" || expDec.MatchedRuleNumber != 50 {
			t.Fatalf("explicit NACL decision = %+v, want Allowed=false NACLKey=acl-strict MatchedRuleNumber=50", expDec)
		}
	})

	t.Run("egress return traffic block denies ephemeral replies", func(t *testing.T) {
		snap := model.NewLayerSnapshot(model.LayerLive)
		snap.VPCs["vpc-1"] = &model.VPC{LogicalKey: "vpc-1", CloudID: "vpc-1"}
		snap.Subnets["sub-egress-deny"] = &model.Subnet{LogicalKey: "sub-egress-deny", CloudID: "subnet-ed", VPCKey: "vpc-1"}
		snap.Subnets["sub-egress-implicit"] = &model.Subnet{LogicalKey: "sub-egress-implicit", CloudID: "subnet-ei", VPCKey: "vpc-1"}
		snap.Subnets["sub-egress-allow"] = &model.Subnet{LogicalKey: "sub-egress-allow", CloudID: "subnet-ea", VPCKey: "vpc-1"}

		snap.NetworkACLs["acl-egress-deny"] = &model.NetworkACL{
			LogicalKey: "acl-egress-deny",
			VPCKey:     "vpc-1",
			SubnetKeys: []string{"sub-egress-deny"},
			IngressRules: []model.NACLRule{
				{RuleNumber: 100, Protocol: "tcp", FromPort: 443, ToPort: 443, CIDR: "0.0.0.0/0", Action: "allow"},
			},
			EgressRules: []model.NACLRule{
				{RuleNumber: 90, Protocol: "tcp", FromPort: 1024, ToPort: 65535, CIDR: "0.0.0.0/0", Action: "deny", Egress: true},
				{RuleNumber: 100, Protocol: "all", FromPort: 0, ToPort: 65535, CIDR: "0.0.0.0/0", Action: "allow", Egress: true},
			},
		}
		snap.NetworkACLs["acl-egress-implicit"] = &model.NetworkACL{
			LogicalKey: "acl-egress-implicit",
			VPCKey:     "vpc-1",
			SubnetKeys: []string{"sub-egress-implicit"},
			IngressRules: []model.NACLRule{
				{RuleNumber: 100, Protocol: "tcp", FromPort: 443, ToPort: 443, CIDR: "0.0.0.0/0", Action: "allow"},
			},
			EgressRules: []model.NACLRule{
				{RuleNumber: 100, Protocol: "tcp", FromPort: 443, ToPort: 443, CIDR: "0.0.0.0/0", Action: "allow", Egress: true},
			},
		}
		snap.NetworkACLs["acl-egress-allow"] = &model.NetworkACL{
			LogicalKey: "acl-egress-allow",
			VPCKey:     "vpc-1",
			SubnetKeys: []string{"sub-egress-allow"},
			IngressRules: []model.NACLRule{
				{RuleNumber: 100, Protocol: "tcp", FromPort: 443, ToPort: 443, CIDR: "0.0.0.0/0", Action: "allow"},
			},
			EgressRules: []model.NACLRule{
				{RuleNumber: 100, Protocol: "tcp", FromPort: 1024, ToPort: 65535, CIDR: "0.0.0.0/0", Action: "allow", Egress: true},
			},
		}

		topo := graph.NewTopology(snap)

		d1 := topo.EvaluateSubnetNACLForCIDR("sub-egress-deny", "tcp", 443, "0.0.0.0/0")
		if !d1.HasNACL || d1.Allowed || d1.Direction != "egress" || d1.MatchedRuleNumber != 90 {
			t.Fatalf("explicit egress deny = %+v, want Allowed=false Direction=egress MatchedRuleNumber=90", d1)
		}

		d2 := topo.EvaluateSubnetNACLForCIDR("sub-egress-implicit", "tcp", 443, "0.0.0.0/0")
		if !d2.HasNACL || d2.Allowed || d2.Direction != "egress" || d2.MatchedRuleNumber != 0 {
			t.Fatalf("implicit egress deny = %+v, want Allowed=false Direction=egress MatchedRuleNumber=0", d2)
		}

		d3 := topo.EvaluateSubnetNACLForCIDR("sub-egress-allow", "tcp", 443, "0.0.0.0/0")
		if !d3.HasNACL || !d3.Allowed || d3.Direction != "ingress" || d3.MatchedRuleNumber != 100 {
			t.Fatalf("ephemeral egress allow = %+v, want Allowed=true Direction=ingress MatchedRuleNumber=100", d3)
		}
	})

	t.Run("ipv6 family separation and workload multi-subnet NACL aggregation", func(t *testing.T) {
		snap := model.NewLayerSnapshot(model.LayerDeclared)
		snap.VPCs["vpc-1"] = &model.VPC{LogicalKey: "vpc-1", CloudID: "vpc-1"}
		snap.InternetGateways["igw-1"] = &model.InternetGateway{LogicalKey: "igw-1", CloudID: "igw-1", VPCKey: "vpc-1"}
		snap.Subnets["sub-pub-a"] = &model.Subnet{LogicalKey: "sub-pub-a", CloudID: "subnet-pub-a", VPCKey: "vpc-1"}
		snap.Subnets["sub-pub-b"] = &model.Subnet{LogicalKey: "sub-pub-b", CloudID: "subnet-pub-b", VPCKey: "vpc-1"}
		snap.Subnets["sub-v6"] = &model.Subnet{LogicalKey: "sub-v6", CloudID: "subnet-v6", VPCKey: "vpc-1"}
		snap.RouteTables["rtb-pub"] = &model.RouteTable{
			LogicalKey: "rtb-pub",
			VPCKey:     "vpc-1",
			SubnetKeys: []string{"sub-pub-a", "sub-pub-b"},
			Routes:     []model.Route{{DestinationCIDR: "0.0.0.0/0", GatewayID: "igw-1", State: "active"}},
		}
		snap.RouteTables["rtb-v6"] = &model.RouteTable{
			LogicalKey: "rtb-v6",
			VPCKey:     "vpc-1",
			SubnetKeys: []string{"sub-v6"},
			Routes:     []model.Route{{DestinationCIDR: "::/0", GatewayID: "igw-1", State: "active"}},
		}
		snap.NetworkACLs["acl-block-a"] = &model.NetworkACL{
			LogicalKey: "acl-block-a",
			VPCKey:     "vpc-1",
			SubnetKeys: []string{"sub-pub-a"},
			IngressRules: []model.NACLRule{
				{RuleNumber: 100, Protocol: "tcp", FromPort: 22, ToPort: 22, CIDR: "0.0.0.0/0", Action: "deny"},
				{RuleNumber: 200, Protocol: "all", FromPort: 0, ToPort: 65535, CIDR: "0.0.0.0/0", Action: "allow"},
			},
		}
		snap.NetworkACLs["acl-v6-only"] = &model.NetworkACL{
			LogicalKey: "acl-v6-only",
			VPCKey:     "vpc-1",
			SubnetKeys: []string{"sub-v6"},
			IngressRules: []model.NACLRule{
				{RuleNumber: 100, Protocol: "tcp", FromPort: 443, ToPort: 443, CIDR: "::/0", Action: "allow"},
			},
		}

		topo := graph.NewTopology(snap)

		// IPv6 subnet: IPv4 rule absent -> IPv4 denied, IPv6 allowed; EvaluateSubnetNACL picks ::/0.
		if d4 := topo.EvaluateSubnetNACLForCIDR("sub-v6", "tcp", 443, "0.0.0.0/0"); d4.Allowed {
			t.Fatalf("v4 on v6-only NACL = %+v, want Allowed=false", d4)
		}
		if d6 := topo.EvaluateSubnetNACL("sub-v6", "tcp", 443); !d6.Allowed || d6.MatchedRuleNumber != 100 {
			t.Fatalf("EvaluateSubnetNACL on v6-only public subnet = %+v, want Allowed=true rule 100", d6)
		}

		// Workload in sub-pub-a (blocked) AND sub-pub-b (no NACL) -> Allowed=true because sub-pub-b allows.
		wMixed := model.Workload{
			LogicalKey: "w-mixed",
			Kind:       "ec2",
			SubnetKeys: []string{"sub-pub-a", "sub-pub-b"},
		}
		if dec := topo.EvaluateWorkloadNACL(wMixed, "tcp", 22, "0.0.0.0/0"); !dec.Allowed {
			t.Fatalf("EvaluateWorkloadNACL mixed subnets = %+v, want Allowed=true", dec)
		}

		// Workload only in sub-pub-a (blocked) -> Allowed=false.
		wBlocked := model.Workload{
			LogicalKey: "w-blocked",
			Kind:       "ec2",
			SubnetKeys: []string{"sub-pub-a"},
		}
		if dec := topo.EvaluateWorkloadNACL(wBlocked, "tcp", 22, "0.0.0.0/0"); dec.Allowed || !dec.HasNACL || dec.MatchedRuleNumber != 100 {
			t.Fatalf("EvaluateWorkloadNACL blocked = %+v, want HasNACL=true Allowed=false MatchedRuleNumber=100", dec)
		}
	})
}

func TestManagedPrefixListExpansion(t *testing.T) {
	snap := model.NewLayerSnapshot(model.LayerLive)
	snap.ManagedPrefixLists["tf:aws_ec2_managed_prefix_list.corp"] = &model.ManagedPrefixList{
		LogicalKey:       "tf:aws_ec2_managed_prefix_list.corp",
		CloudID:          "pl-corp123",
		TerraformAddress: "aws_ec2_managed_prefix_list.corp",
		Name:             "corp-egress",
		AddressFamily:    "IPv4",
		CIDRs:            []string{"203.0.113.5/24", "198.51.100.0/24", "203.0.113.0/24"},
	}
	snap.ManagedPrefixLists["pl-v6"] = &model.ManagedPrefixList{
		LogicalKey:    "pl-v6",
		CloudID:       "pl-v6abc",
		Name:          "shared-name",
		AddressFamily: "IPv6",
		CIDRs:         []string{"2001:db8:1::1/48"},
	}
	snap.ManagedPrefixLists["pl-dup-name"] = &model.ManagedPrefixList{
		LogicalKey:    "pl-dup-name",
		Name:          "shared-name",
		AddressFamily: "IPv4",
		CIDRs:         []string{"10.0.0.0/8"},
	}
	snap.ManagedPrefixLists["pl-empty"] = &model.ManagedPrefixList{
		LogicalKey: "pl-empty",
		CloudID:    "pl-empty",
		Name:       "empty-pl",
	}

	topo := graph.NewTopology(snap)

	// Alias resolution: map key, CloudID, TerraformAddress, unique Name.
	for _, ref := range []string{"tf:aws_ec2_managed_prefix_list.corp", "pl-corp123", "aws_ec2_managed_prefix_list.corp", "corp-egress"} {
		pl, ok := topo.ResolvePrefixList(ref)
		if !ok || pl == nil || pl.CloudID != "pl-corp123" {
			t.Fatalf("ResolvePrefixList(%q) = (%v, %v), want pl-corp123", ref, pl, ok)
		}
	}
	// Duplicate Name must not resolve ambiguously.
	if pl, ok := topo.ResolvePrefixList("shared-name"); ok || pl != nil {
		t.Fatalf("ResolvePrefixList(duplicate name) = (%v, %v), want (nil, false)", pl, ok)
	}

	rules := []model.IngressRule{
		{SGKey: "sg-1", Protocol: "tcp", FromPort: 443, ToPort: 443, TargetType: "cidr_v4", CanonicalTarget: "10.0.0.0/16"},
		{SGKey: "sg-1", Protocol: "tcp", FromPort: 443, ToPort: 443, TargetType: "prefix_list", CanonicalTarget: "pl-corp123"},
		{SGKey: "sg-1", Protocol: "tcp", FromPort: 443, ToPort: 443, TargetType: "prefix_list", CanonicalTarget: "pl-v6abc"},
		{SGKey: "sg-1", Protocol: "tcp", FromPort: 22, ToPort: 22, TargetType: "prefix_list", CanonicalTarget: "pl-dup-name"},
		{SGKey: "sg-1", Protocol: "tcp", FromPort: 80, ToPort: 80, TargetType: "prefix_list", CanonicalTarget: "pl-missing"},
		{SGKey: "sg-1", Protocol: "tcp", FromPort: 8080, ToPort: 8080, TargetType: "prefix_list", CanonicalTarget: "pl-empty"},
		{SGKey: "sg-1", Protocol: "tcp", FromPort: 8081, ToPort: 8081, TargetType: "prefix_list", CanonicalTarget: "pl-missing"},
	}

	expanded, unresolved := topo.ExpandIngressRules(rules)

	// Expect: 1 passthrough + 2 deduped v4 (corp) + 1 v6 + 1 v4 (dup-name) + 3 unresolved kept = 8 rules.
	if len(expanded) != 8 {
		t.Fatalf("len(expanded) = %d, want 8: %+v", len(expanded), expanded)
	}
	if expanded[0].TargetType != "cidr_v4" || expanded[0].CanonicalTarget != "10.0.0.0/16" || expanded[0].ExpandedFromPrefixList != "" {
		t.Fatalf("passthrough rule altered: %+v", expanded[0])
	}
	if expanded[1].TargetType != "cidr_v4" || expanded[1].CanonicalTarget != "198.51.100.0/24" || expanded[1].ExpandedFromPrefixList != "pl-corp123" {
		t.Fatalf("expanded[1] = %+v, want 198.51.100.0/24 from pl-corp123", expanded[1])
	}
	if expanded[2].TargetType != "cidr_v4" || expanded[2].CanonicalTarget != "203.0.113.0/24" || expanded[2].ExpandedFromPrefixList != "pl-corp123" {
		t.Fatalf("expanded[2] = %+v, want normalized 203.0.113.0/24 from pl-corp123", expanded[2])
	}
	if expanded[3].TargetType != "cidr_v6" || expanded[3].CanonicalTarget != "2001:db8:1::/48" || expanded[3].ExpandedFromPrefixList != "pl-v6abc" {
		t.Fatalf("expanded[3] = %+v, want normalized ipv6 2001:db8:1::/48 from pl-v6abc", expanded[3])
	}
	// pl-dup-name has no CloudID, so label falls back to LogicalKey.
	if expanded[4].TargetType != "cidr_v4" || expanded[4].CanonicalTarget != "10.0.0.0/8" || expanded[4].ExpandedFromPrefixList != "pl-dup-name" {
		t.Fatalf("expanded[4] = %+v, want 10.0.0.0/8 from LogicalKey pl-dup-name", expanded[4])
	}
	if expanded[5].TargetType != "prefix_list" || expanded[5].CanonicalTarget != "pl-missing" {
		t.Fatalf("unresolved rule not preserved: %+v", expanded[5])
	}

	wantUnresolved := []string{"pl-empty", "pl-missing"}
	if len(unresolved) != len(wantUnresolved) || unresolved[0] != wantUnresolved[0] || unresolved[1] != wantUnresolved[1] {
		t.Fatalf("unresolved = %v, want %v", unresolved, wantUnresolved)
	}
}

func TestLBProtocolToTransport(t *testing.T) {
	cases := map[string]string{
		"HTTP":    "tcp",
		"https":   "tcp",
		"TCP":     "tcp",
		"TLS":     "tcp",
		"UDP":     "udp",
		"TCP_UDP": "all",
		"-1":      "all",
		"6":       "tcp",
		"17":      "udp",
	}
	for in, want := range cases {
		if got := graph.LBProtocolToTransport(in); got != want {
			t.Errorf("LBProtocolToTransport(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestALBLoadBalancerExposurePaths(t *testing.T) {
	buildBase := func() (*model.LayerSnapshot, model.Workload) {
		snap := model.NewLayerSnapshot(model.LayerDeclared)
		snap.VPCs["vpc-1"] = &model.VPC{LogicalKey: "vpc-1", CloudID: "vpc-1", CIDRBlock: "10.0.0.0/16"}
		snap.InternetGateways["igw-1"] = &model.InternetGateway{LogicalKey: "igw-1", CloudID: "igw-1", VPCKey: "vpc-1"}
		snap.Subnets["sub-pub"] = &model.Subnet{LogicalKey: "sub-pub", CloudID: "subnet-pub", VPCKey: "vpc-1", CIDRBlock: "10.0.1.0/24"}
		snap.Subnets["sub-priv"] = &model.Subnet{LogicalKey: "sub-priv", CloudID: "subnet-priv", VPCKey: "vpc-1", CIDRBlock: "10.0.2.0/24"}
		snap.RouteTables["rtb-pub"] = &model.RouteTable{
			LogicalKey: "rtb-pub",
			VPCKey:     "vpc-1",
			SubnetKeys: []string{"sub-pub"},
			Routes:     []model.Route{{DestinationCIDR: "0.0.0.0/0", GatewayID: "igw-1", State: "active"}},
		}
		snap.RouteTables["rtb-priv"] = &model.RouteTable{
			LogicalKey: "rtb-priv",
			VPCKey:     "vpc-1",
			IsMain:     true,
			Routes:     []model.Route{{DestinationCIDR: "10.0.0.0/16", GatewayID: "local", State: "active"}},
		}
		snap.SecurityGroups["tf:aws_security_group.alb"] = &model.SecurityGroup{
			LogicalKey:       "tf:aws_security_group.alb",
			CloudID:          "sg-alb",
			TerraformAddress: "aws_security_group.alb",
			VPCKey:           "vpc-1",
			IngressRules: []model.IngressRule{
				{SGKey: "tf:aws_security_group.alb", Protocol: "tcp", FromPort: 443, ToPort: 443, TargetType: "cidr_v4", CanonicalTarget: "0.0.0.0/0"},
			},
		}
		snap.SecurityGroups["tf:aws_security_group.app"] = &model.SecurityGroup{
			LogicalKey:       "tf:aws_security_group.app",
			CloudID:          "sg-app",
			TerraformAddress: "aws_security_group.app",
			VPCKey:           "vpc-1",
			IngressRules: []model.IngressRule{
				{SGKey: "tf:aws_security_group.app", Protocol: "tcp", FromPort: 8080, ToPort: 8080, TargetType: "source_sg", CanonicalTarget: "sg-alb"},
			},
		}
		snap.TargetGroups["tg-app"] = &model.TargetGroup{
			LogicalKey: "tg-app",
			CloudID:    "arn:aws:elasticloadbalancing:us-east-1:123:targetgroup/app/1",
			Name:       "app-tg",
			VPCKey:     "vpc-1",
			Port:       8080,
			Protocol:   "HTTP",
			TargetType: "instance",
			Targets: []model.LBTarget{
				{ID: "i-priv-app"},
			},
		}
		snap.LoadBalancers["alb-pub"] = &model.LoadBalancer{
			LogicalKey:        "alb-pub",
			CloudID:           "arn:aws:elasticloadbalancing:us-east-1:123:loadbalancer/app/pub/1",
			Name:              "public-alb",
			Type:              "application",
			Scheme:            "internet-facing",
			VPCKey:            "vpc-1",
			SubnetKeys:        []string{"sub-pub"},
			SecurityGroupKeys: []string{"tf:aws_security_group.alb"},
			Listeners: []model.LBListener{
				{
					LogicalKey:             "listener-443",
					Port:                   443,
					Protocol:               "HTTPS",
					DefaultTargetGroupKeys: []string{"tg-app"},
				},
			},
		}
		w := model.Workload{
			LogicalKey:     "tf:aws_instance.app",
			CloudID:        "i-priv-app",
			Kind:           "ec2",
			VPCKey:         "vpc-1",
			SubnetKeys:     []string{"sub-priv"},
			AttachedSGKeys: []string{"tf:aws_security_group.app"},
			OriginLayer:    model.LayerDeclared,
		}
		return snap, w
	}

	t.Run("allowed ALB path exposes private EC2", func(t *testing.T) {
		snap, w := buildBase()
		topo := graph.NewTopology(snap)

		exp := topo.ResolveWorkloadExposure(w)
		if exp.HasPublicSubnet {
			t.Fatalf("HasPublicSubnet = true, want false for private EC2")
		}
		if !exp.HasPublicAddressing || !exp.EffectivePublic {
			t.Fatalf("exposure = %+v, want HasPublicAddressing=true EffectivePublic=true", exp)
		}
		if !containsString(exp.PublicAddressingReasons, "load_balancer_exposure") {
			t.Fatalf("reasons = %v, want load_balancer_exposure", exp.PublicAddressingReasons)
		}
		if len(exp.LoadBalancerPaths) != 1 {
			t.Fatalf("len(LoadBalancerPaths) = %d, want 1: %+v", len(exp.LoadBalancerPaths), exp.LoadBalancerPaths)
		}
		p := exp.LoadBalancerPaths[0]
		if p.LoadBalancerKey != "alb-pub" || p.LoadBalancerName != "public-alb" || p.LoadBalancerType != "application" ||
			p.ListenerPort != 443 || p.ListenerProtocol != "tcp" || p.TargetGroupKey != "tg-app" ||
			p.TargetPort != 8080 || p.TargetProtocol != "tcp" || p.MatchedTargetID != "i-priv-app" ||
			len(p.LBPublicSubnets) != 1 || p.LBPublicSubnets[0] != "sub-pub" ||
			len(p.ViaLBSGKeys) != 1 || p.ViaLBSGKeys[0] != "tf:aws_security_group.alb" {
			t.Fatalf("unexpected LoadBalancerPath: %+v", p)
		}
	})

	t.Run("allowed via LB prefix list and target SG VPC CIDR plus private-only target NACL", func(t *testing.T) {
		snap, w := buildBase()
		snap.ManagedPrefixLists["pl-web"] = &model.ManagedPrefixList{
			LogicalKey: "pl-web",
			CloudID:    "pl-web",
			CIDRs:      []string{"198.51.100.0/24"},
		}
		snap.SecurityGroups["tf:aws_security_group.alb"].IngressRules = []model.IngressRule{
			{SGKey: "tf:aws_security_group.alb", Protocol: "tcp", FromPort: 443, ToPort: 443, TargetType: "prefix_list", CanonicalTarget: "pl-web"},
		}
		snap.SecurityGroups["tf:aws_security_group.app"].IngressRules = []model.IngressRule{
			{SGKey: "tf:aws_security_group.app", Protocol: "tcp", FromPort: 8080, ToPort: 8080, TargetType: "cidr_v4", CanonicalTarget: "10.0.0.0/16"},
		}
		// Private subnet NACL allows ONLY VPC CIDR 10.0.0.0/16 (not 0.0.0.0/0): ALB still passes!
		snap.NetworkACLs["acl-priv"] = &model.NetworkACL{
			LogicalKey: "acl-priv",
			VPCKey:     "vpc-1",
			SubnetKeys: []string{"sub-priv"},
			IngressRules: []model.NACLRule{
				{RuleNumber: 100, Protocol: "tcp", FromPort: 8080, ToPort: 8080, CIDR: "10.0.0.0/16", Action: "allow"},
			},
			EgressRules: []model.NACLRule{
				{RuleNumber: 100, Protocol: "tcp", FromPort: 1024, ToPort: 65535, CIDR: "10.0.0.0/16", Action: "allow", Egress: true},
			},
		}
		topo := graph.NewTopology(snap)

		paths := topo.ResolveLoadBalancerExposure(w)
		if len(paths) != 1 {
			t.Fatalf("len(paths) = %d, want 1: %+v", len(paths), paths)
		}
	})

	t.Run("blocked when ALB is internal", func(t *testing.T) {
		snap, w := buildBase()
		snap.LoadBalancers["alb-pub"].Scheme = "internal"
		exp := graph.NewTopology(snap).ResolveWorkloadExposure(w)
		if exp.EffectivePublic || len(exp.LoadBalancerPaths) != 0 {
			t.Fatalf("internal ALB exposure = %+v, want EffectivePublic=false and 0 paths", exp)
		}
	})

	t.Run("blocked when ALB is only in private subnet", func(t *testing.T) {
		snap, w := buildBase()
		snap.LoadBalancers["alb-pub"].SubnetKeys = []string{"sub-priv"}
		exp := graph.NewTopology(snap).ResolveWorkloadExposure(w)
		if exp.EffectivePublic || len(exp.LoadBalancerPaths) != 0 {
			t.Fatalf("private-subnet ALB exposure = %+v, want EffectivePublic=false and 0 paths", exp)
		}
	})

	t.Run("blocked when ALB SG is closed", func(t *testing.T) {
		snap, w := buildBase()
		snap.SecurityGroups["tf:aws_security_group.alb"].IngressRules = []model.IngressRule{
			{SGKey: "tf:aws_security_group.alb", Protocol: "tcp", FromPort: 443, ToPort: 443, TargetType: "cidr_v4", CanonicalTarget: "10.0.0.0/8"},
		}
		exp := graph.NewTopology(snap).ResolveWorkloadExposure(w)
		if exp.EffectivePublic || len(exp.LoadBalancerPaths) != 0 {
			t.Fatalf("closed ALB SG exposure = %+v, want EffectivePublic=false and 0 paths", exp)
		}
	})

	t.Run("blocked when target SG is closed", func(t *testing.T) {
		snap, w := buildBase()
		snap.SecurityGroups["tf:aws_security_group.app"].IngressRules = []model.IngressRule{
			{SGKey: "tf:aws_security_group.app", Protocol: "tcp", FromPort: 22, ToPort: 22, TargetType: "source_sg", CanonicalTarget: "sg-alb"},
		}
		exp := graph.NewTopology(snap).ResolveWorkloadExposure(w)
		if exp.EffectivePublic || len(exp.LoadBalancerPaths) != 0 {
			t.Fatalf("closed target SG exposure = %+v, want EffectivePublic=false and 0 paths", exp)
		}
	})

	t.Run("blocked when LB public subnet NACL blocks listener port", func(t *testing.T) {
		snap, w := buildBase()
		snap.NetworkACLs["acl-pub"] = &model.NetworkACL{
			LogicalKey: "acl-pub",
			VPCKey:     "vpc-1",
			SubnetKeys: []string{"sub-pub"},
			IngressRules: []model.NACLRule{
				{RuleNumber: 50, Protocol: "tcp", FromPort: 443, ToPort: 443, CIDR: "0.0.0.0/0", Action: "deny"},
				{RuleNumber: 100, Protocol: "all", FromPort: 0, ToPort: 65535, CIDR: "0.0.0.0/0", Action: "allow"},
			},
		}
		exp := graph.NewTopology(snap).ResolveWorkloadExposure(w)
		if exp.EffectivePublic || len(exp.LoadBalancerPaths) != 0 {
			t.Fatalf("LB NACL blocked exposure = %+v, want EffectivePublic=false and 0 paths", exp)
		}
	})

	t.Run("blocked when target subnet NACL blocks ALB forwarding", func(t *testing.T) {
		snap, w := buildBase()
		snap.NetworkACLs["acl-priv"] = &model.NetworkACL{
			LogicalKey: "acl-priv",
			VPCKey:     "vpc-1",
			SubnetKeys: []string{"sub-priv"},
			IngressRules: []model.NACLRule{
				{RuleNumber: 50, Protocol: "tcp", FromPort: 8080, ToPort: 8080, CIDR: "10.0.0.0/16", Action: "deny"},
				{RuleNumber: 100, Protocol: "all", FromPort: 0, ToPort: 65535, CIDR: "0.0.0.0/0", Action: "allow"},
			},
		}
		exp := graph.NewTopology(snap).ResolveWorkloadExposure(w)
		if exp.EffectivePublic || len(exp.LoadBalancerPaths) != 0 {
			t.Fatalf("target NACL blocked exposure = %+v, want EffectivePublic=false and 0 paths", exp)
		}
	})

	t.Run("matches private ENI IP via listener rule target group with port override", func(t *testing.T) {
		snap, w := buildBase()
		w.CloudID = "i-other"
		w.ResolvedENIs = []model.ENI{{ID: "eni-app-1", SubnetID: "subnet-priv", PrivateIP: "10.0.2.42", SecurityGroupIDs: []string{"sg-app"}}}
		w.AttachedSGKeys = nil
		snap.TargetGroups["tg-app"].Targets = []model.LBTarget{{ID: "10.0.2.42", Port: 9090}}
		snap.SecurityGroups["tf:aws_security_group.app"].IngressRules = []model.IngressRule{
			{SGKey: "tf:aws_security_group.app", Protocol: "tcp", FromPort: 9090, ToPort: 9090, TargetType: "source_sg", CanonicalTarget: "sg-alb"},
		}
		snap.LoadBalancers["alb-pub"].Listeners = []model.LBListener{
			{
				LogicalKey:          "listener-443",
				Port:                443,
				Protocol:            "HTTPS",
				RuleTargetGroupKeys: []string{"arn:aws:elasticloadbalancing:us-east-1:123:targetgroup/app/1"},
			},
		}
		paths := graph.NewTopology(snap).ResolveLoadBalancerExposure(w)
		if len(paths) != 1 || paths[0].TargetPort != 9090 || paths[0].MatchedTargetID != "10.0.2.42" {
			t.Fatalf("rule TG ENI IP match = %+v, want 1 path TargetPort=9090 MatchedTargetID=10.0.2.42", paths)
		}
	})
}

func TestNLBAndECSExposure(t *testing.T) {
	snap := model.NewLayerSnapshot(model.LayerDeclared)
	snap.VPCs["vpc-1"] = &model.VPC{LogicalKey: "vpc-1", CloudID: "vpc-1", CIDRBlock: "10.0.0.0/16"}
	snap.InternetGateways["igw-1"] = &model.InternetGateway{LogicalKey: "igw-1", CloudID: "igw-1", VPCKey: "vpc-1"}
	snap.Subnets["sub-pub"] = &model.Subnet{LogicalKey: "sub-pub", CloudID: "subnet-pub", VPCKey: "vpc-1", CIDRBlock: "10.0.1.0/24", MapPublicIPOnLaunch: true}
	snap.Subnets["sub-priv"] = &model.Subnet{LogicalKey: "sub-priv", CloudID: "subnet-priv", VPCKey: "vpc-1", CIDRBlock: "10.0.2.0/24"}
	snap.Subnets["sub-priv-nacl"] = &model.Subnet{LogicalKey: "sub-priv-nacl", CloudID: "subnet-priv-nacl", VPCKey: "vpc-1", CIDRBlock: "10.0.3.0/24"}
	snap.RouteTables["rtb-pub"] = &model.RouteTable{
		LogicalKey: "rtb-pub",
		VPCKey:     "vpc-1",
		SubnetKeys: []string{"sub-pub"},
		Routes:     []model.Route{{DestinationCIDR: "0.0.0.0/0", GatewayID: "igw-1", State: "active"}},
	}
	snap.RouteTables["rtb-priv"] = &model.RouteTable{
		LogicalKey: "rtb-priv",
		VPCKey:     "vpc-1",
		IsMain:     true,
		Routes:     []model.Route{{DestinationCIDR: "10.0.0.0/16", GatewayID: "local", State: "active"}},
	}
	// NACL allowing only VPC CIDR on sub-priv-nacl: blocks NLB client IP preservation (0.0.0.0/0).
	snap.NetworkACLs["acl-priv-only"] = &model.NetworkACL{
		LogicalKey: "acl-priv-only",
		VPCKey:     "vpc-1",
		SubnetKeys: []string{"sub-priv-nacl"},
		IngressRules: []model.NACLRule{
			{RuleNumber: 100, Protocol: "tcp", FromPort: 5432, ToPort: 5432, CIDR: "10.0.0.0/16", Action: "allow"},
		},
	}
	snap.SecurityGroups["sg-alb"] = &model.SecurityGroup{
		LogicalKey: "sg-alb",
		CloudID:    "sg-alb",
		VPCKey:     "vpc-1",
		IngressRules: []model.IngressRule{
			{SGKey: "sg-alb", Protocol: "tcp", FromPort: 80, ToPort: 80, TargetType: "cidr_v4", CanonicalTarget: "0.0.0.0/0"},
		},
	}
	snap.SecurityGroups["sg-ecs"] = &model.SecurityGroup{
		LogicalKey: "sg-ecs",
		CloudID:    "sg-ecs",
		VPCKey:     "vpc-1",
		IngressRules: []model.IngressRule{
			{SGKey: "sg-ecs", Protocol: "tcp", FromPort: 3000, ToPort: 3000, TargetType: "source_sg", CanonicalTarget: "sg-alb"},
		},
	}
	snap.SecurityGroups["sg-nlb-target"] = &model.SecurityGroup{
		LogicalKey: "sg-nlb-target",
		CloudID:    "sg-nlb-target",
		VPCKey:     "vpc-1",
		IngressRules: []model.IngressRule{
			{SGKey: "sg-nlb-target", Protocol: "tcp", FromPort: 5432, ToPort: 5432, TargetType: "cidr_v4", CanonicalTarget: "0.0.0.0/0"},
		},
	}
	snap.TargetGroups["tg-nlb"] = &model.TargetGroup{
		LogicalKey: "tg-nlb",
		CloudID:    "arn:aws:elasticloadbalancing:us-east-1:123:targetgroup/nlb/1",
		Port:       5432,
		Protocol:   "TCP",
		TargetType: "instance",
		Targets:    []model.LBTarget{{ID: "i-nlb-ec2"}, {ID: "i-nlb-blocked"}},
	}
	snap.TargetGroups["tg-ecs"] = &model.TargetGroup{
		LogicalKey: "tg-ecs",
		CloudID:    "arn:aws:elasticloadbalancing:us-east-1:123:targetgroup/ecs/1",
		Protocol:   "HTTP",
		TargetType: "ip",
	}
	snap.LoadBalancers["nlb-pub"] = &model.LoadBalancer{
		LogicalKey: "nlb-pub",
		Name:       "public-nlb",
		Type:       "network",
		Scheme:     "internet-facing",
		VPCKey:     "vpc-1",
		SubnetKeys: []string{"sub-pub"},
		// No SecurityGroupKeys: NLB passes traffic directly without LB SG.
		Listeners: []model.LBListener{
			{LogicalKey: "nlb-l-5432", Port: 5432, Protocol: "TCP", DefaultTargetGroupKeys: []string{"tg-nlb"}},
		},
	}
	snap.LoadBalancers["alb-ecs"] = &model.LoadBalancer{
		LogicalKey:        "alb-ecs",
		Name:              "ecs-alb",
		Type:              "application",
		Scheme:            "internet-facing",
		VPCKey:            "vpc-1",
		SubnetKeys:        []string{"sub-pub"},
		SecurityGroupKeys: []string{"sg-alb"},
		Listeners: []model.LBListener{
			{LogicalKey: "alb-l-80", Port: 80, Protocol: "HTTP", DefaultTargetGroupKeys: []string{"tg-ecs"}},
		},
	}

	topo := graph.NewTopology(snap)

	t.Run("NLB without SG exposes private EC2", func(t *testing.T) {
		w := model.Workload{
			LogicalKey:     "ec2-nlb",
			CloudID:        "i-nlb-ec2",
			Kind:           "ec2",
			VPCKey:         "vpc-1",
			SubnetKeys:     []string{"sub-priv"},
			AttachedSGKeys: []string{"sg-nlb-target"},
			OriginLayer:    model.LayerDeclared,
		}
		exp := topo.ResolveWorkloadExposure(w)
		if !exp.EffectivePublic || len(exp.LoadBalancerPaths) != 1 {
			t.Fatalf("NLB exposure = %+v, want EffectivePublic=true and 1 path", exp)
		}
		p := exp.LoadBalancerPaths[0]
		if p.LoadBalancerType != "network" || len(p.ViaLBSGKeys) != 0 || p.TargetPort != 5432 || p.TargetProtocol != "tcp" {
			t.Fatalf("unexpected NLB path: %+v", p)
		}
	})

	t.Run("NLB blocked when target subnet NACL only allows VPC CIDR", func(t *testing.T) {
		w := model.Workload{
			LogicalKey:     "ec2-nlb-blocked",
			CloudID:        "i-nlb-blocked",
			Kind:           "ec2",
			VPCKey:         "vpc-1",
			SubnetKeys:     []string{"sub-priv-nacl"},
			AttachedSGKeys: []string{"sg-nlb-target"},
			OriginLayer:    model.LayerDeclared,
		}
		exp := topo.ResolveWorkloadExposure(w)
		if exp.EffectivePublic || len(exp.LoadBalancerPaths) != 0 {
			t.Fatalf("NLB NACL-blocked exposure = %+v, want EffectivePublic=false and 0 paths", exp)
		}
	})

	t.Run("ECS Fargate service exposed directly via assign_public_ip", func(t *testing.T) {
		w := model.Workload{
			LogicalKey:        "tf:aws_ecs_service.public",
			Kind:              "ecs",
			VPCKey:            "vpc-1",
			SubnetKeys:        []string{"sub-pub"},
			AssociatePublicIP: boolPtr(true),
			OriginLayer:       model.LayerDeclared,
		}
		exp := topo.ResolveWorkloadExposure(w)
		if !exp.HasPublicSubnet || !exp.HasPublicAddressing || !exp.EffectivePublic {
			t.Fatalf("direct public ECS exposure = %+v, want EffectivePublic=true", exp)
		}
		if !containsString(exp.PublicAddressingReasons, "associate_public_ip_address") {
			t.Fatalf("reasons = %v, want associate_public_ip_address", exp.PublicAddressingReasons)
		}
	})

	t.Run("private ECS Fargate service exposed via ALB and ContainerPorts fallback", func(t *testing.T) {
		w := model.Workload{
			LogicalKey:        "tf:aws_ecs_service.behind_alb",
			CloudID:           "arn:aws:ecs:us-east-1:123:service/prod/api",
			Kind:              "ecs",
			VPCKey:            "vpc-1",
			SubnetKeys:        []string{"sub-priv"},
			AttachedSGKeys:    []string{"sg-ecs"},
			AssociatePublicIP: boolPtr(false),
			TargetGroupKeys:   []string{"arn:aws:elasticloadbalancing:us-east-1:123:targetgroup/ecs/1"},
			ContainerPorts:    []int{3000},
			OriginLayer:       model.LayerDeclared,
		}
		exp := topo.ResolveWorkloadExposure(w)
		if exp.HasPublicSubnet {
			t.Fatalf("HasPublicSubnet = true, want false")
		}
		if !exp.HasPublicAddressing || !exp.EffectivePublic || len(exp.LoadBalancerPaths) != 1 {
			t.Fatalf("ECS ALB exposure = %+v, want EffectivePublic=true and 1 path", exp)
		}
		if !containsString(exp.PublicAddressingReasons, "load_balancer_exposure") {
			t.Fatalf("reasons = %v, want load_balancer_exposure", exp.PublicAddressingReasons)
		}
		if exp.LoadBalancerPaths[0].TargetPort != 3000 || exp.LoadBalancerPaths[0].LoadBalancerKey != "alb-ecs" {
			t.Fatalf("ECS LB path = %+v, want TargetPort=3000 LoadBalancerKey=alb-ecs", exp.LoadBalancerPaths[0])
		}
	})
}

func TestEKSPublicEndpointExposure(t *testing.T) {
	snap := model.NewLayerSnapshot(model.LayerDeclared)
	snap.VPCs["vpc-1"] = &model.VPC{LogicalKey: "vpc-1", CloudID: "vpc-1"}
	snap.Subnets["sub-priv"] = &model.Subnet{LogicalKey: "sub-priv", CloudID: "subnet-priv", VPCKey: "vpc-1"}
	snap.RouteTables["rtb-priv"] = &model.RouteTable{
		LogicalKey: "rtb-priv",
		VPCKey:     "vpc-1",
		IsMain:     true,
		Routes:     []model.Route{{DestinationCIDR: "10.0.0.0/16", GatewayID: "local", State: "active"}},
	}
	topo := graph.NewTopology(snap)

	cases := []struct {
		name                 string
		endpointPublicAccess bool
		publicAccessCIDRs    []string
		wantPublic           bool
	}{
		{
			name:                 "default empty public_access_cidrs implies 0.0.0.0/0",
			endpointPublicAccess: true,
			publicAccessCIDRs:    nil,
			wantPublic:           true,
		},
		{
			name:                 "explicit 0.0.0.0/0 is public",
			endpointPublicAccess: true,
			publicAccessCIDRs:    []string{"0.0.0.0/0"},
			wantPublic:           true,
		},
		{
			name:                 "restricted corporate public CIDR is still public",
			endpointPublicAccess: true,
			publicAccessCIDRs:    []string{"203.0.113.0/24"},
			wantPublic:           true,
		},
		{
			name:                 "private-only CIDRs are not public",
			endpointPublicAccess: true,
			publicAccessCIDRs:    []string{"10.0.0.0/8", "192.168.0.0/16"},
			wantPublic:           false,
		},
		{
			name:                 "endpoint public access disabled is not public",
			endpointPublicAccess: false,
			publicAccessCIDRs:    []string{"0.0.0.0/0"},
			wantPublic:           false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			exp := topo.ResolveWorkloadExposure(model.Workload{
				LogicalKey:           "tf:aws_eks_cluster.main",
				Kind:                 "eks",
				VPCKey:               "vpc-1",
				SubnetKeys:           []string{"sub-priv"},
				EndpointPublicAccess: tc.endpointPublicAccess,
				PublicAccessCIDRs:    tc.publicAccessCIDRs,
				OriginLayer:          model.LayerDeclared,
			})
			if exp.EffectivePublic != tc.wantPublic || exp.HasPublicAddressing != tc.wantPublic {
				t.Fatalf("exposure = %+v, want EffectivePublic=%v HasPublicAddressing=%v", exp, tc.wantPublic, tc.wantPublic)
			}
			if tc.wantPublic && !containsString(exp.PublicAddressingReasons, "eks_endpoint_public_access") {
				t.Fatalf("reasons = %v, want eks_endpoint_public_access", exp.PublicAddressingReasons)
			}
			if !tc.wantPublic && len(exp.PublicAddressingReasons) != 0 {
				t.Fatalf("reasons = %v, want empty", exp.PublicAddressingReasons)
			}
		})
	}
}
