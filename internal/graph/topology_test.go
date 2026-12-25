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
