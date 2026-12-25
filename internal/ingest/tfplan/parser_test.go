package tfplan_test

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/alexno10/TerraTrack/internal/graph"
	"github.com/alexno10/TerraTrack/internal/ingest/tfplan"
	"github.com/alexno10/TerraTrack/internal/model"
)

func TestFreshPlanAfterUnknownResolution(t *testing.T) {
	const planJSON = `{
		"format_version": "1.2",
		"terraform_version": "1.9.0",
		"planned_values": {
			"root_module": {
				"resources": [
					{
						"address": "aws_vpc.main",
						"mode": "managed",
						"type": "aws_vpc",
						"name": "main",
						"values": {
							"cidr_block": "10.0.0.0/16"
						}
					},
					{
						"address": "aws_subnet.pub",
						"mode": "managed",
						"type": "aws_subnet",
						"name": "pub",
						"values": {
							"cidr_block": "10.0.1.0/24",
							"availability_zone": "us-east-1a",
							"map_public_ip_on_launch": true
						}
					},
					{
						"address": "aws_internet_gateway.igw",
						"mode": "managed",
						"type": "aws_internet_gateway",
						"name": "igw",
						"values": {}
					},
					{
						"address": "aws_route_table.pub",
						"mode": "managed",
						"type": "aws_route_table",
						"name": "pub",
						"values": {
							"route": [
								{
									"cidr_block": "0.0.0.0/0"
								}
							]
						}
					},
					{
						"address": "aws_route_table_association.pub",
						"mode": "managed",
						"type": "aws_route_table_association",
						"name": "pub",
						"values": {}
					},
					{
						"address": "aws_security_group.db",
						"mode": "managed",
						"type": "aws_security_group",
						"name": "db",
						"values": {
							"name": "db-sg"
						}
					},
					{
						"address": "aws_vpc_security_group_ingress_rule.db_pg",
						"mode": "managed",
						"type": "aws_vpc_security_group_ingress_rule",
						"name": "db_pg",
						"values": {
							"ip_protocol": "tcp",
							"from_port": 5432,
							"to_port": 5432,
							"cidr_ipv4": "0.0.0.0/0"
						}
					},
					{
						"address": "aws_db_subnet_group.db",
						"mode": "managed",
						"type": "aws_db_subnet_group",
						"name": "db",
						"values": {
							"name": "app-db-subnets"
						}
					},
					{
						"address": "aws_db_instance.db",
						"mode": "managed",
						"type": "aws_db_instance",
						"name": "db",
						"values": {
							"identifier": "orders-db",
							"publicly_accessible": true,
							"port": 5432,
							"engine": "postgres"
						}
					}
				]
			}
		},
		"resource_changes": [
			{
				"address": "aws_vpc.main",
				"mode": "managed",
				"type": "aws_vpc",
				"name": "main",
				"change": {
					"actions": ["create"],
					"before": null,
					"after": {"cidr_block": "10.0.0.0/16"},
					"after_unknown": {"id": true}
				}
			},
			{
				"address": "aws_subnet.pub",
				"mode": "managed",
				"type": "aws_subnet",
				"name": "pub",
				"change": {
					"actions": ["create"],
					"before": null,
					"after": {"cidr_block": "10.0.1.0/24"},
					"after_unknown": {"id": true, "vpc_id": true}
				}
			},
			{
				"address": "aws_internet_gateway.igw",
				"mode": "managed",
				"type": "aws_internet_gateway",
				"name": "igw",
				"change": {
					"actions": ["create"],
					"before": null,
					"after": {},
					"after_unknown": {"id": true, "vpc_id": true}
				}
			},
			{
				"address": "aws_route_table.pub",
				"mode": "managed",
				"type": "aws_route_table",
				"name": "pub",
				"change": {
					"actions": ["create"],
					"before": null,
					"after": {"route": [{"cidr_block": "0.0.0.0/0"}]},
					"after_unknown": {"id": true, "vpc_id": true, "route": [{"gateway_id": true}]}
				}
			},
			{
				"address": "aws_route_table_association.pub",
				"mode": "managed",
				"type": "aws_route_table_association",
				"name": "pub",
				"change": {
					"actions": ["create"],
					"before": null,
					"after": {},
					"after_unknown": {"id": true, "subnet_id": true, "route_table_id": true}
				}
			},
			{
				"address": "aws_security_group.db",
				"mode": "managed",
				"type": "aws_security_group",
				"name": "db",
				"change": {
					"actions": ["create"],
					"before": null,
					"after": {"name": "db-sg"},
					"after_unknown": {"id": true, "vpc_id": true}
				}
			},
			{
				"address": "aws_vpc_security_group_ingress_rule.db_pg",
				"mode": "managed",
				"type": "aws_vpc_security_group_ingress_rule",
				"name": "db_pg",
				"change": {
					"actions": ["create"],
					"before": null,
					"after": {"ip_protocol": "tcp", "from_port": 5432, "to_port": 5432, "cidr_ipv4": "0.0.0.0/0"},
					"after_unknown": {"id": true, "security_group_id": true}
				}
			},
			{
				"address": "aws_db_subnet_group.db",
				"mode": "managed",
				"type": "aws_db_subnet_group",
				"name": "db",
				"change": {
					"actions": ["create"],
					"before": null,
					"after": {"name": "app-db-subnets"},
					"after_unknown": {"id": true, "subnet_ids": true}
				}
			},
			{
				"address": "aws_db_instance.db",
				"mode": "managed",
				"type": "aws_db_instance",
				"name": "db",
				"change": {
					"actions": ["create"],
					"before": null,
					"after": {"identifier": "orders-db", "publicly_accessible": true, "port": 5432},
					"after_unknown": {"id": true, "vpc_security_group_ids": true, "db_subnet_group_name": true}
				}
			}
		],
		"configuration": {
			"provider_config": {
				"aws": {
					"name": "aws",
					"expressions": {
						"region": {"constant_value": "us-east-1"}
					}
				}
			},
			"root_module": {
				"resources": [
					{
						"address": "aws_subnet.pub",
						"mode": "managed",
						"type": "aws_subnet",
						"name": "pub",
						"expressions": {
							"vpc_id": {"references": ["aws_vpc.main.id", "aws_vpc.main"]}
						}
					},
					{
						"address": "aws_internet_gateway.igw",
						"mode": "managed",
						"type": "aws_internet_gateway",
						"name": "igw",
						"expressions": {
							"vpc_id": {"references": ["aws_vpc.main.id", "aws_vpc.main"]}
						}
					},
					{
						"address": "aws_route_table.pub",
						"mode": "managed",
						"type": "aws_route_table",
						"name": "pub",
						"expressions": {
							"vpc_id": {"references": ["aws_vpc.main.id", "aws_vpc.main"]},
							"route": [
								{
									"cidr_block": {"constant_value": "0.0.0.0/0"},
									"gateway_id": {"references": ["aws_internet_gateway.igw.id", "aws_internet_gateway.igw"]}
								}
							]
						}
					},
					{
						"address": "aws_route_table_association.pub",
						"mode": "managed",
						"type": "aws_route_table_association",
						"name": "pub",
						"expressions": {
							"subnet_id": {"references": ["aws_subnet.pub.id", "aws_subnet.pub"]},
							"route_table_id": {"references": ["aws_route_table.pub.id", "aws_route_table.pub"]}
						}
					},
					{
						"address": "aws_security_group.db",
						"mode": "managed",
						"type": "aws_security_group",
						"name": "db",
						"expressions": {
							"vpc_id": {"references": ["aws_vpc.main.id", "aws_vpc.main"]}
						}
					},
					{
						"address": "aws_vpc_security_group_ingress_rule.db_pg",
						"mode": "managed",
						"type": "aws_vpc_security_group_ingress_rule",
						"name": "db_pg",
						"expressions": {
							"security_group_id": {"references": ["aws_security_group.db.id", "aws_security_group.db"]}
						}
					},
					{
						"address": "aws_db_subnet_group.db",
						"mode": "managed",
						"type": "aws_db_subnet_group",
						"name": "db",
						"expressions": {
							"subnet_ids": {"references": ["aws_subnet.pub.id", "aws_subnet.pub"]}
						}
					},
					{
						"address": "aws_db_instance.db",
						"mode": "managed",
						"type": "aws_db_instance",
						"name": "db",
						"expressions": {
							"db_subnet_group_name": {"references": ["aws_db_subnet_group.db.name", "aws_db_subnet_group.db"]},
							"vpc_security_group_ids": {"references": ["aws_security_group.db.id", "aws_security_group.db"]}
						}
					}
				]
			}
		}
	}`

	bundle, err := tfplan.Parse(strings.NewReader(planJSON))
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	if bundle.Region != "us-east-1" {
		t.Errorf("Region = %q, want us-east-1", bundle.Region)
	}
	if bundle.Declared == nil {
		t.Fatal("Declared snapshot is nil")
	}

	rds := bundle.Declared.Workloads["orders-db"]
	if rds == nil {
		t.Fatalf("expected RDS workload 'orders-db', got keys %v", mapKeys(bundle.Declared.Workloads))
	}
	if rds.DBSubnetGroupName != "app-db-subnets" {
		t.Errorf("DBSubnetGroupName = %q, want app-db-subnets", rds.DBSubnetGroupName)
	}
	if !slices.Contains(rds.AttachedSGKeys, "tf:aws_security_group.db") {
		t.Errorf("AttachedSGKeys = %v, want tf:aws_security_group.db", rds.AttachedSGKeys)
	}

	topo := graph.NewTopology(bundle.Declared)
	exp := topo.ResolveWorkloadExposure(*rds)
	if !exp.EffectivePublic {
		t.Fatalf("EffectivePublic = false, want true (exposure=%+v)", exp)
	}

	sg := bundle.Declared.SecurityGroups["tf:aws_security_group.db"]
	if sg == nil {
		t.Fatalf("expected SG 'tf:aws_security_group.db', got keys %v", mapKeys(bundle.Declared.SecurityGroups))
	}
	if len(sg.IngressRules) != 1 {
		t.Fatalf("len(sg.IngressRules) = %d, want 1", len(sg.IngressRules))
	}
	rule := sg.IngressRules[0]
	if !rule.Covers("tcp", 5432) || rule.TargetType != "cidr_v4" || rule.CanonicalTarget != "0.0.0.0/0" {
		t.Errorf("unexpected ingress rule: %+v", rule)
	}
	if rule.OriginLayer != model.LayerDeclared {
		t.Errorf("rule.OriginLayer = %q, want %q", rule.OriginLayer, model.LayerDeclared)
	}
}

func TestDeletedAndReplacedResources(t *testing.T) {
	const planJSON = `{
		"format_version": "1.2",
		"planned_values": {
			"root_module": {
				"resources": [
					{
						"address": "aws_subnet.pub",
						"mode": "managed",
						"type": "aws_subnet",
						"name": "pub",
						"values": {
							"cidr_block": "10.0.1.0/24",
							"map_public_ip_on_launch": true
						}
					},
					{
						"address": "aws_instance.deleted_web",
						"mode": "managed",
						"type": "aws_instance",
						"name": "deleted_web",
						"values": {
							"id": "i-deleted01",
							"subnet_id": "subnet-old"
						}
					},
					{
						"address": "aws_instance.replaced_api",
						"mode": "managed",
						"type": "aws_instance",
						"name": "replaced_api",
						"values": {
							"associate_public_ip_address": true
						}
					}
				]
			}
		},
		"prior_state": {
			"format_version": "1.0",
			"values": {
				"root_module": {
					"resources": [
						{
							"address": "aws_instance.deleted_web",
							"mode": "managed",
							"type": "aws_instance",
							"name": "deleted_web",
							"values": {
								"id": "i-deleted01",
								"subnet_id": "subnet-old"
							}
						},
						{
							"address": "aws_instance.replaced_api",
							"mode": "managed",
							"type": "aws_instance",
							"name": "replaced_api",
							"values": {
								"id": "i-oldapi01",
								"subnet_id": "subnet-old"
							}
						}
					]
				}
			}
		},
		"resource_changes": [
			{
				"address": "aws_subnet.pub",
				"mode": "managed",
				"type": "aws_subnet",
				"name": "pub",
				"change": {
					"actions": ["create"],
					"before": null,
					"after": {"cidr_block": "10.0.1.0/24"},
					"after_unknown": {"id": true}
				}
			},
			{
				"address": "aws_instance.deleted_web",
				"mode": "managed",
				"type": "aws_instance",
				"name": "deleted_web",
				"change": {
					"actions": ["delete"],
					"before": {"id": "i-deleted01", "subnet_id": "subnet-old"},
					"after": null,
					"after_unknown": {}
				}
			},
			{
				"address": "aws_instance.replaced_api",
				"mode": "managed",
				"type": "aws_instance",
				"name": "replaced_api",
				"change": {
					"actions": ["delete", "create"],
					"before": {"id": "i-oldapi01", "subnet_id": "subnet-old"},
					"after": {"associate_public_ip_address": true},
					"after_unknown": {"id": true, "subnet_id": true}
				}
			}
		],
		"configuration": {
			"root_module": {
				"resources": [
					{
						"address": "aws_instance.replaced_api",
						"mode": "managed",
						"type": "aws_instance",
						"name": "replaced_api",
						"expressions": {
							"subnet_id": {"references": ["aws_subnet.pub.id", "aws_subnet.pub"]}
						}
					}
				]
			}
		}
	}`

	bundle, err := tfplan.Parse(strings.NewReader(planJSON))
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	if len(bundle.Declared.Workloads) != 1 {
		t.Fatalf("len(Declared.Workloads) = %d, want 1 (keys=%v)", len(bundle.Declared.Workloads), mapKeys(bundle.Declared.Workloads))
	}
	if _, exists := bundle.Declared.Workloads["i-deleted01"]; exists {
		t.Errorf("deleted EC2 must not exist in Declared.Workloads")
	}
	replaced := bundle.Declared.Workloads["tf:aws_instance.replaced_api"]
	if replaced == nil {
		t.Fatalf("expected replaced EC2 'tf:aws_instance.replaced_api', got %v", mapKeys(bundle.Declared.Workloads))
	}
	if !slices.Equal(replaced.SubnetKeys, []string{"tf:aws_subnet.pub"}) {
		t.Errorf("replaced.SubnetKeys = %v, want [tf:aws_subnet.pub]", replaced.SubnetKeys)
	}

	if bundle.PriorState == nil || bundle.PriorState.Workloads["i-deleted01"] == nil {
		t.Errorf("expected deleted EC2 to remain in PriorState")
	}

	byAddr := make(map[string]tfplan.ResourceChange)
	for _, ch := range bundle.Changes {
		byAddr[ch.Address] = ch
	}
	delCh, ok := byAddr["aws_instance.deleted_web"]
	if !ok || delCh.Before["id"] != "i-deleted01" {
		t.Errorf("unexpected deleted change: %+v (found=%v)", delCh, ok)
	}
	repCh, ok := byAddr["aws_instance.replaced_api"]
	if !ok || repCh.Before["id"] != "i-oldapi01" {
		t.Errorf("unexpected replaced change: %+v (found=%v)", repCh, ok)
	}
}

func TestChildModulesAndIndexedResources(t *testing.T) {
	const planJSON = `{
		"format_version": "1.2",
		"planned_values": {
			"root_module": {
				"child_modules": [
					{
						"address": "module.net",
						"resources": [
							{
								"address": "module.net.aws_vpc.main",
								"mode": "managed",
								"type": "aws_vpc",
								"name": "main",
								"values": {"cidr_block": "10.1.0.0/16"}
							},
							{
								"address": "module.net.aws_subnet.pub[0]",
								"mode": "managed",
								"type": "aws_subnet",
								"name": "pub",
								"index": 0,
								"values": {"cidr_block": "10.1.1.0/24"}
							},
							{
								"address": "module.net.aws_security_group.db",
								"mode": "managed",
								"type": "aws_security_group",
								"name": "db",
								"values": {"name": "mod-db-sg"}
							},
							{
								"address": "module.net.aws_security_group_rule.ing[\"pg\"]",
								"mode": "managed",
								"type": "aws_security_group_rule",
								"name": "ing",
								"index": "pg",
								"values": {
									"type": "ingress",
									"protocol": "tcp",
									"from_port": 5432,
									"to_port": 5432,
									"cidr_blocks": ["0.0.0.0/0", "10.0.0.0/8"]
								}
							}
						]
					}
				]
			}
		},
		"resource_changes": [
			{
				"address": "module.net.aws_subnet.pub[0]",
				"mode": "managed",
				"type": "aws_subnet",
				"name": "pub",
				"index": 0,
				"change": {
					"actions": ["create"],
					"after_unknown": {"id": true, "vpc_id": true}
				}
			},
			{
				"address": "module.net.aws_security_group.db",
				"mode": "managed",
				"type": "aws_security_group",
				"name": "db",
				"change": {
					"actions": ["create"],
					"after_unknown": {"id": true, "vpc_id": true}
				}
			},
			{
				"address": "module.net.aws_security_group_rule.ing[\"pg\"]",
				"mode": "managed",
				"type": "aws_security_group_rule",
				"name": "ing",
				"index": "pg",
				"change": {
					"actions": ["create"],
					"after_unknown": {"id": true, "security_group_id": true}
				}
			}
		],
		"configuration": {
			"root_module": {
				"module_calls": {
					"net": {
						"module": {
							"resources": [
								{
									"address": "aws_subnet.pub",
									"mode": "managed",
									"type": "aws_subnet",
									"name": "pub",
									"expressions": {
										"vpc_id": {"references": ["aws_vpc.main.id", "aws_vpc.main"]}
									}
								},
								{
									"address": "aws_security_group.db",
									"mode": "managed",
									"type": "aws_security_group",
									"name": "db",
									"expressions": {
										"vpc_id": {"references": ["aws_vpc.main.id", "aws_vpc.main"]}
									}
								},
								{
									"address": "aws_security_group_rule.ing",
									"mode": "managed",
									"type": "aws_security_group_rule",
									"name": "ing",
									"expressions": {
										"security_group_id": {"references": ["aws_security_group.db.id", "aws_security_group.db"]}
									}
								}
							]
						}
					}
				}
			}
		}
	}`

	bundle, err := tfplan.Parse(strings.NewReader(planJSON))
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	sub := bundle.Declared.Subnets["tf:module.net.aws_subnet.pub[0]"]
	if sub == nil {
		t.Fatalf("expected subnet tf:module.net.aws_subnet.pub[0], got %v", mapKeys(bundle.Declared.Subnets))
	}
	if sub.TerraformAddress != "module.net.aws_subnet.pub[0]" {
		t.Errorf("TerraformAddress = %q", sub.TerraformAddress)
	}
	if sub.VPCKey != "tf:module.net.aws_vpc.main" {
		t.Errorf("VPCKey = %q, want tf:module.net.aws_vpc.main", sub.VPCKey)
	}

	sg := bundle.Declared.SecurityGroups["tf:module.net.aws_security_group.db"]
	if sg == nil {
		t.Fatalf("expected SG tf:module.net.aws_security_group.db, got %v", mapKeys(bundle.Declared.SecurityGroups))
	}
	if len(sg.IngressRules) != 2 {
		t.Fatalf("len(sg.IngressRules) = %d, want 2 (%+v)", len(sg.IngressRules), sg.IngressRules)
	}
	targets := []string{sg.IngressRules[0].CanonicalTarget, sg.IngressRules[1].CanonicalTarget}
	slices.Sort(targets)
	if !slices.Equal(targets, []string{"0.0.0.0/0", "10.0.0.0/8"}) {
		t.Errorf("targets = %v, want [0.0.0.0/0 10.0.0.0/8]", targets)
	}
}

func TestInlineAndStandaloneRouteAndSGRulesAndEIP(t *testing.T) {
	const planJSON = `{
		"format_version": "1.2",
		"planned_values": {
			"root_module": {
				"resources": [
					{
						"address": "aws_vpc.main",
						"mode": "managed",
						"type": "aws_vpc",
						"name": "main",
						"values": {
							"id": "vpc-123",
							"arn": "arn:aws:ec2:us-west-2:123456789012:vpc/vpc-123",
							"cidr_block": "10.2.0.0/16"
						}
					},
					{
						"address": "aws_subnet.pub",
						"mode": "managed",
						"type": "aws_subnet",
						"name": "pub",
						"values": {
							"id": "subnet-pub",
							"vpc_id": "vpc-123",
							"cidr_block": "10.2.1.0/24"
						}
					},
					{
						"address": "aws_internet_gateway.igw",
						"mode": "managed",
						"type": "aws_internet_gateway",
						"name": "igw",
						"values": {
							"id": "igw-123",
							"vpc_id": "vpc-123"
						}
					},
					{
						"address": "aws_route_table.main_rt",
						"mode": "managed",
						"type": "aws_route_table",
						"name": "main_rt",
						"values": {
							"id": "rtb-main",
							"vpc_id": "vpc-123",
							"route": [
								{
									"cidr_block": "0.0.0.0/0",
									"gateway_id": "igw-123"
								}
							]
						}
					},
					{
						"address": "aws_route.v6",
						"mode": "managed",
						"type": "aws_route",
						"name": "v6",
						"values": {
							"route_table_id": "rtb-main",
							"destination_ipv6_cidr_block": "::/0",
							"gateway_id": "igw-123"
						}
					},
					{
						"address": "aws_main_route_table_association.main",
						"mode": "managed",
						"type": "aws_main_route_table_association",
						"name": "main",
						"values": {
							"vpc_id": "vpc-123",
							"route_table_id": "rtb-main"
						}
					},
					{
						"address": "aws_security_group.app",
						"mode": "managed",
						"type": "aws_security_group",
						"name": "app",
						"values": {
							"id": "sg-app",
							"vpc_id": "vpc-123",
							"name": "app-sg",
							"ingress": [
								{
									"protocol": "6",
									"from_port": 443,
									"to_port": 443,
									"cidr_blocks": ["10.2.0.0/16"],
									"self": true
								},
								{
									"protocol": "tcp",
									"from_port": 22,
									"to_port": 22,
									"ipv6_cidr_blocks": ["::/0"],
									"prefix_list_ids": ["pl-123456"]
								}
							]
						}
					},
					{
						"address": "aws_instance.app",
						"mode": "managed",
						"type": "aws_instance",
						"name": "app",
						"values": {
							"id": "i-app01",
							"subnet_id": "subnet-pub",
							"vpc_security_group_ids": ["sg-app"],
							"associate_public_ip_address": false
						}
					},
					{
						"address": "aws_eip.app",
						"mode": "managed",
						"type": "aws_eip",
						"name": "app",
						"values": {
							"id": "eipalloc-1",
							"public_ip": "203.0.113.10"
						}
					},
					{
						"address": "aws_eip_association.app",
						"mode": "managed",
						"type": "aws_eip_association",
						"name": "app",
						"values": {
							"id": "eipassoc-1",
							"allocation_id": "eipalloc-1",
							"instance_id": "i-app01"
						}
					}
				]
			}
		},
		"prior_state": {
			"format_version": "1.0",
			"values": {
				"root_module": {
					"resources": [
						{
							"address": "aws_security_group.app",
							"mode": "managed",
							"type": "aws_security_group",
							"name": "app",
							"values": {
								"id": "sg-app",
								"vpc_id": "vpc-123",
								"name": "app-sg",
								"ingress": [
									{
										"protocol": "tcp",
										"from_port": 22,
										"to_port": 22,
										"cidr_blocks": ["0.0.0.0/0"]
									}
								]
							}
						}
					]
				}
			}
		}
	}`

	bundle, err := tfplan.Parse(strings.NewReader(planJSON))
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	if bundle.AccountID != "123456789012" || bundle.Region != "us-west-2" {
		t.Errorf("metadata = (%q, %q), want (123456789012, us-west-2)", bundle.AccountID, bundle.Region)
	}

	rt := bundle.Declared.RouteTables["rtb-main"]
	if rt == nil || !rt.IsMain {
		t.Fatalf("expected main route table rtb-main, got %+v", rt)
	}
	if len(rt.Routes) != 2 {
		t.Fatalf("len(rt.Routes) = %d, want 2 (%+v)", len(rt.Routes), rt.Routes)
	}

	sg := bundle.Declared.SecurityGroups["sg-app"]
	if sg == nil || len(sg.IngressRules) != 4 {
		t.Fatalf("expected 4 flattened ingress rules, got %+v", sg)
	}
	foundSelf := false
	foundPrefix := false
	for _, r := range sg.IngressRules {
		if r.TargetType == "source_sg" && r.CanonicalTarget == "sg-app" && r.Covers("tcp", 443) {
			foundSelf = true
		}
		if r.TargetType == "prefix_list" && r.CanonicalTarget == "pl-123456" && r.Covers("tcp", 22) {
			foundPrefix = true
		}
	}
	if !foundSelf || !foundPrefix {
		t.Errorf("expected self and prefix_list rules, got %+v", sg.IngressRules)
	}

	inst := bundle.Declared.Workloads["i-app01"]
	if inst == nil {
		t.Fatal("missing instance i-app01")
	}
	if inst.VPCKey != "vpc-123" {
		t.Errorf("inst.VPCKey = %q, want vpc-123 (inferred from subnet)", inst.VPCKey)
	}
	if inst.AssociatePublicIP == nil || *inst.AssociatePublicIP {
		t.Errorf("inst.AssociatePublicIP = %v, want explicit false", inst.AssociatePublicIP)
	}

	eip := bundle.Declared.EIPs["eipalloc-1"]
	if eip == nil || eip.InstanceKey != "i-app01" {
		t.Fatalf("unexpected EIP: %+v", eip)
	}

	topo := graph.NewTopology(bundle.Declared)
	exp := topo.ResolveWorkloadExposure(*inst)
	if !exp.EffectivePublic || !slices.Contains(exp.PublicAddressingReasons, "eip_association") {
		t.Errorf("expected EffectivePublic via main RT + EIP, got %+v", exp)
	}

	if bundle.PriorState == nil {
		t.Fatal("PriorState is nil")
	}
	priorSG := bundle.PriorState.SecurityGroups["sg-app"]
	if priorSG == nil || len(priorSG.IngressRules) != 1 || priorSG.IngressRules[0].OriginLayer != model.LayerState {
		t.Fatalf("unexpected PriorState SG: %+v", priorSG)
	}
}

func TestMalformedPlanJSONReturnsError(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{"invalid json", `{not-json`},
		{"missing format_version", `{"planned_values":{}}`},
		{"empty input", ``},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := tfplan.Parse(strings.NewReader(tc.body)); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

func TestIPv6EgressOnlyIGWProtocolAllAndCloudIDMaps(t *testing.T) {
	const planJSON = `{
		"format_version": "1.2",
		"planned_values": {
			"root_module": {
				"resources": [
					{
						"address": "aws_vpc.v",
						"mode": "managed",
						"type": "aws_vpc",
						"name": "v",
						"values": {"id": "vpc-v6", "cidr_block": "10.9.0.0/16"}
					},
					{
						"address": "aws_subnet.priv",
						"mode": "managed",
						"type": "aws_subnet",
						"name": "priv",
						"values": {"id": "subnet-v6", "vpc_id": "vpc-v6", "cidr_block": "10.9.1.0/24", "assign_ipv6_address_on_creation": true}
					},
					{
						"address": "aws_egress_only_internet_gateway.eigw",
						"mode": "managed",
						"type": "aws_egress_only_internet_gateway",
						"name": "eigw",
						"values": {"id": "eigw-123", "vpc_id": "vpc-v6"}
					},
					{
						"address": "aws_route_table.priv",
						"mode": "managed",
						"type": "aws_route_table",
						"name": "priv",
						"values": {"id": "rtb-v6", "vpc_id": "vpc-v6"}
					},
					{
						"address": "aws_route.eigw",
						"mode": "managed",
						"type": "aws_route",
						"name": "eigw",
						"values": {
							"route_table_id": "rtb-v6",
							"destination_ipv6_cidr_block": "::/0",
							"egress_only_gateway_id": "eigw-123"
						}
					},
					{
						"address": "aws_route_table_association.priv",
						"mode": "managed",
						"type": "aws_route_table_association",
						"name": "priv",
						"values": {"subnet_id": "subnet-v6", "route_table_id": "rtb-v6"}
					},
					{
						"address": "aws_security_group.sg",
						"mode": "managed",
						"type": "aws_security_group",
						"name": "sg",
						"values": {"id": "sg-v6", "vpc_id": "vpc-v6"}
					},
					{
						"address": "aws_vpc_security_group_ingress_rule.all",
						"mode": "managed",
						"type": "aws_vpc_security_group_ingress_rule",
						"name": "all",
						"values": {
							"security_group_id": "sg-v6",
							"ip_protocol": "-1",
							"cidr_ipv4": "10.9.1.5/24"
						}
					},
					{
						"address": "aws_db_instance.orders",
						"mode": "managed",
						"type": "aws_db_instance",
						"name": "orders",
						"values": {
							"id": "db-INTERNALID123",
							"identifier": "orders-prod",
							"arn": "arn:aws:rds:eu-west-1:999888777666:db:orders-prod",
							"vpc_security_group_ids": ["sg-v6"],
							"port": 5432,
							"endpoint": "orders-prod.example.rds.amazonaws.com:5432"
						}
					}
				]
			}
		}
	}`

	dir := t.TempDir()
	path := filepath.Join(dir, "plan.json")
	if err := os.WriteFile(path, []byte(planJSON), 0o600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}

	bundle, err := tfplan.ParseFile(path)
	if err != nil {
		t.Fatalf("ParseFile() error = %v", err)
	}
	if bundle.AccountID != "999888777666" || bundle.Region != "eu-west-1" {
		t.Errorf("metadata = (%q, %q), want (999888777666, eu-west-1)", bundle.AccountID, bundle.Region)
	}
	eigw := bundle.Declared.InternetGateways["eigw-123"]
	if eigw == nil || !eigw.IsEgressOnly {
		t.Fatalf("expected egress-only IGW eigw-123, got %+v", eigw)
	}
	if graph.NewTopology(bundle.Declared).IsPublicSubnet("subnet-v6").IsPublic {
		t.Errorf("subnet routed only to eigw-123 must not be public")
	}
	sg := bundle.Declared.SecurityGroups["sg-v6"]
	if sg == nil || len(sg.IngressRules) != 1 {
		t.Fatalf("expected 1 rule on sg-v6, got %+v", sg)
	}
	r := sg.IngressRules[0]
	if r.Protocol != "all" || r.FromPort != 0 || r.ToPort != 65535 || r.CanonicalTarget != "10.9.1.0/24" {
		t.Errorf("unexpected normalized rule: %+v", r)
	}
	if bundle.AddressByCloudID["db-INTERNALID123"] != "aws_db_instance.orders" {
		t.Errorf("AddressByCloudID[id] = %q", bundle.AddressByCloudID["db-INTERNALID123"])
	}
	if bundle.AddressByCloudID["orders-prod"] != "aws_db_instance.orders" {
		t.Errorf("AddressByCloudID[identifier] = %q", bundle.AddressByCloudID["orders-prod"])
	}
	if bundle.CloudIDByAddress["aws_db_instance.orders"] != "orders-prod" {
		t.Errorf("CloudIDByAddress[orders] = %q", bundle.CloudIDByAddress["aws_db_instance.orders"])
	}
}

func TestSecurityGroupRuleScalarSourceSGID(t *testing.T) {
	const planJSON = `{
		"format_version": "1.2",
		"planned_values": {
			"root_module": {
				"resources": [
					{
						"address": "aws_security_group.db",
						"mode": "managed",
						"type": "aws_security_group",
						"name": "db",
						"values": {"id": "sg-db", "vpc_id": "vpc-1", "name": "db"}
					},
					{
						"address": "aws_security_group.app",
						"mode": "managed",
						"type": "aws_security_group",
						"name": "app",
						"values": {"vpc_id": "vpc-1", "name": "app"}
					},
					{
						"address": "aws_security_group_rule.from_known",
						"mode": "managed",
						"type": "aws_security_group_rule",
						"name": "from_known",
						"values": {
							"type": "ingress",
							"security_group_id": "sg-db",
							"protocol": "tcp",
							"from_port": 5432,
							"to_port": 5432,
							"source_security_group_id": "sg-hardcoded"
						}
					},
					{
						"address": "aws_security_group_rule.from_unknown",
						"mode": "managed",
						"type": "aws_security_group_rule",
						"name": "from_unknown",
						"values": {
							"type": "ingress",
							"security_group_id": "sg-db",
							"protocol": "tcp",
							"from_port": 5433,
							"to_port": 5433
						}
					}
				]
			}
		},
		"prior_state": {
			"format_version": "1.0",
			"values": {
				"root_module": {
					"resources": [
						{
							"address": "aws_security_group.db",
							"mode": "managed",
							"type": "aws_security_group",
							"name": "db",
							"values": {"id": "sg-db", "vpc_id": "vpc-1", "name": "db"}
						},
						{
							"address": "aws_security_group_rule.from_known",
							"mode": "managed",
							"type": "aws_security_group_rule",
							"name": "from_known",
							"values": {
								"type": "ingress",
								"security_group_id": "sg-db",
								"protocol": "tcp",
								"from_port": 5432,
								"to_port": 5432,
								"source_security_group_id": "sg-prior-src"
							}
						}
					]
				}
			}
		},
		"resource_changes": [
			{
				"address": "aws_security_group.app",
				"mode": "managed",
				"type": "aws_security_group",
				"name": "app",
				"change": {
					"actions": ["create"],
					"after_unknown": {"id": true}
				}
			},
			{
				"address": "aws_security_group_rule.from_unknown",
				"mode": "managed",
				"type": "aws_security_group_rule",
				"name": "from_unknown",
				"change": {
					"actions": ["create"],
					"after_unknown": {"id": true, "source_security_group_id": true}
				}
			}
		],
		"configuration": {
			"root_module": {
				"resources": [
					{
						"address": "aws_security_group_rule.from_unknown",
						"mode": "managed",
						"type": "aws_security_group_rule",
						"name": "from_unknown",
						"expressions": {
							"source_security_group_id": {"references": ["aws_security_group.app.id", "aws_security_group.app"]}
						}
					}
				]
			}
		}
	}`

	bundle, err := tfplan.Parse(strings.NewReader(planJSON))
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}

	declSG := bundle.Declared.SecurityGroups["sg-db"]
	if declSG == nil {
		t.Fatal("missing Declared SG sg-db")
	}
	if len(declSG.IngressRules) != 2 {
		t.Fatalf("len(Declared sg-db.IngressRules) = %d, want 2 (%+v)", len(declSG.IngressRules), declSG.IngressRules)
	}
	var gotTargets []string
	for _, r := range declSG.IngressRules {
		if r.TargetType != "source_sg" {
			t.Errorf("unexpected TargetType %q in %+v", r.TargetType, r)
		}
		gotTargets = append(gotTargets, r.CanonicalTarget)
	}
	slices.Sort(gotTargets)
	if !slices.Equal(gotTargets, []string{"sg-hardcoded", "tf:aws_security_group.app"}) {
		t.Errorf("Declared source_sg targets = %v, want [sg-hardcoded tf:aws_security_group.app]", gotTargets)
	}

	if bundle.PriorState == nil {
		t.Fatal("PriorState is nil")
	}
	priorSG := bundle.PriorState.SecurityGroups["sg-db"]
	if priorSG == nil || len(priorSG.IngressRules) != 1 {
		t.Fatalf("expected 1 PriorState rule on sg-db, got %+v", priorSG)
	}
	pr := priorSG.IngressRules[0]
	if pr.TargetType != "source_sg" || pr.CanonicalTarget != "sg-prior-src" || !pr.Covers("tcp", 5432) {
		t.Errorf("unexpected PriorState rule: %+v", pr)
	}
}

func TestCrossModuleEIPAssociationOrdering(t *testing.T) {
	const planJSON = `{
		"format_version": "1.2",
		"planned_values": {
			"root_module": {
				"resources": [
					{
						"address": "aws_eip_association.root_assoc",
						"mode": "managed",
						"type": "aws_eip_association",
						"name": "root_assoc",
						"values": {
							"id": "eipassoc-cross",
							"allocation_id": "eipalloc-child",
							"instance_id": "i-root01",
							"network_interface_id": "eni-root01"
						}
					},
					{
						"address": "aws_instance.root_vm",
						"mode": "managed",
						"type": "aws_instance",
						"name": "root_vm",
						"values": {
							"id": "i-root01",
							"subnet_id": "subnet-pub",
							"associate_public_ip_address": false
						}
					}
				],
				"child_modules": [
					{
						"address": "module.net",
						"resources": [
							{
								"address": "module.net.aws_eip.child_eip",
								"mode": "managed",
								"type": "aws_eip",
								"name": "child_eip",
								"values": {
									"id": "eipalloc-child",
									"public_ip": "198.51.100.25",
									"instance": "",
									"network_interface": ""
								}
							}
						]
					}
				]
			}
		}
	}`

	bundle, err := tfplan.Parse(strings.NewReader(planJSON))
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	eip := bundle.Declared.EIPs["eipalloc-child"]
	if eip == nil {
		t.Fatal("missing EIP eipalloc-child")
	}
	if eip.InstanceKey != "i-root01" || eip.ENIKey != "eni-root01" {
		t.Fatalf("child aws_eip overwrote root aws_eip_association links: got InstanceKey=%q ENIKey=%q, want (i-root01, eni-root01)", eip.InstanceKey, eip.ENIKey)
	}
}

func TestCloudIDMapsScopedToPrimaryTypes(t *testing.T) {
	dbRes := `{
		"address": "aws_db_instance.orders",
		"mode": "managed",
		"type": "aws_db_instance",
		"name": "orders",
		"values": {"id": "orders-db", "identifier": "orders-db", "port": 5432}
	}`
	sbgRes := `{
		"address": "aws_db_subnet_group.orders",
		"mode": "managed",
		"type": "aws_db_subnet_group",
		"name": "orders",
		"values": {"id": "orders-db", "name": "orders-db"}
	}`
	roleRes := `{
		"address": "aws_iam_role.orders",
		"mode": "managed",
		"type": "aws_iam_role",
		"name": "orders",
		"values": {"id": "orders-db", "name": "orders-db"}
	}`

	cases := []struct {
		name      string
		resources string
	}{
		{"db_first", dbRes + "," + sbgRes + "," + roleRes},
		{"non_primary_first", sbgRes + "," + roleRes + "," + dbRes},
	}

	for _, tc := range cases {
		t.Run("planned_"+tc.name, func(t *testing.T) {
			planJSON := `{"format_version":"1.2","planned_values":{"root_module":{"resources":[` + tc.resources + `]}}}`
			bundle, err := tfplan.Parse(strings.NewReader(planJSON))
			if err != nil {
				t.Fatalf("Parse() error = %v", err)
			}
			if got := bundle.AddressByCloudID["orders-db"]; got != "aws_db_instance.orders" {
				t.Fatalf("AddressByCloudID[orders-db] = %q, want aws_db_instance.orders", got)
			}
			if got := bundle.CloudIDByAddress["aws_db_instance.orders"]; got != "orders-db" {
				t.Fatalf("CloudIDByAddress[aws_db_instance.orders] = %q, want orders-db", got)
			}
			if _, exists := bundle.CloudIDByAddress["aws_db_subnet_group.orders"]; exists {
				t.Fatalf("aws_db_subnet_group.orders must not be tracked in CloudIDByAddress")
			}
			if _, exists := bundle.CloudIDByAddress["aws_iam_role.orders"]; exists {
				t.Fatalf("aws_iam_role.orders must not be tracked in CloudIDByAddress")
			}
		})
		t.Run("prior_state_"+tc.name, func(t *testing.T) {
			planJSON := `{"format_version":"1.2","prior_state":{"format_version":"1.0","values":{"root_module":{"resources":[` + tc.resources + `]}}}}`
			bundle, err := tfplan.Parse(strings.NewReader(planJSON))
			if err != nil {
				t.Fatalf("Parse() error = %v", err)
			}
			if got := bundle.AddressByCloudID["orders-db"]; got != "aws_db_instance.orders" {
				t.Fatalf("AddressByCloudID[orders-db] = %q, want aws_db_instance.orders", got)
			}
			if got := bundle.CloudIDByAddress["aws_db_instance.orders"]; got != "orders-db" {
				t.Fatalf("CloudIDByAddress[aws_db_instance.orders] = %q, want orders-db", got)
			}
			if _, exists := bundle.CloudIDByAddress["aws_db_subnet_group.orders"]; exists {
				t.Fatalf("aws_db_subnet_group.orders must not be tracked in CloudIDByAddress")
			}
			if _, exists := bundle.CloudIDByAddress["aws_iam_role.orders"]; exists {
				t.Fatalf("aws_iam_role.orders must not be tracked in CloudIDByAddress")
			}
		})
	}
}

func mapKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}
