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

func TestFreshPlanV020AfterUnknownResolution(t *testing.T) {
	const planJSON = `{
		"format_version": "1.2",
		"terraform_version": "1.9.0",
		"planned_values": {
			"root_module": {
				"resources": [
					{
						"address": "data.aws_vpc.ignored",
						"mode": "data",
						"type": "aws_vpc",
						"name": "ignored",
						"values": {
							"id": "vpc-data-ignored",
							"arn": "arn:aws:ec2:eu-central-1:999999999999:vpc/vpc-data-ignored",
							"cidr_block": "192.168.0.0/16"
						}
					},
					{
						"address": "data.aws_ec2_managed_prefix_list.cloudfront",
						"mode": "data",
						"type": "aws_ec2_managed_prefix_list",
						"name": "cloudfront",
						"values": {
							"id": "pl-cf001",
							"arn": "arn:aws:ec2:us-east-1:aws:prefix-list/pl-cf001",
							"name": "com.amazonaws.global.cloudfront.origin-facing",
							"address_family": "IPv4",
							"entries": [
								{"cidr": "120.52.22.97/27", "description": "cf-1"},
								{"cidr": "130.176.0.0/16", "description": "cf-2"}
							]
						}
					},
					{
						"address": "data.aws_prefix_list.s3",
						"mode": "data",
						"type": "aws_prefix_list",
						"name": "s3",
						"values": {
							"id": "pl-s3001",
							"name": "com.amazonaws.us-east-1.s3",
							"cidr_blocks": ["52.216.0.5/15"]
						}
					},
					{
						"address": "aws_lb_listener_rule.api",
						"mode": "managed",
						"type": "aws_lb_listener_rule",
						"name": "api",
						"values": {
							"priority": 10,
							"action": [
								{"type": "forward"},
								{
									"type": "forward",
									"forward": [
										{
											"target_group": [
												{"weight": 20}
											]
										}
									]
								}
							]
						}
					},
					{
						"address": "aws_vpc.main",
						"mode": "managed",
						"type": "aws_vpc",
						"name": "main",
						"values": {"cidr_block": "10.0.0.0/16"}
					},
					{
						"address": "aws_subnet.pub",
						"mode": "managed",
						"type": "aws_subnet",
						"name": "pub",
						"values": {"cidr_block": "10.0.1.0/24", "map_public_ip_on_launch": true}
					},
					{
						"address": "aws_subnet.priv",
						"mode": "managed",
						"type": "aws_subnet",
						"name": "priv",
						"values": {"cidr_block": "10.0.2.0/24"}
					},
					{
						"address": "aws_network_acl.custom",
						"mode": "managed",
						"type": "aws_network_acl",
						"name": "custom",
						"values": {
							"ingress": [
								{
									"rule_no": 200,
									"protocol": "6",
									"from_port": 443,
									"to_port": 443,
									"cidr_block": "10.0.1.5/24",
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
					},
					{
						"address": "aws_network_acl_rule.deny_ssh",
						"mode": "managed",
						"type": "aws_network_acl_rule",
						"name": "deny_ssh",
						"values": {
							"rule_number": 100,
							"egress": false,
							"protocol": "tcp",
							"from_port": 22,
							"to_port": 22,
							"cidr_block": "0.0.0.0/0",
							"rule_action": "DENY"
						}
					},
					{
						"address": "aws_network_acl_rule.v6_egress",
						"mode": "managed",
						"type": "aws_network_acl_rule",
						"name": "v6_egress",
						"values": {
							"rule_number": 50,
							"egress": true,
							"protocol": "tcp",
							"from_port": 443,
							"to_port": 443,
							"ipv6_cidr_block": "2001:db8::1/32",
							"rule_action": "allow"
						}
					},
					{
						"address": "aws_network_acl_association.pub",
						"mode": "managed",
						"type": "aws_network_acl_association",
						"name": "pub",
						"values": {}
					},
					{
						"address": "aws_default_network_acl.def",
						"mode": "managed",
						"type": "aws_default_network_acl",
						"name": "def",
						"values": {
							"ingress": [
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
					},
					{
						"address": "aws_ec2_managed_prefix_list.corp",
						"mode": "managed",
						"type": "aws_ec2_managed_prefix_list",
						"name": "corp",
						"values": {
							"name": "corp-ips",
							"address_family": "IPv4",
							"entry": [
								{"cidr": "198.51.100.5/24"}
							]
						}
					},
					{
						"address": "aws_ec2_managed_prefix_list_entry.extra",
						"mode": "managed",
						"type": "aws_ec2_managed_prefix_list_entry",
						"name": "extra",
						"values": {
							"cidr": "203.0.113.9/24"
						}
					},
					{
						"address": "aws_security_group.alb",
						"mode": "managed",
						"type": "aws_security_group",
						"name": "alb",
						"values": {
							"name": "alb-sg",
							"ingress": [
								{
									"protocol": "tcp",
									"from_port": 443,
									"to_port": 443
								}
							]
						}
					},
					{
						"address": "aws_security_group_rule.alb_cf",
						"mode": "managed",
						"type": "aws_security_group_rule",
						"name": "alb_cf",
						"values": {
							"type": "ingress",
							"protocol": "tcp",
							"from_port": 80,
							"to_port": 80,
							"prefix_list_ids": ["pl-cf001"]
						}
					},
					{
						"address": "aws_vpc_security_group_ingress_rule.alb_corp_v2",
						"mode": "managed",
						"type": "aws_vpc_security_group_ingress_rule",
						"name": "alb_corp_v2",
						"values": {
							"ip_protocol": "tcp",
							"from_port": 8443,
							"to_port": 8443
						}
					},
					{
						"address": "aws_lb.web",
						"mode": "managed",
						"type": "aws_lb",
						"name": "web",
						"values": {
							"name": "web-alb",
							"internal": false
						}
					},
					{
						"address": "aws_alb.internal_legacy",
						"mode": "managed",
						"type": "aws_alb",
						"name": "internal_legacy",
						"values": {
							"name": "legacy-internal",
							"internal": true,
							"subnet_mapping": [{}]
						}
					},
					{
						"address": "aws_lb.nlb",
						"mode": "managed",
						"type": "aws_lb",
						"name": "nlb",
						"values": {
							"name": "edge-nlb",
							"load_balancer_type": "network",
							"subnet_mapping": [{}]
						}
					},
					{
						"address": "aws_lb_target_group.app",
						"mode": "managed",
						"type": "aws_lb_target_group",
						"name": "app",
						"values": {
							"name": "app-tg",
							"port": 8080,
							"protocol": "http"
						}
					},
					{
						"address": "aws_alb_target_group.canary",
						"mode": "managed",
						"type": "aws_alb_target_group",
						"name": "canary",
						"values": {
							"name": "canary-tg",
							"port": 8081,
							"protocol": "HTTP",
							"target_type": "ip"
						}
					},
					{
						"address": "aws_instance.app",
						"mode": "managed",
						"type": "aws_instance",
						"name": "app",
						"values": {}
					},
					{
						"address": "aws_lb_target_group_attachment.app",
						"mode": "managed",
						"type": "aws_lb_target_group_attachment",
						"name": "app",
						"values": {
							"port": 8443
						}
					},
					{
						"address": "aws_alb_target_group_attachment.canary_ip",
						"mode": "managed",
						"type": "aws_alb_target_group_attachment",
						"name": "canary_ip",
						"values": {
							"target_id": "10.0.2.50"
						}
					},
					{
						"address": "aws_lb_listener.http",
						"mode": "managed",
						"type": "aws_lb_listener",
						"name": "http",
						"values": {
							"port": 80,
							"protocol": "http",
							"default_action": [
								{"type": "forward"}
							]
						}
					},
					{
						"address": "aws_alb_listener.weighted",
						"mode": "managed",
						"type": "aws_alb_listener",
						"name": "weighted",
						"values": {
							"port": 443,
							"protocol": "HTTPS",
							"default_action": [
								{
									"type": "forward",
									"forward": [
										{
											"target_group": [
												{"weight": 80},
												{"weight": 20}
											]
										}
									]
								}
							]
						}
					},
					{
						"address": "aws_ecs_cluster.prod",
						"mode": "managed",
						"type": "aws_ecs_cluster",
						"name": "prod",
						"values": {"name": "prod-ecs"}
					},
					{
						"address": "aws_ecs_service.api",
						"mode": "managed",
						"type": "aws_ecs_service",
						"name": "api",
						"values": {
							"name": "api-svc",
							"network_configuration": [
								{"assign_public_ip": true}
							],
							"load_balancer": [
								{"container_port": 8080}
							]
						}
					},
					{
						"address": "aws_ecs_service.worker",
						"mode": "managed",
						"type": "aws_ecs_service",
						"name": "worker",
						"values": {
							"name": "worker-svc",
							"network_configuration": {
								"assign_public_ip": false
							}
						}
					},
					{
						"address": "aws_eks_cluster.prod",
						"mode": "managed",
						"type": "aws_eks_cluster",
						"name": "prod",
						"values": {
							"name": "prod-eks",
							"vpc_config": [
								{
									"public_access_cidrs": ["203.0.113.5/24"]
								}
							]
						}
					},
					{
						"address": "aws_eks_cluster.private",
						"mode": "managed",
						"type": "aws_eks_cluster",
						"name": "private",
						"values": {
							"name": "priv-eks",
							"vpc_config": {
								"endpoint_public_access": false
							}
						}
					},
					{
						"address": "aws_eks_node_group.workers",
						"mode": "managed",
						"type": "aws_eks_node_group",
						"name": "workers",
						"values": {}
					}
				]
			}
		},
		"resource_changes": [
			{"address": "aws_vpc.main", "mode": "managed", "type": "aws_vpc", "name": "main", "change": {"actions": ["create"], "after_unknown": {"id": true, "default_network_acl_id": true}}},
			{"address": "aws_subnet.pub", "mode": "managed", "type": "aws_subnet", "name": "pub", "change": {"actions": ["create"], "after_unknown": {"id": true, "vpc_id": true}}},
			{"address": "aws_subnet.priv", "mode": "managed", "type": "aws_subnet", "name": "priv", "change": {"actions": ["create"], "after_unknown": {"id": true, "vpc_id": true}}},
			{"address": "aws_network_acl.custom", "mode": "managed", "type": "aws_network_acl", "name": "custom", "change": {"actions": ["create"], "after_unknown": {"id": true, "vpc_id": true}}},
			{"address": "aws_network_acl_rule.deny_ssh", "mode": "managed", "type": "aws_network_acl_rule", "name": "deny_ssh", "change": {"actions": ["create"], "after_unknown": {"id": true, "network_acl_id": true}}},
			{"address": "aws_network_acl_rule.v6_egress", "mode": "managed", "type": "aws_network_acl_rule", "name": "v6_egress", "change": {"actions": ["create"], "after_unknown": {"id": true, "network_acl_id": true}}},
			{"address": "aws_network_acl_association.pub", "mode": "managed", "type": "aws_network_acl_association", "name": "pub", "change": {"actions": ["create"], "after_unknown": {"id": true, "network_acl_id": true, "subnet_id": true}}},
			{"address": "aws_default_network_acl.def", "mode": "managed", "type": "aws_default_network_acl", "name": "def", "change": {"actions": ["create"], "after_unknown": {"id": true, "default_network_acl_id": true, "vpc_id": true}}},
			{"address": "aws_ec2_managed_prefix_list.corp", "mode": "managed", "type": "aws_ec2_managed_prefix_list", "name": "corp", "change": {"actions": ["create"], "after_unknown": {"id": true}}},
			{"address": "aws_ec2_managed_prefix_list_entry.extra", "mode": "managed", "type": "aws_ec2_managed_prefix_list_entry", "name": "extra", "change": {"actions": ["create"], "after_unknown": {"id": true, "prefix_list_id": true}}},
			{"address": "aws_security_group.alb", "mode": "managed", "type": "aws_security_group", "name": "alb", "change": {"actions": ["create"], "after_unknown": {"id": true, "vpc_id": true, "ingress": true}}},
			{"address": "aws_security_group_rule.alb_cf", "mode": "managed", "type": "aws_security_group_rule", "name": "alb_cf", "change": {"actions": ["create"], "after_unknown": {"id": true, "security_group_id": true}}},
			{"address": "aws_vpc_security_group_ingress_rule.alb_corp_v2", "mode": "managed", "type": "aws_vpc_security_group_ingress_rule", "name": "alb_corp_v2", "change": {"actions": ["create"], "after_unknown": {"id": true, "security_group_id": true, "prefix_list_id": true}}},
			{"address": "aws_lb.web", "mode": "managed", "type": "aws_lb", "name": "web", "change": {"actions": ["create"], "after_unknown": {"id": true, "arn": true, "subnets": true, "security_groups": true}}},
			{"address": "aws_alb.internal_legacy", "mode": "managed", "type": "aws_alb", "name": "internal_legacy", "change": {"actions": ["create"], "after_unknown": {"id": true, "arn": true, "subnet_mapping": [{"subnet_id": true}]}}},
			{"address": "aws_lb.nlb", "mode": "managed", "type": "aws_lb", "name": "nlb", "change": {"actions": ["create"], "after_unknown": {"id": true, "arn": true, "subnet_mapping": true}}},
			{"address": "aws_lb_target_group.app", "mode": "managed", "type": "aws_lb_target_group", "name": "app", "change": {"actions": ["create"], "after_unknown": {"id": true, "arn": true, "vpc_id": true}}},
			{"address": "aws_alb_target_group.canary", "mode": "managed", "type": "aws_alb_target_group", "name": "canary", "change": {"actions": ["create"], "after_unknown": {"id": true, "arn": true, "vpc_id": true}}},
			{"address": "aws_instance.app", "mode": "managed", "type": "aws_instance", "name": "app", "change": {"actions": ["create"], "after_unknown": {"id": true, "subnet_id": true}}},
			{"address": "aws_lb_target_group_attachment.app", "mode": "managed", "type": "aws_lb_target_group_attachment", "name": "app", "change": {"actions": ["create"], "after_unknown": {"id": true, "target_group_arn": true, "target_id": true}}},
			{"address": "aws_alb_target_group_attachment.canary_ip", "mode": "managed", "type": "aws_alb_target_group_attachment", "name": "canary_ip", "change": {"actions": ["create"], "after_unknown": {"id": true, "target_group_arn": true}}},
			{"address": "aws_lb_listener.http", "mode": "managed", "type": "aws_lb_listener", "name": "http", "change": {"actions": ["create"], "after_unknown": {"id": true, "arn": true, "load_balancer_arn": true, "default_action": [{"target_group_arn": true}]}}},
			{"address": "aws_alb_listener.weighted", "mode": "managed", "type": "aws_alb_listener", "name": "weighted", "change": {"actions": ["create"], "after_unknown": {"id": true, "arn": true, "load_balancer_arn": true, "default_action": true}}},
			{"address": "aws_lb_listener_rule.api", "mode": "managed", "type": "aws_lb_listener_rule", "name": "api", "change": {"actions": ["create"], "after_unknown": {"id": true, "arn": true, "listener_arn": true, "action": true}}},
			{"address": "aws_ecs_cluster.prod", "mode": "managed", "type": "aws_ecs_cluster", "name": "prod", "change": {"actions": ["create"], "after_unknown": {"id": true}}},
			{"address": "aws_ecs_service.api", "mode": "managed", "type": "aws_ecs_service", "name": "api", "change": {"actions": ["create"], "after_unknown": {"id": true, "cluster": true, "network_configuration": true, "load_balancer": [{"target_group_arn": true}]}}},
			{"address": "aws_ecs_service.worker", "mode": "managed", "type": "aws_ecs_service", "name": "worker", "change": {"actions": ["create"], "after_unknown": {"id": true, "network_configuration": {"security_groups": true}}}},
			{"address": "aws_eks_cluster.prod", "mode": "managed", "type": "aws_eks_cluster", "name": "prod", "change": {"actions": ["create"], "after_unknown": {"id": true, "vpc_config": [{"subnet_ids": true, "security_group_ids": true, "vpc_id": true}]}}},
			{"address": "aws_eks_cluster.private", "mode": "managed", "type": "aws_eks_cluster", "name": "private", "change": {"actions": ["create"], "after_unknown": {"id": true, "vpc_config": {"subnet_ids": true}}}},
			{"address": "aws_eks_node_group.workers", "mode": "managed", "type": "aws_eks_node_group", "name": "workers", "change": {"actions": ["create"], "after_unknown": {"id": true, "cluster_name": true, "subnet_ids": true}}}
		],
		"configuration": {
			"root_module": {
				"resources": [
					{"address": "aws_subnet.pub", "expressions": {"vpc_id": {"references": ["aws_vpc.main.id", "aws_vpc.main"]}}},
					{"address": "aws_subnet.priv", "expressions": {"vpc_id": {"references": ["aws_vpc.main.id", "aws_vpc.main"]}}},
					{"address": "aws_network_acl.custom", "expressions": {"vpc_id": {"references": ["aws_vpc.main.id", "aws_vpc.main"]}}},
					{"address": "aws_network_acl_rule.deny_ssh", "expressions": {"network_acl_id": {"references": ["aws_network_acl.custom.id", "aws_network_acl.custom"]}}},
					{"address": "aws_network_acl_rule.v6_egress", "expressions": {"network_acl_id": {"references": ["aws_network_acl.custom.id", "aws_network_acl.custom"]}}},
					{"address": "aws_network_acl_association.pub", "expressions": {"network_acl_id": {"references": ["aws_network_acl.custom.id", "aws_network_acl.custom"]}, "subnet_id": {"references": ["aws_subnet.pub.id", "aws_subnet.pub"]}}},
					{"address": "aws_default_network_acl.def", "expressions": {"default_network_acl_id": {"references": ["aws_vpc.main.default_network_acl_id", "aws_vpc.main"]}}},
					{"address": "aws_ec2_managed_prefix_list_entry.extra", "expressions": {"prefix_list_id": {"references": ["aws_ec2_managed_prefix_list.corp.id", "aws_ec2_managed_prefix_list.corp"]}}},
					{
						"address": "aws_security_group.alb",
						"expressions": {
							"vpc_id": {"references": ["aws_vpc.main.id", "aws_vpc.main"]},
							"ingress": [
								{
									"protocol": {"constant_value": "tcp"},
									"from_port": {"constant_value": 443},
									"to_port": {"constant_value": 443},
									"prefix_list_ids": {"references": ["aws_ec2_managed_prefix_list.corp.id", "aws_ec2_managed_prefix_list.corp"]}
								}
							]
						}
					},
					{"address": "aws_security_group_rule.alb_cf", "expressions": {"security_group_id": {"references": ["aws_security_group.alb.id", "aws_security_group.alb"]}}},
					{"address": "aws_vpc_security_group_ingress_rule.alb_corp_v2", "expressions": {"security_group_id": {"references": ["aws_security_group.alb.id", "aws_security_group.alb"]}, "prefix_list_id": {"references": ["aws_ec2_managed_prefix_list.corp.id", "aws_ec2_managed_prefix_list.corp"]}}},
					{"address": "aws_lb.web", "expressions": {"subnets": {"references": ["aws_subnet.pub.id", "aws_subnet.pub"]}, "security_groups": {"references": ["aws_security_group.alb.id", "aws_security_group.alb"]}}},
					{"address": "aws_alb.internal_legacy", "expressions": {"subnet_mapping": [{"subnet_id": {"references": ["aws_subnet.priv.id", "aws_subnet.priv"]}}]}},
					{"address": "aws_lb.nlb", "expressions": {"subnet_mapping": [{"subnet_id": {"references": ["aws_subnet.pub.id", "aws_subnet.pub"]}}]}},
					{"address": "aws_lb_target_group.app", "expressions": {"vpc_id": {"references": ["aws_vpc.main.id", "aws_vpc.main"]}}},
					{"address": "aws_alb_target_group.canary", "expressions": {"vpc_id": {"references": ["aws_vpc.main.id", "aws_vpc.main"]}}},
					{"address": "aws_instance.app", "expressions": {"subnet_id": {"references": ["aws_subnet.priv.id", "aws_subnet.priv"]}}},
					{"address": "aws_lb_target_group_attachment.app", "expressions": {"target_group_arn": {"references": ["aws_lb_target_group.app.arn", "aws_lb_target_group.app"]}, "target_id": {"references": ["aws_instance.app.id", "aws_instance.app"]}}},
					{"address": "aws_alb_target_group_attachment.canary_ip", "expressions": {"target_group_arn": {"references": ["aws_alb_target_group.canary.arn", "aws_alb_target_group.canary"]}}},
					{
						"address": "aws_lb_listener.http",
						"expressions": {
							"load_balancer_arn": {"references": ["aws_lb.web.arn", "aws_lb.web"]},
							"default_action": [
								{"target_group_arn": {"references": ["aws_lb_target_group.app.arn", "aws_lb_target_group.app"]}}
							]
						}
					},
					{
						"address": "aws_alb_listener.weighted",
						"expressions": {
							"load_balancer_arn": {"references": ["aws_lb.web.arn", "aws_lb.web"]},
							"default_action": [
								{
									"forward": [
										{
											"target_group": [
												{"arn": {"references": ["aws_lb_target_group.app.arn", "aws_lb_target_group.app"]}},
												{"arn": {"references": ["aws_alb_target_group.canary.arn", "aws_alb_target_group.canary"]}}
											]
										}
									]
								}
							]
						}
					},
					{
						"address": "aws_lb_listener_rule.api",
						"expressions": {
							"listener_arn": {"references": ["aws_lb_listener.http.arn", "aws_lb_listener.http"]},
							"action": [
								{"target_group_arn": {"references": ["aws_lb_target_group.app.arn", "aws_lb_target_group.app"]}},
								{
									"forward": [
										{
											"target_group": [
												{"arn": {"references": ["aws_alb_target_group.canary.arn", "aws_alb_target_group.canary"]}}
											]
										}
									]
								}
							]
						}
					},
					{
						"address": "aws_ecs_service.api",
						"expressions": {
							"cluster": {"references": ["aws_ecs_cluster.prod.id", "aws_ecs_cluster.prod"]},
							"network_configuration": [
								{
									"subnets": {"references": ["aws_subnet.pub.id", "aws_subnet.pub"]},
									"security_groups": {"references": ["aws_security_group.alb.id", "aws_security_group.alb"]}
								}
							],
							"load_balancer": [
								{
									"target_group_arn": {"references": ["aws_lb_target_group.app.arn", "aws_lb_target_group.app"]}
								}
							]
						}
					},
					{
						"address": "aws_ecs_service.worker",
						"expressions": {
							"network_configuration": {
								"security_groups": {"references": ["aws_security_group.alb.id", "aws_security_group.alb"]}
							}
						}
					},
					{
						"address": "aws_eks_cluster.prod",
						"expressions": {
							"vpc_config": [
								{
									"subnet_ids": {"references": ["aws_subnet.pub.id", "aws_subnet.pub"]},
									"security_group_ids": {"references": ["aws_security_group.alb.id", "aws_security_group.alb"]}
								}
							]
						}
					},
					{
						"address": "aws_eks_cluster.private",
						"expressions": {
							"vpc_config": {
								"subnet_ids": {"references": ["aws_subnet.priv.id", "aws_subnet.priv"]}
							}
						}
					},
					{
						"address": "aws_eks_node_group.workers",
						"expressions": {
							"cluster_name": {"references": ["aws_eks_cluster.prod.name", "aws_eks_cluster.prod"]},
							"subnet_ids": {"references": ["aws_subnet.priv.id", "aws_subnet.priv"]}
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
	snap := bundle.Declared

	// Non-prefix-list data sources must remain ignored and must not leak metadata.
	if _, exists := snap.VPCs["vpc-data-ignored"]; exists {
		t.Errorf("data.aws_vpc.ignored must not be included in VPCs")
	}
	if bundle.AccountID == "999999999999" || bundle.Region == "eu-central-1" {
		t.Errorf("data source ARN must not leak into bundle metadata: acct=%q region=%q", bundle.AccountID, bundle.Region)
	}

	// Network ACLs.
	nacl := snap.NetworkACLs["tf:aws_network_acl.custom"]
	if nacl == nil {
		t.Fatalf("missing custom NACL, got keys %v", mapKeys(snap.NetworkACLs))
	}
	if nacl.VPCKey != "tf:aws_vpc.main" || nacl.IsDefault {
		t.Errorf("unexpected custom NACL metadata: %+v", nacl)
	}
	if !slices.Equal(nacl.SubnetKeys, []string{"tf:aws_subnet.pub"}) {
		t.Errorf("custom NACL SubnetKeys = %v, want [tf:aws_subnet.pub]", nacl.SubnetKeys)
	}
	wantIngress := []model.NACLRule{
		{RuleNumber: 100, Protocol: "tcp", FromPort: 22, ToPort: 22, CIDR: "0.0.0.0/0", Action: "deny", Egress: false},
		{RuleNumber: 200, Protocol: "tcp", FromPort: 443, ToPort: 443, CIDR: "10.0.1.0/24", Action: "allow", Egress: false},
	}
	if !slices.Equal(nacl.IngressRules, wantIngress) {
		t.Errorf("custom NACL IngressRules = %+v, want %+v", nacl.IngressRules, wantIngress)
	}
	wantEgress := []model.NACLRule{
		{RuleNumber: 50, Protocol: "tcp", FromPort: 443, ToPort: 443, CIDR: "2001:db8::/32", Action: "allow", Egress: true},
		{RuleNumber: 100, Protocol: "all", FromPort: 0, ToPort: 65535, CIDR: "0.0.0.0/0", Action: "allow", Egress: true},
	}
	if !slices.Equal(nacl.EgressRules, wantEgress) {
		t.Errorf("custom NACL EgressRules = %+v, want %+v", nacl.EgressRules, wantEgress)
	}

	defNACL := snap.NetworkACLs["tf:aws_default_network_acl.def"]
	if defNACL == nil || !defNACL.IsDefault || defNACL.VPCKey != "tf:aws_vpc.main" || len(defNACL.IngressRules) != 1 {
		t.Fatalf("unexpected default NACL: %+v", defNACL)
	}

	// Managed Prefix Lists (managed + entry + data sources).
	corpPL := snap.ManagedPrefixLists["tf:aws_ec2_managed_prefix_list.corp"]
	if corpPL == nil {
		t.Fatalf("missing managed prefix list corp, got %v", mapKeys(snap.ManagedPrefixLists))
	}
	if corpPL.Name != "corp-ips" || corpPL.AddressFamily != "IPv4" {
		t.Errorf("unexpected corp PL metadata: %+v", corpPL)
	}
	if !slices.Equal(corpPL.CIDRs, []string{"198.51.100.0/24", "203.0.113.0/24"}) {
		t.Errorf("corp PL CIDRs = %v, want [198.51.100.0/24 203.0.113.0/24]", corpPL.CIDRs)
	}
	cfPL := snap.ManagedPrefixLists["pl-cf001"]
	if cfPL == nil || cfPL.Name != "com.amazonaws.global.cloudfront.origin-facing" || !slices.Equal(cfPL.CIDRs, []string{"120.52.22.96/27", "130.176.0.0/16"}) {
		t.Fatalf("unexpected CloudFront data PL: %+v", cfPL)
	}
	s3PL := snap.ManagedPrefixLists["pl-s3001"]
	if s3PL == nil || !slices.Equal(s3PL.CIDRs, []string{"52.216.0.0/15"}) {
		t.Fatalf("unexpected S3 data PL: %+v", s3PL)
	}
	if _, exists := bundle.AddressByCloudID["pl-cf001"]; exists {
		t.Errorf("data prefix list pl-cf001 must not be registered in AddressByCloudID")
	}

	// SG prefix_list_ids and prefix_list_id after_unknown resolution.
	albSG := snap.SecurityGroups["tf:aws_security_group.alb"]
	if albSG == nil {
		t.Fatalf("missing SG alb")
	}
	wantSGRules := []model.IngressRule{
		{SGKey: "tf:aws_security_group.alb", Protocol: "tcp", FromPort: 443, ToPort: 443, TargetType: "prefix_list", CanonicalTarget: "tf:aws_ec2_managed_prefix_list.corp", OriginLayer: model.LayerDeclared},
		{SGKey: "tf:aws_security_group.alb", Protocol: "tcp", FromPort: 80, ToPort: 80, TargetType: "prefix_list", CanonicalTarget: "pl-cf001", OriginLayer: model.LayerDeclared},
		{SGKey: "tf:aws_security_group.alb", Protocol: "tcp", FromPort: 8443, ToPort: 8443, TargetType: "prefix_list", CanonicalTarget: "tf:aws_ec2_managed_prefix_list.corp", OriginLayer: model.LayerDeclared},
	}
	for _, want := range wantSGRules {
		if !slices.Contains(albSG.IngressRules, want) {
			t.Errorf("missing SG rule %+v in %+v", want, albSG.IngressRules)
		}
	}

	// Load Balancers, Listeners, Listener Rules, Target Groups, and Attachments.
	webLB := snap.LoadBalancers["tf:aws_lb.web"]
	if webLB == nil {
		t.Fatalf("missing aws_lb.web, got %v", mapKeys(snap.LoadBalancers))
	}
	if webLB.Type != "application" || webLB.Scheme != "internet-facing" || webLB.VPCKey != "tf:aws_vpc.main" {
		t.Errorf("unexpected webLB: %+v", webLB)
	}
	if !slices.Equal(webLB.SubnetKeys, []string{"tf:aws_subnet.pub"}) || !slices.Equal(webLB.SecurityGroupKeys, []string{"tf:aws_security_group.alb"}) {
		t.Errorf("unexpected webLB subnets/SGs: subnets=%v sgs=%v", webLB.SubnetKeys, webLB.SecurityGroupKeys)
	}
	if len(webLB.Listeners) != 2 {
		t.Fatalf("len(webLB.Listeners) = %d, want 2 (%+v)", len(webLB.Listeners), webLB.Listeners)
	}
	httpL := webLB.Listeners[0]
	if httpL.Port != 80 || httpL.Protocol != "HTTP" || !slices.Equal(httpL.DefaultTargetGroupKeys, []string{"tf:aws_lb_target_group.app"}) {
		t.Errorf("unexpected http listener: %+v", httpL)
	}
	if !slices.Equal(httpL.RuleTargetGroupKeys, []string{"tf:aws_lb_target_group.app", "tf:aws_alb_target_group.canary"}) {
		t.Errorf("http listener RuleTargetGroupKeys = %v, want [tf:aws_lb_target_group.app tf:aws_alb_target_group.canary]", httpL.RuleTargetGroupKeys)
	}
	weightedL := webLB.Listeners[1]
	if weightedL.Port != 443 || weightedL.Protocol != "HTTPS" || !slices.Equal(weightedL.DefaultTargetGroupKeys, []string{"tf:aws_lb_target_group.app", "tf:aws_alb_target_group.canary"}) {
		t.Errorf("unexpected weighted listener: %+v", weightedL)
	}

	legacyALB := snap.LoadBalancers["tf:aws_alb.internal_legacy"]
	if legacyALB == nil || legacyALB.Type != "application" || legacyALB.Scheme != "internal" || legacyALB.VPCKey != "tf:aws_vpc.main" || !slices.Equal(legacyALB.SubnetKeys, []string{"tf:aws_subnet.priv"}) {
		t.Errorf("unexpected legacyALB: %+v", legacyALB)
	}
	nlb := snap.LoadBalancers["tf:aws_lb.nlb"]
	if nlb == nil || nlb.Type != "network" || nlb.Scheme != "internet-facing" || !slices.Equal(nlb.SubnetKeys, []string{"tf:aws_subnet.pub"}) {
		t.Errorf("unexpected nlb: %+v", nlb)
	}

	appTG := snap.TargetGroups["tf:aws_lb_target_group.app"]
	if appTG == nil || appTG.VPCKey != "tf:aws_vpc.main" || appTG.Port != 8080 || appTG.Protocol != "HTTP" || appTG.TargetType != "instance" {
		t.Fatalf("unexpected appTG: %+v", appTG)
	}
	if !slices.Equal(appTG.Targets, []model.LBTarget{{ID: "tf:aws_instance.app", Port: 8443}}) {
		t.Errorf("appTG.Targets = %+v, want [{ID:tf:aws_instance.app Port:8443}]", appTG.Targets)
	}
	canaryTG := snap.TargetGroups["tf:aws_alb_target_group.canary"]
	if canaryTG == nil || canaryTG.TargetType != "ip" || !slices.Equal(canaryTG.Targets, []model.LBTarget{{ID: "10.0.2.50", Port: 0}}) {
		t.Fatalf("unexpected canaryTG: %+v", canaryTG)
	}

	// ECS & EKS Workloads.
	ecsAPI := snap.Workloads["tf:aws_ecs_service.api"]
	if ecsAPI == nil {
		t.Fatalf("missing ECS workload api, got %v", mapKeys(snap.Workloads))
	}
	if ecsAPI.Kind != "ecs" || ecsAPI.CloudID != "api-svc" || ecsAPI.ClusterName != "prod-ecs" || ecsAPI.VPCKey != "tf:aws_vpc.main" {
		t.Errorf("unexpected ecsAPI: %+v", ecsAPI)
	}
	if ecsAPI.AssociatePublicIP == nil || !*ecsAPI.AssociatePublicIP {
		t.Errorf("ecsAPI.AssociatePublicIP = %v, want true", ecsAPI.AssociatePublicIP)
	}
	if !slices.Equal(ecsAPI.SubnetKeys, []string{"tf:aws_subnet.pub"}) || !slices.Equal(ecsAPI.AttachedSGKeys, []string{"tf:aws_security_group.alb"}) {
		t.Errorf("ecsAPI subnets/SGs = %v / %v", ecsAPI.SubnetKeys, ecsAPI.AttachedSGKeys)
	}
	if !slices.Equal(ecsAPI.TargetGroupKeys, []string{"tf:aws_lb_target_group.app"}) || !slices.Equal(ecsAPI.ContainerPorts, []int{8080}) {
		t.Errorf("ecsAPI TG/ports = %v / %v", ecsAPI.TargetGroupKeys, ecsAPI.ContainerPorts)
	}

	ecsWorker := snap.Workloads["tf:aws_ecs_service.worker"]
	if ecsWorker == nil || ecsWorker.VPCKey != "tf:aws_vpc.main" || ecsWorker.AssociatePublicIP == nil || *ecsWorker.AssociatePublicIP {
		t.Errorf("unexpected ecsWorker (expected VPC inferred from SG and assign_public_ip=false): %+v", ecsWorker)
	}

	eksProd := snap.Workloads["prod-eks"]
	if eksProd == nil {
		t.Fatalf("missing EKS workload prod-eks, got %v", mapKeys(snap.Workloads))
	}
	if eksProd.Kind != "eks" || eksProd.Port != 6443 || eksProd.ClusterName != "prod-eks" || eksProd.VPCKey != "tf:aws_vpc.main" {
		t.Errorf("unexpected eksProd: %+v", eksProd)
	}
	if !eksProd.EndpointPublicAccess {
		t.Errorf("eksProd.EndpointPublicAccess = false, want default true when omitted")
	}
	if !slices.Equal(eksProd.PublicAccessCIDRs, []string{"203.0.113.0/24"}) {
		t.Errorf("eksProd.PublicAccessCIDRs = %v, want [203.0.113.0/24]", eksProd.PublicAccessCIDRs)
	}
	if !slices.Equal(eksProd.SubnetKeys, []string{"tf:aws_subnet.pub", "tf:aws_subnet.priv"}) {
		t.Errorf("eksProd.SubnetKeys = %v, want [tf:aws_subnet.pub tf:aws_subnet.priv] (including node group subnet)", eksProd.SubnetKeys)
	}
	if !slices.Equal(eksProd.AttachedSGKeys, []string{"tf:aws_security_group.alb"}) {
		t.Errorf("eksProd.AttachedSGKeys = %v, want [tf:aws_security_group.alb]", eksProd.AttachedSGKeys)
	}

	eksPriv := snap.Workloads["priv-eks"]
	if eksPriv == nil || eksPriv.EndpointPublicAccess || eksPriv.VPCKey != "tf:aws_vpc.main" {
		t.Errorf("unexpected eksPriv: %+v", eksPriv)
	}
}

func TestV020KnownIDsPriorStateAndCloudIDMaps(t *testing.T) {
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
							"id": "vpc-100",
							"arn": "arn:aws:ec2:us-west-2:123456789012:vpc/vpc-100",
							"cidr_block": "10.10.0.0/16",
							"default_network_acl_id": "acl-def100"
						}
					},
					{
						"address": "aws_network_acl.matched_def",
						"mode": "managed",
						"type": "aws_network_acl",
						"name": "matched_def",
						"values": {
							"id": "acl-def100",
							"vpc_id": "vpc-100"
						}
					},
					{
						"address": "aws_default_network_acl.explicit_def",
						"mode": "managed",
						"type": "aws_default_network_acl",
						"name": "explicit_def",
						"values": {
							"id": "acl-def200",
							"default_network_acl_id": "acl-def200",
							"vpc_id": "vpc-100"
						}
					},
					{
						"address": "aws_ec2_managed_prefix_list.corp",
						"mode": "managed",
						"type": "aws_ec2_managed_prefix_list",
						"name": "corp",
						"values": {
							"id": "pl-corp100",
							"name": "corp",
							"address_family": "IPv4",
							"entry": [{"cidr": "10.20.0.0/16"}]
						}
					},
					{
						"address": "aws_lb.web",
						"mode": "managed",
						"type": "aws_lb",
						"name": "web",
						"values": {
							"id": "arn:aws:elasticloadbalancing:us-west-2:123456789012:loadbalancer/app/web/abc",
							"arn": "arn:aws:elasticloadbalancing:us-west-2:123456789012:loadbalancer/app/web/abc",
							"name": "web",
							"dns_name": "web-123.us-west-2.elb.amazonaws.com"
						}
					},
					{
						"address": "aws_alb.alt",
						"mode": "managed",
						"type": "aws_alb",
						"name": "alt",
						"values": {
							"id": "arn:aws:elasticloadbalancing:us-west-2:123456789012:loadbalancer/app/alt/def",
							"arn": "arn:aws:elasticloadbalancing:us-west-2:123456789012:loadbalancer/app/alt/def",
							"name": "alt"
						}
					},
					{
						"address": "aws_lb_target_group.app",
						"mode": "managed",
						"type": "aws_lb_target_group",
						"name": "app",
						"values": {
							"id": "arn:aws:elasticloadbalancing:us-west-2:123456789012:targetgroup/app/111",
							"arn": "arn:aws:elasticloadbalancing:us-west-2:123456789012:targetgroup/app/111",
							"name": "app",
							"vpc_id": "vpc-100",
							"port": 80,
							"protocol": "HTTP"
						}
					},
					{
						"address": "aws_alb_target_group.alt",
						"mode": "managed",
						"type": "aws_alb_target_group",
						"name": "alt",
						"values": {
							"id": "arn:aws:elasticloadbalancing:us-west-2:123456789012:targetgroup/alt/222",
							"arn": "arn:aws:elasticloadbalancing:us-west-2:123456789012:targetgroup/alt/222",
							"name": "alt",
							"vpc_id": "vpc-100",
							"port": 8080,
							"protocol": "HTTP"
						}
					},
					{
						"address": "aws_ecs_service.api",
						"mode": "managed",
						"type": "aws_ecs_service",
						"name": "api",
						"values": {
							"id": "arn:aws:ecs:us-west-2:123456789012:service/prod/api",
							"name": "api",
							"cluster": "prod"
						}
					},
					{
						"address": "aws_eks_cluster.main",
						"mode": "managed",
						"type": "aws_eks_cluster",
						"name": "main",
						"values": {
							"id": "eks-main",
							"name": "eks-main",
							"arn": "arn:aws:eks:us-west-2:123456789012:cluster/eks-main",
							"endpoint": "https://ABC.gr7.us-west-2.eks.amazonaws.com",
							"vpc_config": [
								{
									"vpc_id": "vpc-100",
									"security_group_ids": ["sg-custom"],
									"cluster_security_group_id": "sg-auto",
									"endpoint_public_access": true,
									"public_access_cidrs": ["0.0.0.0/0"]
								}
							]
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
							"address": "data.aws_ec2_managed_prefix_list.cf",
							"mode": "data",
							"type": "aws_ec2_managed_prefix_list",
							"name": "cf",
							"values": {
								"id": "pl-prior-cf",
								"name": "cloudfront",
								"address_family": "IPv4",
								"entries": [{"cidr": "120.52.22.96/27"}]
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

	matchedDef := bundle.Declared.NetworkACLs["acl-def100"]
	if matchedDef == nil || !matchedDef.IsDefault {
		t.Fatalf("expected acl-def100 IsDefault=true via aws_vpc.default_network_acl_id, got %+v", matchedDef)
	}

	eks := bundle.Declared.Workloads["eks-main"]
	if eks == nil || eks.Endpoint != "https://ABC.gr7.us-west-2.eks.amazonaws.com" || !slices.Equal(eks.AttachedSGKeys, []string{"sg-custom", "sg-auto"}) {
		t.Fatalf("unexpected eks-main: %+v", eks)
	}

	if bundle.PriorState == nil || bundle.PriorState.ManagedPrefixLists["pl-prior-cf"] == nil {
		t.Fatalf("expected data prefix list pl-prior-cf in PriorState")
	}

	wantAddrByID := map[string]string{
		"acl-def100": "aws_network_acl.matched_def",
		"acl-def200": "aws_default_network_acl.explicit_def",
		"pl-corp100": "aws_ec2_managed_prefix_list.corp",
		"arn:aws:elasticloadbalancing:us-west-2:123456789012:loadbalancer/app/web/abc": "aws_lb.web",
		"arn:aws:elasticloadbalancing:us-west-2:123456789012:loadbalancer/app/alt/def": "aws_alb.alt",
		"arn:aws:elasticloadbalancing:us-west-2:123456789012:targetgroup/app/111":      "aws_lb_target_group.app",
		"arn:aws:elasticloadbalancing:us-west-2:123456789012:targetgroup/alt/222":      "aws_alb_target_group.alt",
		"arn:aws:ecs:us-west-2:123456789012:service/prod/api":                          "aws_ecs_service.api",
		"eks-main": "aws_eks_cluster.main",
	}
	for id, wantAddr := range wantAddrByID {
		if got := bundle.AddressByCloudID[id]; got != wantAddr {
			t.Errorf("AddressByCloudID[%q] = %q, want %q", id, got, wantAddr)
		}
		if got := bundle.CloudIDByAddress[wantAddr]; got != id {
			t.Errorf("CloudIDByAddress[%q] = %q, want %q", wantAddr, got, id)
		}
	}
	if _, exists := bundle.AddressByCloudID["pl-prior-cf"]; exists {
		t.Errorf("data prefix list pl-prior-cf must not appear in AddressByCloudID")
	}
}

func TestV020OmittedBlocksDeferredDataPLAndSetReordering(t *testing.T) {
	const planJSON = `{
		"format_version": "1.2",
		"planned_values": {
			"root_module": {
				"resources": [
					{
						"address": "data.aws_ec2_managed_prefix_list.deferred_cf",
						"mode": "data",
						"type": "aws_ec2_managed_prefix_list",
						"name": "deferred_cf",
						"values": {
							"name": "com.amazonaws.global.cloudfront.origin-facing",
							"address_family": "IPv4"
						}
					},
					{
						"address": "aws_vpc.main",
						"mode": "managed",
						"type": "aws_vpc",
						"name": "main",
						"values": {"cidr_block": "10.0.0.0/16"}
					},
					{
						"address": "aws_subnet.pub",
						"mode": "managed",
						"type": "aws_subnet",
						"name": "pub",
						"values": {"cidr_block": "10.0.1.0/24"}
					},
					{
						"address": "aws_security_group.web",
						"mode": "managed",
						"type": "aws_security_group",
						"name": "web",
						"values": {"name": "web-sg"}
					},
					{
						"address": "aws_vpc_security_group_ingress_rule.from_data_pl",
						"mode": "managed",
						"type": "aws_vpc_security_group_ingress_rule",
						"name": "from_data_pl",
						"values": {"ip_protocol": "tcp", "from_port": 443, "to_port": 443}
					},
					{
						"address": "aws_lb.nlb",
						"mode": "managed",
						"type": "aws_lb",
						"name": "nlb",
						"values": {"name": "nlb", "load_balancer_type": "network"}
					},
					{
						"address": "aws_lb_target_group.green",
						"mode": "managed",
						"type": "aws_lb_target_group",
						"name": "green",
						"values": {"name": "green", "port": 80, "protocol": "HTTP"}
					},
					{
						"address": "aws_lb_listener.omitted_action",
						"mode": "managed",
						"type": "aws_lb_listener",
						"name": "omitted_action",
						"values": {"port": 80, "protocol": "HTTP"}
					},
					{
						"address": "aws_lb_listener.reordered_set",
						"mode": "managed",
						"type": "aws_lb_listener",
						"name": "reordered_set",
						"values": {
							"port": 443,
							"protocol": "HTTPS",
							"default_action": [
								{
									"type": "forward",
									"forward": [
										{
											"target_group": [
												{"weight": 20},
												{"arn": "arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/blue/111", "weight": 80}
											]
										}
									]
								}
							]
						}
					},
					{
						"address": "aws_ecs_service.omitted_blocks",
						"mode": "managed",
						"type": "aws_ecs_service",
						"name": "omitted_blocks",
						"values": {"name": "omitted-svc"}
					},
					{
						"address": "aws_eks_cluster.omitted_vpc_cfg",
						"mode": "managed",
						"type": "aws_eks_cluster",
						"name": "omitted_vpc_cfg",
						"values": {"name": "omitted-eks"}
					}
				]
			}
		},
		"resource_changes": [
			{"address": "aws_subnet.pub", "mode": "managed", "type": "aws_subnet", "name": "pub", "change": {"actions": ["create"], "after_unknown": {"id": true, "vpc_id": true}}},
			{"address": "aws_security_group.web", "mode": "managed", "type": "aws_security_group", "name": "web", "change": {"actions": ["create"], "after_unknown": {"id": true, "vpc_id": true}}},
			{"address": "aws_vpc_security_group_ingress_rule.from_data_pl", "mode": "managed", "type": "aws_vpc_security_group_ingress_rule", "name": "from_data_pl", "change": {"actions": ["create"], "after_unknown": {"id": true, "security_group_id": true, "prefix_list_id": true}}},
			{"address": "aws_lb.nlb", "mode": "managed", "type": "aws_lb", "name": "nlb", "change": {"actions": ["create"], "after_unknown": {"id": true, "arn": true, "subnet_mapping": true}}},
			{"address": "aws_lb_target_group.green", "mode": "managed", "type": "aws_lb_target_group", "name": "green", "change": {"actions": ["create"], "after_unknown": {"id": true, "arn": true}}},
			{"address": "aws_lb_listener.omitted_action", "mode": "managed", "type": "aws_lb_listener", "name": "omitted_action", "change": {"actions": ["create"], "after_unknown": {"id": true, "arn": true, "load_balancer_arn": true, "default_action": true}}},
			{"address": "aws_lb_listener.reordered_set", "mode": "managed", "type": "aws_lb_listener", "name": "reordered_set", "change": {"actions": ["create"], "after_unknown": {"id": true, "arn": true, "load_balancer_arn": true, "default_action": [{"forward": [{"target_group": [{"arn": true}, {}]}]}]}}},
			{"address": "aws_ecs_service.omitted_blocks", "mode": "managed", "type": "aws_ecs_service", "name": "omitted_blocks", "change": {"actions": ["create"], "after_unknown": {"id": true, "network_configuration": true, "load_balancer": true}}},
			{"address": "aws_eks_cluster.omitted_vpc_cfg", "mode": "managed", "type": "aws_eks_cluster", "name": "omitted_vpc_cfg", "change": {"actions": ["create"], "after_unknown": {"id": true, "vpc_config": true}}}
		],
		"configuration": {
			"root_module": {
				"resources": [
					{"address": "aws_subnet.pub", "expressions": {"vpc_id": {"references": ["aws_vpc.main.id", "aws_vpc.main"]}}},
					{"address": "aws_security_group.web", "expressions": {"vpc_id": {"references": ["aws_vpc.main.id", "aws_vpc.main"]}}},
					{
						"address": "aws_vpc_security_group_ingress_rule.from_data_pl",
						"expressions": {
							"security_group_id": {"references": ["aws_security_group.web.id", "aws_security_group.web"]},
							"prefix_list_id": {"references": ["data.aws_ec2_managed_prefix_list.deferred_cf.id", "data.aws_ec2_managed_prefix_list.deferred_cf"]}
						}
					},
					{
						"address": "aws_lb.nlb",
						"expressions": {
							"subnet_mapping": [{"subnet_id": {"references": ["aws_subnet.pub.id", "aws_subnet.pub"]}}]
						}
					},
					{
						"address": "aws_lb_listener.omitted_action",
						"expressions": {
							"load_balancer_arn": {"references": ["aws_lb.nlb.arn", "aws_lb.nlb"]},
							"default_action": [{"target_group_arn": {"references": ["aws_lb_target_group.green.arn", "aws_lb_target_group.green"]}}]
						}
					},
					{
						"address": "aws_lb_listener.reordered_set",
						"expressions": {
							"load_balancer_arn": {"references": ["aws_lb.nlb.arn", "aws_lb.nlb"]},
							"default_action": [
								{
									"forward": [
										{
											"target_group": [
												{"arn": {"constant_value": "arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/blue/111"}},
												{"arn": {"references": ["aws_lb_target_group.green.arn", "aws_lb_target_group.green"]}}
											]
										}
									]
								}
							]
						}
					},
					{
						"address": "aws_ecs_service.omitted_blocks",
						"expressions": {
							"network_configuration": [
								{
									"subnets": {"references": ["aws_subnet.pub.id", "aws_subnet.pub"]},
									"security_groups": {"references": ["aws_security_group.web.id", "aws_security_group.web"]},
									"assign_public_ip": {"constant_value": true}
								}
							],
							"load_balancer": [
								{
									"target_group_arn": {"references": ["aws_lb_target_group.green.arn", "aws_lb_target_group.green"]},
									"container_port": {"constant_value": 9090}
								}
							]
						}
					},
					{
						"address": "aws_eks_cluster.omitted_vpc_cfg",
						"expressions": {
							"vpc_config": [
								{
									"subnet_ids": {"references": ["aws_subnet.pub.id", "aws_subnet.pub"]},
									"security_group_ids": {"references": ["aws_security_group.web.id", "aws_security_group.web"]},
									"endpoint_public_access": {"constant_value": false},
									"public_access_cidrs": {"constant_value": ["198.51.100.5/24"]}
								}
							]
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
	snap := bundle.Declared

	if snap.ManagedPrefixLists["tf:data.aws_ec2_managed_prefix_list.deferred_cf"] == nil {
		t.Fatalf("missing deferred data prefix list, got %v", mapKeys(snap.ManagedPrefixLists))
	}
	webSG := snap.SecurityGroups["tf:aws_security_group.web"]
	if webSG == nil || len(webSG.IngressRules) != 1 || webSG.IngressRules[0].CanonicalTarget != "tf:data.aws_ec2_managed_prefix_list.deferred_cf" {
		t.Fatalf("expected deferred data PL ref on webSG, got %+v", webSG)
	}

	nlb := snap.LoadBalancers["tf:aws_lb.nlb"]
	if nlb == nil || !slices.Equal(nlb.SubnetKeys, []string{"tf:aws_subnet.pub"}) || nlb.VPCKey != "tf:aws_vpc.main" {
		t.Fatalf("expected omitted subnet_mapping fallback on nlb, got %+v", nlb)
	}
	if len(nlb.Listeners) != 2 {
		t.Fatalf("len(nlb.Listeners) = %d, want 2", len(nlb.Listeners))
	}
	if !slices.Equal(nlb.Listeners[0].DefaultTargetGroupKeys, []string{"tf:aws_lb_target_group.green"}) {
		t.Errorf("omitted default_action listener TGs = %v, want [tf:aws_lb_target_group.green]", nlb.Listeners[0].DefaultTargetGroupKeys)
	}
	gotReordered := slices.Clone(nlb.Listeners[1].DefaultTargetGroupKeys)
	slices.Sort(gotReordered)
	wantReordered := []string{
		"arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/blue/111",
		"tf:aws_lb_target_group.green",
	}
	if !slices.Equal(gotReordered, wantReordered) {
		t.Errorf("reordered set listener TGs = %v, want %v", gotReordered, wantReordered)
	}

	ecs := snap.Workloads["tf:aws_ecs_service.omitted_blocks"]
	if ecs == nil || ecs.VPCKey != "tf:aws_vpc.main" || ecs.AssociatePublicIP == nil || !*ecs.AssociatePublicIP || !slices.Equal(ecs.TargetGroupKeys, []string{"tf:aws_lb_target_group.green"}) || !slices.Equal(ecs.ContainerPorts, []int{9090}) {
		t.Fatalf("unexpected ecs omitted_blocks: %+v", ecs)
	}

	eks := snap.Workloads["omitted-eks"]
	if eks == nil || eks.EndpointPublicAccess || eks.VPCKey != "tf:aws_vpc.main" || !slices.Equal(eks.PublicAccessCIDRs, []string{"198.51.100.0/24"}) {
		t.Fatalf("unexpected eks omitted_vpc_cfg: %+v", eks)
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
