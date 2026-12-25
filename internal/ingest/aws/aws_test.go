package aws

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs"
	cwtypes "github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs/types"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/aws-sdk-go-v2/service/rds"
	rdstypes "github.com/aws/aws-sdk-go-v2/service/rds/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/smithy-go"

	"github.com/alexno10/TerraTrack/internal/model"
)

type mockSTS struct {
	fn func(ctx context.Context, in *sts.GetCallerIdentityInput) (*sts.GetCallerIdentityOutput, error)
}

func (m *mockSTS) GetCallerIdentity(ctx context.Context, in *sts.GetCallerIdentityInput, _ ...func(*sts.Options)) (*sts.GetCallerIdentityOutput, error) {
	if m.fn != nil {
		return m.fn(ctx, in)
	}
	return &sts.GetCallerIdentityOutput{
		Account: aws.String("123456789012"),
		Arn:     aws.String("arn:aws:iam::123456789012:role/terratrack-ro"),
	}, nil
}

type mockEC2 struct {
	describeVpcsFn               func(ctx context.Context, in *ec2.DescribeVpcsInput) (*ec2.DescribeVpcsOutput, error)
	describeSubnetsFn            func(ctx context.Context, in *ec2.DescribeSubnetsInput) (*ec2.DescribeSubnetsOutput, error)
	describeRouteTablesFn        func(ctx context.Context, in *ec2.DescribeRouteTablesInput) (*ec2.DescribeRouteTablesOutput, error)
	describeInternetGatewaysFn   func(ctx context.Context, in *ec2.DescribeInternetGatewaysInput) (*ec2.DescribeInternetGatewaysOutput, error)
	describeAddressesFn          func(ctx context.Context, in *ec2.DescribeAddressesInput) (*ec2.DescribeAddressesOutput, error)
	describeSecurityGroupsFn     func(ctx context.Context, in *ec2.DescribeSecurityGroupsInput) (*ec2.DescribeSecurityGroupsOutput, error)
	describeSecurityGroupRulesFn func(ctx context.Context, in *ec2.DescribeSecurityGroupRulesInput) (*ec2.DescribeSecurityGroupRulesOutput, error)
	describeInstancesFn          func(ctx context.Context, in *ec2.DescribeInstancesInput) (*ec2.DescribeInstancesOutput, error)
	describeNetworkInterfacesFn  func(ctx context.Context, in *ec2.DescribeNetworkInterfacesInput) (*ec2.DescribeNetworkInterfacesOutput, error)
	describeFlowLogsFn           func(ctx context.Context, in *ec2.DescribeFlowLogsInput) (*ec2.DescribeFlowLogsOutput, error)
}

func (m *mockEC2) DescribeVpcs(ctx context.Context, in *ec2.DescribeVpcsInput, _ ...func(*ec2.Options)) (*ec2.DescribeVpcsOutput, error) {
	if m.describeVpcsFn != nil {
		return m.describeVpcsFn(ctx, in)
	}
	return &ec2.DescribeVpcsOutput{}, nil
}

func (m *mockEC2) DescribeSubnets(ctx context.Context, in *ec2.DescribeSubnetsInput, _ ...func(*ec2.Options)) (*ec2.DescribeSubnetsOutput, error) {
	if m.describeSubnetsFn != nil {
		return m.describeSubnetsFn(ctx, in)
	}
	return &ec2.DescribeSubnetsOutput{}, nil
}

func (m *mockEC2) DescribeRouteTables(ctx context.Context, in *ec2.DescribeRouteTablesInput, _ ...func(*ec2.Options)) (*ec2.DescribeRouteTablesOutput, error) {
	if m.describeRouteTablesFn != nil {
		return m.describeRouteTablesFn(ctx, in)
	}
	return &ec2.DescribeRouteTablesOutput{}, nil
}

func (m *mockEC2) DescribeInternetGateways(ctx context.Context, in *ec2.DescribeInternetGatewaysInput, _ ...func(*ec2.Options)) (*ec2.DescribeInternetGatewaysOutput, error) {
	if m.describeInternetGatewaysFn != nil {
		return m.describeInternetGatewaysFn(ctx, in)
	}
	return &ec2.DescribeInternetGatewaysOutput{}, nil
}

func (m *mockEC2) DescribeAddresses(ctx context.Context, in *ec2.DescribeAddressesInput, _ ...func(*ec2.Options)) (*ec2.DescribeAddressesOutput, error) {
	if m.describeAddressesFn != nil {
		return m.describeAddressesFn(ctx, in)
	}
	return &ec2.DescribeAddressesOutput{}, nil
}

func (m *mockEC2) DescribeSecurityGroups(ctx context.Context, in *ec2.DescribeSecurityGroupsInput, _ ...func(*ec2.Options)) (*ec2.DescribeSecurityGroupsOutput, error) {
	if m.describeSecurityGroupsFn != nil {
		return m.describeSecurityGroupsFn(ctx, in)
	}
	return &ec2.DescribeSecurityGroupsOutput{}, nil
}

func (m *mockEC2) DescribeSecurityGroupRules(ctx context.Context, in *ec2.DescribeSecurityGroupRulesInput, _ ...func(*ec2.Options)) (*ec2.DescribeSecurityGroupRulesOutput, error) {
	if m.describeSecurityGroupRulesFn != nil {
		return m.describeSecurityGroupRulesFn(ctx, in)
	}
	return &ec2.DescribeSecurityGroupRulesOutput{}, nil
}

func (m *mockEC2) DescribeInstances(ctx context.Context, in *ec2.DescribeInstancesInput, _ ...func(*ec2.Options)) (*ec2.DescribeInstancesOutput, error) {
	if m.describeInstancesFn != nil {
		return m.describeInstancesFn(ctx, in)
	}
	return &ec2.DescribeInstancesOutput{}, nil
}

func (m *mockEC2) DescribeNetworkInterfaces(ctx context.Context, in *ec2.DescribeNetworkInterfacesInput, _ ...func(*ec2.Options)) (*ec2.DescribeNetworkInterfacesOutput, error) {
	if m.describeNetworkInterfacesFn != nil {
		return m.describeNetworkInterfacesFn(ctx, in)
	}
	return &ec2.DescribeNetworkInterfacesOutput{}, nil
}

func (m *mockEC2) DescribeFlowLogs(ctx context.Context, in *ec2.DescribeFlowLogsInput, _ ...func(*ec2.Options)) (*ec2.DescribeFlowLogsOutput, error) {
	if m.describeFlowLogsFn != nil {
		return m.describeFlowLogsFn(ctx, in)
	}
	return &ec2.DescribeFlowLogsOutput{}, nil
}

type mockRDS struct {
	describeDBInstancesFn    func(ctx context.Context, in *rds.DescribeDBInstancesInput) (*rds.DescribeDBInstancesOutput, error)
	describeDBSubnetGroupsFn func(ctx context.Context, in *rds.DescribeDBSubnetGroupsInput) (*rds.DescribeDBSubnetGroupsOutput, error)
}

func (m *mockRDS) DescribeDBInstances(ctx context.Context, in *rds.DescribeDBInstancesInput, _ ...func(*rds.Options)) (*rds.DescribeDBInstancesOutput, error) {
	if m.describeDBInstancesFn != nil {
		return m.describeDBInstancesFn(ctx, in)
	}
	return &rds.DescribeDBInstancesOutput{}, nil
}

func (m *mockRDS) DescribeDBSubnetGroups(ctx context.Context, in *rds.DescribeDBSubnetGroupsInput, _ ...func(*rds.Options)) (*rds.DescribeDBSubnetGroupsOutput, error) {
	if m.describeDBSubnetGroupsFn != nil {
		return m.describeDBSubnetGroupsFn(ctx, in)
	}
	return &rds.DescribeDBSubnetGroupsOutput{}, nil
}

type mockCWLogs struct {
	describeLogGroupsFn func(ctx context.Context, in *cloudwatchlogs.DescribeLogGroupsInput) (*cloudwatchlogs.DescribeLogGroupsOutput, error)
	startQueryFn        func(ctx context.Context, in *cloudwatchlogs.StartQueryInput) (*cloudwatchlogs.StartQueryOutput, error)
	getQueryResultsFn   func(ctx context.Context, in *cloudwatchlogs.GetQueryResultsInput) (*cloudwatchlogs.GetQueryResultsOutput, error)
}

func (m *mockCWLogs) DescribeLogGroups(ctx context.Context, in *cloudwatchlogs.DescribeLogGroupsInput, _ ...func(*cloudwatchlogs.Options)) (*cloudwatchlogs.DescribeLogGroupsOutput, error) {
	if m.describeLogGroupsFn != nil {
		return m.describeLogGroupsFn(ctx, in)
	}
	return &cloudwatchlogs.DescribeLogGroupsOutput{}, nil
}

func (m *mockCWLogs) StartQuery(ctx context.Context, in *cloudwatchlogs.StartQueryInput, _ ...func(*cloudwatchlogs.Options)) (*cloudwatchlogs.StartQueryOutput, error) {
	if m.startQueryFn != nil {
		return m.startQueryFn(ctx, in)
	}
	return &cloudwatchlogs.StartQueryOutput{QueryId: aws.String("q-1")}, nil
}

func (m *mockCWLogs) GetQueryResults(ctx context.Context, in *cloudwatchlogs.GetQueryResultsInput, _ ...func(*cloudwatchlogs.Options)) (*cloudwatchlogs.GetQueryResultsOutput, error) {
	if m.getQueryResultsFn != nil {
		return m.getQueryResultsFn(ctx, in)
	}
	return &cloudwatchlogs.GetQueryResultsOutput{Status: cwtypes.QueryStatusComplete}, nil
}

func apiErr(code, msg string) error {
	return &smithy.GenericAPIError{Code: code, Message: msg, Fault: smithy.FaultClient}
}

func hasFilter(filters []ec2types.Filter, name string, wantValues ...string) bool {
	for _, f := range filters {
		if aws.ToString(f.Name) != name {
			continue
		}
		got := append([]string(nil), f.Values...)
		want := append([]string(nil), wantValues...)
		slices.Sort(got)
		slices.Sort(want)
		if slices.Equal(got, want) {
			return true
		}
	}
	return false
}

func TestCollectPaginatedAndVPCScoped(t *testing.T) {
	createdAt := time.Date(2026, 12, 1, 8, 30, 0, 0, time.UTC)
	var instCalls, sgrCalls, rdsCalls, sbgCalls int

	ec2Mock := &mockEC2{
		describeVpcsFn: func(_ context.Context, in *ec2.DescribeVpcsInput) (*ec2.DescribeVpcsOutput, error) {
			if !hasFilter(in.Filters, "vpc-id", "vpc-target") {
				t.Errorf("DescribeVpcs missing vpc-id filter: %+v", in.Filters)
			}
			return &ec2.DescribeVpcsOutput{
				Vpcs: []ec2types.Vpc{{
					VpcId:     aws.String("vpc-target"),
					CidrBlock: aws.String("10.0.0.0/16"),
				}},
			}, nil
		},
		describeSubnetsFn: func(_ context.Context, in *ec2.DescribeSubnetsInput) (*ec2.DescribeSubnetsOutput, error) {
			if !hasFilter(in.Filters, "vpc-id", "vpc-target") {
				t.Errorf("DescribeSubnets missing vpc-id filter: %+v", in.Filters)
			}
			return &ec2.DescribeSubnetsOutput{
				Subnets: []ec2types.Subnet{{
					SubnetId:                    aws.String("subnet-pub"),
					VpcId:                       aws.String("vpc-target"),
					CidrBlock:                   aws.String("10.0.1.0/24"),
					AvailabilityZone:            aws.String("us-east-1a"),
					MapPublicIpOnLaunch:         aws.Bool(true),
					AssignIpv6AddressOnCreation: aws.Bool(false),
				}},
			}, nil
		},
		describeInternetGatewaysFn: func(_ context.Context, in *ec2.DescribeInternetGatewaysInput) (*ec2.DescribeInternetGatewaysOutput, error) {
			if !hasFilter(in.Filters, "attachment.vpc-id", "vpc-target") {
				t.Errorf("DescribeInternetGateways missing attachment.vpc-id filter: %+v", in.Filters)
			}
			return &ec2.DescribeInternetGatewaysOutput{
				InternetGateways: []ec2types.InternetGateway{
					{
						InternetGatewayId: aws.String("igw-1"),
						Attachments:       []ec2types.InternetGatewayAttachment{{VpcId: aws.String("vpc-target")}},
					},
					{
						InternetGatewayId: aws.String("eigw-1"),
						Attachments:       []ec2types.InternetGatewayAttachment{{VpcId: aws.String("vpc-target")}},
					},
				},
			}, nil
		},
		describeRouteTablesFn: func(_ context.Context, in *ec2.DescribeRouteTablesInput) (*ec2.DescribeRouteTablesOutput, error) {
			if !hasFilter(in.Filters, "vpc-id", "vpc-target") {
				t.Errorf("DescribeRouteTables missing vpc-id filter: %+v", in.Filters)
			}
			return &ec2.DescribeRouteTablesOutput{
				RouteTables: []ec2types.RouteTable{{
					RouteTableId: aws.String("rtb-1"),
					VpcId:        aws.String("vpc-target"),
					Associations: []ec2types.RouteTableAssociation{
						{Main: aws.Bool(true)},
						{SubnetId: aws.String("subnet-pub")},
					},
					Routes: []ec2types.Route{
						{
							DestinationCidrBlock: aws.String("0.0.0.0/0"),
							GatewayId:            aws.String("igw-1"),
							State:                ec2types.RouteStateActive,
						},
						{
							DestinationIpv6CidrBlock:    aws.String("::/0"),
							EgressOnlyInternetGatewayId: aws.String("eigw-1"),
							State:                       ec2types.RouteStateActive,
						},
						{
							DestinationCidrBlock: aws.String("10.1.0.0/16"),
							NatGatewayId:         aws.String("nat-1"),
							State:                ec2types.RouteStateBlackhole,
						},
					},
				}},
			}, nil
		},
		describeSecurityGroupsFn: func(_ context.Context, in *ec2.DescribeSecurityGroupsInput) (*ec2.DescribeSecurityGroupsOutput, error) {
			if !hasFilter(in.Filters, "vpc-id", "vpc-target") {
				t.Errorf("DescribeSecurityGroups missing vpc-id filter: %+v", in.Filters)
			}
			return &ec2.DescribeSecurityGroupsOutput{
				SecurityGroups: []ec2types.SecurityGroup{{
					GroupId:   aws.String("sg-web"),
					GroupName: aws.String("web-sg"),
					VpcId:     aws.String("vpc-target"),
				}},
			}, nil
		},
		describeSecurityGroupRulesFn: func(_ context.Context, in *ec2.DescribeSecurityGroupRulesInput) (*ec2.DescribeSecurityGroupRulesOutput, error) {
			sgrCalls++
			if !hasFilter(in.Filters, "group-id", "sg-web") {
				t.Errorf("DescribeSecurityGroupRules call %d missing group-id filter: %+v", sgrCalls, in.Filters)
			}
			if in.NextToken == nil {
				return &ec2.DescribeSecurityGroupRulesOutput{
					NextToken: aws.String("sgr-p2"),
					SecurityGroupRules: []ec2types.SecurityGroupRule{
						{
							GroupId:    aws.String("sg-web"),
							IsEgress:   aws.Bool(false),
							IpProtocol: aws.String("tcp"),
							FromPort:   aws.Int32(22),
							ToPort:     aws.Int32(22),
							CidrIpv4:   aws.String("198.51.100.5/24"),
						},
						{
							GroupId:    aws.String("sg-web"),
							IsEgress:   aws.Bool(true),
							IpProtocol: aws.String("-1"),
							CidrIpv4:   aws.String("0.0.0.0/0"),
						},
					},
				}, nil
			}
			if aws.ToString(in.NextToken) != "sgr-p2" {
				t.Fatalf("unexpected NextToken %q", aws.ToString(in.NextToken))
			}
			return &ec2.DescribeSecurityGroupRulesOutput{
				SecurityGroupRules: []ec2types.SecurityGroupRule{
					{
						GroupId:    aws.String("sg-web"),
						IsEgress:   nil, // nil treated as ingress
						IpProtocol: aws.String("6"),
						FromPort:   aws.Int32(443),
						ToPort:     aws.Int32(443),
						CidrIpv6:   aws.String("2001:db8::1/32"),
					},
					{
						GroupId:             aws.String("sg-web"),
						IsEgress:            aws.Bool(false),
						IpProtocol:          aws.String("-1"),
						FromPort:            aws.Int32(-1),
						ToPort:              aws.Int32(-1),
						ReferencedGroupInfo: &ec2types.ReferencedSecurityGroup{GroupId: aws.String("sg-app")},
					},
					{
						GroupId:      aws.String("sg-web"),
						IsEgress:     aws.Bool(false),
						IpProtocol:   aws.String("17"),
						FromPort:     aws.Int32(53),
						ToPort:       aws.Int32(53),
						PrefixListId: aws.String("pl-12345"),
					},
					{
						GroupId:    aws.String("sg-other-vpc"),
						IsEgress:   aws.Bool(false),
						IpProtocol: aws.String("tcp"),
						FromPort:   aws.Int32(80),
						ToPort:     aws.Int32(80),
						CidrIpv4:   aws.String("0.0.0.0/0"),
					},
				},
			}, nil
		},
		describeInstancesFn: func(_ context.Context, in *ec2.DescribeInstancesInput) (*ec2.DescribeInstancesOutput, error) {
			instCalls++
			if !hasFilter(in.Filters, "vpc-id", "vpc-target") {
				t.Errorf("DescribeInstances call %d missing vpc-id filter: %+v", instCalls, in.Filters)
			}
			if in.NextToken == nil {
				return &ec2.DescribeInstancesOutput{
					NextToken: aws.String("inst-p2"),
					Reservations: []ec2types.Reservation{{
						Instances: []ec2types.Instance{
							{
								InstanceId:     aws.String("i-1"),
								VpcId:          aws.String("vpc-target"),
								SubnetId:       aws.String("subnet-pub"),
								State:          &ec2types.InstanceState{Name: ec2types.InstanceStateNameRunning},
								SecurityGroups: []ec2types.GroupIdentifier{{GroupId: aws.String("sg-web")}},
								NetworkInterfaces: []ec2types.InstanceNetworkInterface{{
									NetworkInterfaceId: aws.String("eni-1"),
									SubnetId:           aws.String("subnet-pub"),
									PrivateIpAddress:   aws.String("10.0.1.10"),
									Groups:             []ec2types.GroupIdentifier{{GroupId: aws.String("sg-web")}},
								}},
							},
							{
								InstanceId: aws.String("i-terminated"),
								VpcId:      aws.String("vpc-target"),
								SubnetId:   aws.String("subnet-pub"),
								State:      &ec2types.InstanceState{Name: ec2types.InstanceStateNameTerminated},
							},
						},
					}},
				}, nil
			}
			return &ec2.DescribeInstancesOutput{
				Reservations: []ec2types.Reservation{{
					Instances: []ec2types.Instance{{
						InstanceId:       aws.String("i-2"),
						VpcId:            aws.String("vpc-target"),
						SubnetId:         aws.String("subnet-pub"),
						PublicIpAddress:  aws.String("203.0.113.20"),
						State:            &ec2types.InstanceState{Name: ec2types.InstanceStateNameStopped},
						SecurityGroups:   []ec2types.GroupIdentifier{{GroupId: aws.String("sg-web")}},
						PrivateIpAddress: aws.String("10.0.1.11"),
					}},
				}},
			}, nil
		},
		describeNetworkInterfacesFn: func(_ context.Context, in *ec2.DescribeNetworkInterfacesInput) (*ec2.DescribeNetworkInterfacesOutput, error) {
			if !hasFilter(in.Filters, "vpc-id", "vpc-target") {
				t.Errorf("DescribeNetworkInterfaces missing vpc-id filter: %+v", in.Filters)
			}
			return &ec2.DescribeNetworkInterfacesOutput{
				NetworkInterfaces: []ec2types.NetworkInterface{{
					NetworkInterfaceId: aws.String("eni-1"),
					VpcId:              aws.String("vpc-target"),
					SubnetId:           aws.String("subnet-pub"),
					AvailabilityZone:   aws.String("us-east-1a"),
					PrivateIpAddress:   aws.String("10.0.1.10"),
					Description:        aws.String("Primary interface"),
					Ipv6Addresses:      []ec2types.NetworkInterfaceIpv6Address{{Ipv6Address: aws.String("2001:db8::10")}},
					Groups:             []ec2types.GroupIdentifier{{GroupId: aws.String("sg-web")}},
					Attachment:         &ec2types.NetworkInterfaceAttachment{InstanceId: aws.String("i-1")},
				}},
			}, nil
		},
		describeAddressesFn: func(_ context.Context, _ *ec2.DescribeAddressesInput) (*ec2.DescribeAddressesOutput, error) {
			return &ec2.DescribeAddressesOutput{
				Addresses: []ec2types.Address{
					{
						AllocationId:       aws.String("eipalloc-1"),
						PublicIp:           aws.String("198.51.100.42"),
						InstanceId:         aws.String("i-1"),
						NetworkInterfaceId: aws.String("eni-1"),
					},
					{
						AllocationId:       aws.String("eipalloc-other"),
						PublicIp:           aws.String("198.51.100.99"),
						InstanceId:         aws.String("i-other-vpc"),
						NetworkInterfaceId: aws.String("eni-other-vpc"),
					},
				},
			}, nil
		},
		describeFlowLogsFn: func(_ context.Context, _ *ec2.DescribeFlowLogsInput) (*ec2.DescribeFlowLogsOutput, error) {
			return &ec2.DescribeFlowLogsOutput{
				FlowLogs: []ec2types.FlowLog{
					{
						ResourceId:    aws.String("vpc-target"),
						FlowLogStatus: aws.String("ACTIVE"),
						TrafficType:   ec2types.TrafficTypeAll,
						CreationTime:  &createdAt,
						LogFormat:     aws.String("${srcaddr} ${dstaddr} ${flow-direction} ${tcp-flags}"),
					},
					{
						ResourceId:    aws.String("subnet-pub"),
						FlowLogStatus: aws.String("INACTIVE"),
						TrafficType:   ec2types.TrafficTypeAccept,
						LogFormat:     aws.String("${srcaddr} ${dstaddr} ${flow-direction}"),
					},
					{
						ResourceId:    aws.String("eni-1"),
						FlowLogStatus: aws.String("ACTIVE"),
						TrafficType:   ec2types.TrafficTypeReject,
						LogFormat:     aws.String("${srcaddr} ${dstaddr} ${tcp-flags}"),
					},
					{
						ResourceId:    aws.String("vpc-other"),
						FlowLogStatus: aws.String("ACTIVE"),
						TrafficType:   ec2types.TrafficTypeAll,
					},
				},
			}, nil
		},
	}

	rdsMock := &mockRDS{
		describeDBSubnetGroupsFn: func(_ context.Context, in *rds.DescribeDBSubnetGroupsInput) (*rds.DescribeDBSubnetGroupsOutput, error) {
			sbgCalls++
			if in.Marker == nil {
				return &rds.DescribeDBSubnetGroupsOutput{
					Marker: aws.String("sbg-p2"),
					DBSubnetGroups: []rdstypes.DBSubnetGroup{{
						DBSubnetGroupName: aws.String("db-sbg-target"),
						VpcId:             aws.String("vpc-target"),
						Subnets:           []rdstypes.Subnet{{SubnetIdentifier: aws.String("subnet-pub")}},
					}},
				}, nil
			}
			return &rds.DescribeDBSubnetGroupsOutput{
				DBSubnetGroups: []rdstypes.DBSubnetGroup{{
					DBSubnetGroupName: aws.String("db-sbg-other"),
					VpcId:             aws.String("vpc-other"),
					Subnets:           []rdstypes.Subnet{{SubnetIdentifier: aws.String("subnet-other")}},
				}},
			}, nil
		},
		describeDBInstancesFn: func(_ context.Context, in *rds.DescribeDBInstancesInput) (*rds.DescribeDBInstancesOutput, error) {
			rdsCalls++
			if in.Marker == nil {
				return &rds.DescribeDBInstancesOutput{
					Marker: aws.String("rds-p2"),
					DBInstances: []rdstypes.DBInstance{{
						DBInstanceIdentifier: aws.String("db-target"),
						PubliclyAccessible:   aws.Bool(true),
						Endpoint:             &rdstypes.Endpoint{Address: aws.String("db-target.example.com"), Port: aws.Int32(5432)},
						DBSubnetGroup: &rdstypes.DBSubnetGroup{
							DBSubnetGroupName: aws.String("db-sbg-target"),
							VpcId:             aws.String("vpc-target"),
							Subnets:           []rdstypes.Subnet{{SubnetIdentifier: aws.String("subnet-pub")}},
						},
						VpcSecurityGroups: []rdstypes.VpcSecurityGroupMembership{{
							VpcSecurityGroupId: aws.String("sg-web"),
							Status:             aws.String("active"),
						}},
					}},
				}, nil
			}
			return &rds.DescribeDBInstancesOutput{
				DBInstances: []rdstypes.DBInstance{{
					DBInstanceIdentifier: aws.String("db-other"),
					DBSubnetGroup: &rdstypes.DBSubnetGroup{
						DBSubnetGroupName: aws.String("db-sbg-other"),
						VpcId:             aws.String("vpc-other"),
					},
				}},
			}, nil
		},
	}

	res, err := Collect(context.Background(), &Clients{
		STS:    &mockSTS{},
		EC2:    ec2Mock,
		RDS:    rdsMock,
		Region: "us-east-1",
	}, CollectOptions{VPCIDs: []string{"vpc-target"}})
	if err != nil {
		t.Fatalf("Collect unexpected error: %v", err)
	}
	if len(res.Errors) != 0 {
		t.Fatalf("expected no collector errors, got %+v", res.Errors)
	}
	if res.AccountID != "123456789012" || res.Region != "us-east-1" {
		t.Fatalf("unexpected account/region: %q / %q", res.AccountID, res.Region)
	}
	if instCalls != 2 || sgrCalls != 2 || rdsCalls != 2 || sbgCalls != 2 {
		t.Fatalf("expected 2 pages each; got inst=%d sgr=%d rds=%d sbg=%d", instCalls, sgrCalls, rdsCalls, sbgCalls)
	}

	snap := res.Snapshot
	if snap.Layer != model.LayerLive {
		t.Fatalf("expected LayerLive, got %q", snap.Layer)
	}
	if _, ok := snap.VPCs["vpc-target"]; !ok {
		t.Fatalf("missing vpc-target")
	}
	if _, ok := snap.Subnets["subnet-pub"]; !ok {
		t.Fatalf("missing subnet-pub")
	}
	if igw := snap.InternetGateways["igw-1"]; igw == nil || igw.IsEgressOnly || igw.VPCKey != "vpc-target" {
		t.Fatalf("unexpected igw-1: %+v", igw)
	}
	if eigw := snap.InternetGateways["eigw-1"]; eigw == nil || !eigw.IsEgressOnly {
		t.Fatalf("unexpected eigw-1: %+v", eigw)
	}

	rt := snap.RouteTables["rtb-1"]
	if rt == nil || !rt.IsMain || !slices.Equal(rt.SubnetKeys, []string{"subnet-pub"}) || len(rt.Routes) != 3 {
		t.Fatalf("unexpected rtb-1: %+v", rt)
	}
	if rt.Routes[0].DestinationCIDR != "0.0.0.0/0" || rt.Routes[0].GatewayID != "igw-1" || rt.Routes[0].State != "active" {
		t.Fatalf("unexpected route[0]: %+v", rt.Routes[0])
	}
	if rt.Routes[1].DestinationCIDR != "::/0" || rt.Routes[1].GatewayID != "eigw-1" || rt.Routes[1].State != "active" {
		t.Fatalf("unexpected route[1]: %+v", rt.Routes[1])
	}
	if rt.Routes[2].GatewayID != "nat-1" || rt.Routes[2].State != "blackhole" {
		t.Fatalf("unexpected route[2]: %+v", rt.Routes[2])
	}

	sg := snap.SecurityGroups["sg-web"]
	if sg == nil || len(sg.IngressRules) != 4 {
		t.Fatalf("expected 4 ingress rules on sg-web (egress and out-of-scope excluded), got %+v", sg)
	}
	if _, ok := snap.SecurityGroups["sg-other-vpc"]; ok {
		t.Fatalf("sg-other-vpc should not be present")
	}
	ruleKeys := make([]string, 0, len(sg.IngressRules))
	for _, r := range sg.IngressRules {
		ruleKeys = append(ruleKeys, r.CanonicalKey())
	}
	wantKeys := []string{
		"all:0-65535:source_sg:sg-app",
		"tcp:22-22:cidr_v4:198.51.100.0/24",
		"tcp:443-443:cidr_v6:2001:db8::/32",
		"udp:53-53:prefix_list:pl-12345",
	}
	for _, wk := range wantKeys {
		if !slices.Contains(ruleKeys, wk) {
			t.Errorf("missing expected rule key %q in %v", wk, ruleKeys)
		}
	}

	if _, ok := snap.Workloads["i-terminated"]; ok {
		t.Fatalf("terminated instance i-terminated should be excluded")
	}
	w1 := snap.Workloads["i-1"]
	if w1 == nil || w1.PublicIP != "198.51.100.42" {
		t.Fatalf("expected i-1 enriched with EIP 198.51.100.42, got %+v", w1)
	}
	if len(w1.ResolvedENIs) != 1 || w1.ResolvedENIs[0].PublicIP != "198.51.100.42" || w1.ResolvedENIs[0].AvailabilityZone != "us-east-1a" {
		t.Fatalf("expected i-1 ENI enriched, got %+v", w1.ResolvedENIs)
	}
	if !w1.PublicAddressing.HasPublic {
		t.Fatalf("expected i-1 PublicAddressing.HasPublic == true")
	}
	if _, ok := snap.EIPs["eipalloc-other"]; ok {
		t.Fatalf("out-of-scope EIP should be excluded")
	}
	if _, ok := snap.EIPs["eipalloc-1"]; !ok {
		t.Fatalf("missing eipalloc-1")
	}
	if w2 := snap.Workloads["i-2"]; w2 == nil || w2.PublicIP != "203.0.113.20" {
		t.Fatalf("expected i-2 from page 2, got %+v", w2)
	}
	if _, ok := snap.Workloads["db-other"]; ok {
		t.Fatalf("db-other outside target VPC should be excluded")
	}
	if _, ok := snap.DBSubnetGroups["db-sbg-other"]; ok {
		t.Fatalf("db-sbg-other outside target VPC should be excluded")
	}
	db := snap.Workloads["db-target"]
	if db == nil || !db.PubliclyAccessible || db.Port != 5432 || db.Endpoint != "db-target.example.com" {
		t.Fatalf("unexpected db-target: %+v", db)
	}

	if len(snap.FlowLogCoverages) != 3 {
		t.Fatalf("expected 3 scoped flow log coverages, got %+v", snap.FlowLogCoverages)
	}
	covByID := make(map[string]model.FlowLogCoverage)
	for _, c := range snap.FlowLogCoverages {
		covByID[c.ResourceID] = c
	}
	if c := covByID["vpc-target"]; c.ResourceType != "vpc" || !c.Active || c.TrafficType != "ALL" || c.CreatedAt == nil || !c.CreatedAt.Equal(createdAt) || !c.HasFlowDirection || !c.HasTCPFlags {
		t.Fatalf("unexpected vpc-target coverage: %+v", c)
	}
	if c := covByID["subnet-pub"]; c.ResourceType != "subnet" || c.Active || c.TrafficType != "ACCEPT" || !c.HasFlowDirection || c.HasTCPFlags {
		t.Fatalf("unexpected subnet-pub coverage: %+v", c)
	}
	if c := covByID["eni-1"]; c.ResourceType != "eni" || !c.Active || c.TrafficType != "REJECT" || c.HasFlowDirection || !c.HasTCPFlags {
		t.Fatalf("unexpected eni-1 coverage: %+v", c)
	}
}

func TestRDSToENIDisambiguationExactAndAmbiguous(t *testing.T) {
	makeDB := func(id, sbg string, sgIDs ...string) rdstypes.DBInstance {
		memberships := make([]rdstypes.VpcSecurityGroupMembership, 0, len(sgIDs))
		for _, sg := range sgIDs {
			memberships = append(memberships, rdstypes.VpcSecurityGroupMembership{
				VpcSecurityGroupId: aws.String(sg),
				Status:             aws.String("active"),
			})
		}
		return rdstypes.DBInstance{
			DBInstanceIdentifier: aws.String(id),
			DBSubnetGroup: &rdstypes.DBSubnetGroup{
				DBSubnetGroupName: aws.String(sbg),
				VpcId:             aws.String("vpc-1"),
				Subnets: []rdstypes.Subnet{
					{SubnetIdentifier: aws.String("subnet-a")},
					{SubnetIdentifier: aws.String("subnet-b")},
				},
			},
			VpcSecurityGroups: memberships,
		}
	}

	makeENI := func(id, subnet, az, desc string, sgIDs ...string) ec2types.NetworkInterface {
		groups := make([]ec2types.GroupIdentifier, 0, len(sgIDs))
		for _, sg := range sgIDs {
			groups = append(groups, ec2types.GroupIdentifier{GroupId: aws.String(sg)})
		}
		return ec2types.NetworkInterface{
			NetworkInterfaceId: aws.String(id),
			VpcId:              aws.String("vpc-1"),
			SubnetId:           aws.String(subnet),
			AvailabilityZone:   aws.String(az),
			PrivateIpAddress:   aws.String("10.0.1.5"),
			Description:        aws.String(desc),
			Groups:             groups,
		}
	}

	tests := []struct {
		name     string
		dbs      []rdstypes.DBInstance
		enis     []ec2types.NetworkInterface
		wantConf map[string]string
		wantENIs map[string][]string
	}{
		{
			name: "exact single-AZ",
			dbs:  []rdstypes.DBInstance{makeDB("db-1", "sbg-1", "sg-2", "sg-1")},
			enis: []ec2types.NetworkInterface{
				makeENI("eni-rds-1", "subnet-a", "us-east-1a", "RDSNetworkInterface", "sg-1", "sg-2"),
				makeENI("eni-other-desc", "subnet-a", "us-east-1a", "Other", "sg-1", "sg-2"),
				makeENI("eni-other-sg", "subnet-a", "us-east-1a", "RDSNetworkInterface", "sg-1"),
				makeENI("eni-other-subnet", "subnet-z", "us-east-1a", "RDSNetworkInterface", "sg-1", "sg-2"),
			},
			wantConf: map[string]string{"db-1": "exact"},
			wantENIs: map[string][]string{"db-1": {"eni-rds-1"}},
		},
		{
			name: "exact multi-AZ distinct AZs",
			dbs:  []rdstypes.DBInstance{makeDB("db-1", "sbg-1", "sg-1")},
			enis: []ec2types.NetworkInterface{
				makeENI("eni-b", "subnet-b", "us-east-1b", "RDSNetworkInterface", "sg-1"),
				makeENI("eni-a", "subnet-a", "us-east-1a", "RDSNetworkInterface", "sg-1"),
			},
			wantConf: map[string]string{"db-1": "exact"},
			wantENIs: map[string][]string{"db-1": {"eni-a", "eni-b"}},
		},
		{
			name: "ambiguous competing RDS instances",
			dbs: []rdstypes.DBInstance{
				makeDB("db-1", "sbg-1", "sg-1", "sg-2"),
				makeDB("db-2", "sbg-1", "sg-2", "sg-1"),
			},
			enis: []ec2types.NetworkInterface{
				makeENI("eni-1", "subnet-a", "us-east-1a", "RDSNetworkInterface", "sg-1", "sg-2"),
				makeENI("eni-2", "subnet-b", "us-east-1b", "RDSNetworkInterface", "sg-1", "sg-2"),
			},
			wantConf: map[string]string{"db-1": "ambiguous", "db-2": "ambiguous"},
			wantENIs: map[string][]string{"db-1": nil, "db-2": nil},
		},
		{
			name: "ambiguous competing RDS instances with distinct DBSubnetGroup names",
			dbs: []rdstypes.DBInstance{
				makeDB("orders-db", "orders-db-subnets", "sg-1", "sg-2"),
				makeDB("billing-db", "billing-db-subnets", "sg-2", "sg-1"),
			},
			enis: []ec2types.NetworkInterface{
				makeENI("eni-1", "subnet-a", "us-east-1a", "RDSNetworkInterface", "sg-1", "sg-2"),
				makeENI("eni-2", "subnet-b", "us-east-1b", "RDSNetworkInterface", "sg-1", "sg-2"),
			},
			wantConf: map[string]string{"orders-db": "ambiguous", "billing-db": "ambiguous"},
			wantENIs: map[string][]string{"orders-db": nil, "billing-db": nil},
		},
		{
			name: "ambiguous duplicate AZ",
			dbs:  []rdstypes.DBInstance{makeDB("db-1", "sbg-1", "sg-1")},
			enis: []ec2types.NetworkInterface{
				makeENI("eni-1", "subnet-a", "us-east-1a", "RDSNetworkInterface", "sg-1"),
				makeENI("eni-2", "subnet-a", "us-east-1a", "RDSNetworkInterface", "sg-1"),
			},
			wantConf: map[string]string{"db-1": "ambiguous"},
			wantENIs: map[string][]string{"db-1": nil},
		},
		{
			name: "ambiguous more than two ENIs",
			dbs:  []rdstypes.DBInstance{makeDB("db-1", "sbg-1", "sg-1")},
			enis: []ec2types.NetworkInterface{
				makeENI("eni-1", "subnet-a", "us-east-1a", "RDSNetworkInterface", "sg-1"),
				makeENI("eni-2", "subnet-b", "us-east-1b", "RDSNetworkInterface", "sg-1"),
				makeENI("eni-3", "subnet-b", "us-east-1c", "RDSNetworkInterface", "sg-1"),
			},
			wantConf: map[string]string{"db-1": "ambiguous"},
			wantENIs: map[string][]string{"db-1": nil},
		},
		{
			name:     "none when zero ENIs match",
			dbs:      []rdstypes.DBInstance{makeDB("db-1", "sbg-1", "sg-1")},
			enis:     nil,
			wantConf: map[string]string{"db-1": "none"},
			wantENIs: map[string][]string{"db-1": nil},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			res, err := Collect(context.Background(), &Clients{
				STS: &mockSTS{},
				EC2: &mockEC2{
					describeNetworkInterfacesFn: func(_ context.Context, _ *ec2.DescribeNetworkInterfacesInput) (*ec2.DescribeNetworkInterfacesOutput, error) {
						return &ec2.DescribeNetworkInterfacesOutput{NetworkInterfaces: tc.enis}, nil
					},
				},
				RDS: &mockRDS{
					describeDBInstancesFn: func(_ context.Context, _ *rds.DescribeDBInstancesInput) (*rds.DescribeDBInstancesOutput, error) {
						return &rds.DescribeDBInstancesOutput{DBInstances: tc.dbs}, nil
					},
				},
				Region: "us-east-1",
			}, CollectOptions{})
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			for id, wantConf := range tc.wantConf {
				w := res.Snapshot.Workloads[id]
				if w == nil {
					t.Fatalf("missing workload %s", id)
				}
				if w.ENIMatchConfidence != wantConf {
					t.Errorf("%s confidence = %q, want %q", id, w.ENIMatchConfidence, wantConf)
				}
				var gotIDs []string
				for _, eni := range w.ResolvedENIs {
					gotIDs = append(gotIDs, eni.ID)
				}
				if !slices.Equal(gotIDs, tc.wantENIs[id]) {
					t.Errorf("%s ResolvedENIs = %v, want %v", id, gotIDs, tc.wantENIs[id])
				}
			}
		})
	}
}

func TestPartialAccessDeniedDoesNotCrash(t *testing.T) {
	t.Run("ec2 and rds denied keep healthy data", func(t *testing.T) {
		res, err := Collect(context.Background(), &Clients{
			STS: &mockSTS{},
			EC2: &mockEC2{
				describeVpcsFn: func(_ context.Context, _ *ec2.DescribeVpcsInput) (*ec2.DescribeVpcsOutput, error) {
					return &ec2.DescribeVpcsOutput{
						Vpcs: []ec2types.Vpc{{VpcId: aws.String("vpc-1"), CidrBlock: aws.String("10.0.0.0/16")}},
					}, nil
				},
				describeFlowLogsFn: func(_ context.Context, _ *ec2.DescribeFlowLogsInput) (*ec2.DescribeFlowLogsOutput, error) {
					return nil, apiErr("UnauthorizedOperation", "not authorized")
				},
			},
			RDS: &mockRDS{
				describeDBInstancesFn: func(_ context.Context, _ *rds.DescribeDBInstancesInput) (*rds.DescribeDBInstancesOutput, error) {
					return nil, apiErr("AccessDeniedException", "denied")
				},
			},
			Region: "us-west-2",
		}, CollectOptions{})
		if err != nil {
			t.Fatalf("expected partial CollectResult, got error: %v", err)
		}
		if res == nil || res.Snapshot == nil {
			t.Fatalf("expected non-nil result and snapshot")
		}
		if _, ok := res.Snapshot.VPCs["vpc-1"]; !ok {
			t.Fatalf("healthy vpc-1 should be preserved")
		}
		denied := make(map[string]bool)
		for _, ce := range res.Errors {
			if ce.AccessDenied {
				denied[ce.Action] = true
			}
		}
		if !denied["ec2:DescribeFlowLogs"] || !denied["rds:DescribeDBInstances"] {
			t.Fatalf("expected AccessDenied errors for DescribeFlowLogs and DescribeDBInstances, got %+v", res.Errors)
		}
	})

	t.Run("sts access denied records error and continues", func(t *testing.T) {
		res, err := Collect(context.Background(), &Clients{
			STS: &mockSTS{
				fn: func(_ context.Context, _ *sts.GetCallerIdentityInput) (*sts.GetCallerIdentityOutput, error) {
					return nil, apiErr("AccessDenied", "denied")
				},
			},
			EC2: &mockEC2{
				describeVpcsFn: func(_ context.Context, _ *ec2.DescribeVpcsInput) (*ec2.DescribeVpcsOutput, error) {
					return &ec2.DescribeVpcsOutput{
						Vpcs: []ec2types.Vpc{{VpcId: aws.String("vpc-1")}},
					}, nil
				},
			},
			RDS:    &mockRDS{},
			Region: "us-east-1",
		}, CollectOptions{})
		if err != nil {
			t.Fatalf("expected partial result on STS AccessDenied, got error: %v", err)
		}
		if _, ok := res.Snapshot.VPCs["vpc-1"]; !ok {
			t.Fatalf("expected EC2 collection to proceed after STS AccessDenied")
		}
		found := false
		for _, ce := range res.Errors {
			if ce.Action == "sts:GetCallerIdentity" && ce.AccessDenied {
				found = true
			}
		}
		if !found {
			t.Fatalf("expected AccessDenied CollectorError for sts:GetCallerIdentity, got %+v", res.Errors)
		}
	})

	t.Run("sts auth failure returns operational error", func(t *testing.T) {
		_, err := Collect(context.Background(), &Clients{
			STS: &mockSTS{
				fn: func(_ context.Context, _ *sts.GetCallerIdentityInput) (*sts.GetCallerIdentityOutput, error) {
					return nil, apiErr("AuthFailure", "bad creds")
				},
			},
			EC2:    &mockEC2{},
			RDS:    &mockRDS{},
			Region: "us-east-1",
		}, CollectOptions{})
		if err == nil {
			t.Fatalf("expected error on AuthFailure")
		}
	})

	t.Run("non-access-denied partial ec2 error keeps healthy data", func(t *testing.T) {
		res, err := Collect(context.Background(), &Clients{
			STS: &mockSTS{},
			EC2: &mockEC2{
				describeVpcsFn: func(_ context.Context, _ *ec2.DescribeVpcsInput) (*ec2.DescribeVpcsOutput, error) {
					return &ec2.DescribeVpcsOutput{
						Vpcs: []ec2types.Vpc{{VpcId: aws.String("vpc-1")}},
					}, nil
				},
				describeFlowLogsFn: func(_ context.Context, _ *ec2.DescribeFlowLogsInput) (*ec2.DescribeFlowLogsOutput, error) {
					return nil, errors.New("network reset")
				},
			},
			RDS:    &mockRDS{},
			Region: "us-east-1",
		}, CollectOptions{})
		if err != nil {
			t.Fatalf("expected partial result, got error: %v", err)
		}
		if _, ok := res.Snapshot.VPCs["vpc-1"]; !ok {
			t.Fatalf("expected vpc-1 preserved")
		}
		if len(res.Errors) != 1 || res.Errors[0].AccessDenied {
			t.Fatalf("expected single non-AccessDenied error, got %+v", res.Errors)
		}
	})
}

func TestRunDoctorProbesWithoutDryRun(t *testing.T) {
	assertNoDryRunAndLimit := func(t *testing.T, name string, dryRun *bool, maxResults *int32, wantMax int32) {
		t.Helper()
		if dryRun != nil && *dryRun {
			t.Errorf("%s set DryRun=true", name)
		}
		if aws.ToInt32(maxResults) != wantMax {
			t.Errorf("%s MaxResults/MaxRecords = %d, want %d", name, aws.ToInt32(maxResults), wantMax)
		}
	}

	t.Run("denied probe plus optional cw log group", func(t *testing.T) {
		var cwDescribeCalled, cwStartCalled, cwGetCalled bool
		var startDelta int64

		ec2Mock := &mockEC2{
			describeVpcsFn: func(_ context.Context, in *ec2.DescribeVpcsInput) (*ec2.DescribeVpcsOutput, error) {
				assertNoDryRunAndLimit(t, "DescribeVpcs", in.DryRun, in.MaxResults, 5)
				return &ec2.DescribeVpcsOutput{}, nil
			},
			describeSubnetsFn: func(_ context.Context, in *ec2.DescribeSubnetsInput) (*ec2.DescribeSubnetsOutput, error) {
				assertNoDryRunAndLimit(t, "DescribeSubnets", in.DryRun, in.MaxResults, 5)
				return &ec2.DescribeSubnetsOutput{}, nil
			},
			describeRouteTablesFn: func(_ context.Context, in *ec2.DescribeRouteTablesInput) (*ec2.DescribeRouteTablesOutput, error) {
				assertNoDryRunAndLimit(t, "DescribeRouteTables", in.DryRun, in.MaxResults, 5)
				return &ec2.DescribeRouteTablesOutput{}, nil
			},
			describeInternetGatewaysFn: func(_ context.Context, in *ec2.DescribeInternetGatewaysInput) (*ec2.DescribeInternetGatewaysOutput, error) {
				assertNoDryRunAndLimit(t, "DescribeInternetGateways", in.DryRun, in.MaxResults, 5)
				return &ec2.DescribeInternetGatewaysOutput{}, nil
			},
			describeAddressesFn: func(_ context.Context, in *ec2.DescribeAddressesInput) (*ec2.DescribeAddressesOutput, error) {
				if in.DryRun != nil && *in.DryRun {
					t.Errorf("DescribeAddresses set DryRun=true")
				}
				return &ec2.DescribeAddressesOutput{}, nil
			},
			describeSecurityGroupsFn: func(_ context.Context, in *ec2.DescribeSecurityGroupsInput) (*ec2.DescribeSecurityGroupsOutput, error) {
				assertNoDryRunAndLimit(t, "DescribeSecurityGroups", in.DryRun, in.MaxResults, 5)
				return &ec2.DescribeSecurityGroupsOutput{}, nil
			},
			describeSecurityGroupRulesFn: func(_ context.Context, in *ec2.DescribeSecurityGroupRulesInput) (*ec2.DescribeSecurityGroupRulesOutput, error) {
				assertNoDryRunAndLimit(t, "DescribeSecurityGroupRules", in.DryRun, in.MaxResults, 5)
				return &ec2.DescribeSecurityGroupRulesOutput{}, nil
			},
			describeInstancesFn: func(_ context.Context, in *ec2.DescribeInstancesInput) (*ec2.DescribeInstancesOutput, error) {
				assertNoDryRunAndLimit(t, "DescribeInstances", in.DryRun, in.MaxResults, 5)
				return &ec2.DescribeInstancesOutput{}, nil
			},
			describeNetworkInterfacesFn: func(_ context.Context, in *ec2.DescribeNetworkInterfacesInput) (*ec2.DescribeNetworkInterfacesOutput, error) {
				assertNoDryRunAndLimit(t, "DescribeNetworkInterfaces", in.DryRun, in.MaxResults, 5)
				return &ec2.DescribeNetworkInterfacesOutput{}, nil
			},
			describeFlowLogsFn: func(_ context.Context, in *ec2.DescribeFlowLogsInput) (*ec2.DescribeFlowLogsOutput, error) {
				assertNoDryRunAndLimit(t, "DescribeFlowLogs", in.DryRun, in.MaxResults, 5)
				return nil, apiErr("UnauthorizedOperation", "flow logs denied")
			},
		}

		rdsMock := &mockRDS{
			describeDBInstancesFn: func(_ context.Context, in *rds.DescribeDBInstancesInput) (*rds.DescribeDBInstancesOutput, error) {
				assertNoDryRunAndLimit(t, "DescribeDBInstances", nil, in.MaxRecords, 20)
				return &rds.DescribeDBInstancesOutput{}, nil
			},
			describeDBSubnetGroupsFn: func(_ context.Context, in *rds.DescribeDBSubnetGroupsInput) (*rds.DescribeDBSubnetGroupsOutput, error) {
				assertNoDryRunAndLimit(t, "DescribeDBSubnetGroups", nil, in.MaxRecords, 20)
				return &rds.DescribeDBSubnetGroupsOutput{}, nil
			},
		}

		cwMock := &mockCWLogs{
			describeLogGroupsFn: func(_ context.Context, in *cloudwatchlogs.DescribeLogGroupsInput) (*cloudwatchlogs.DescribeLogGroupsOutput, error) {
				cwDescribeCalled = true
				if aws.ToString(in.LogGroupNamePrefix) != "/aws/vpc/flow-logs" {
					t.Errorf("unexpected LogGroupNamePrefix %q", aws.ToString(in.LogGroupNamePrefix))
				}
				return &cloudwatchlogs.DescribeLogGroupsOutput{}, nil
			},
			startQueryFn: func(_ context.Context, in *cloudwatchlogs.StartQueryInput) (*cloudwatchlogs.StartQueryOutput, error) {
				cwStartCalled = true
				startDelta = aws.ToInt64(in.EndTime) - aws.ToInt64(in.StartTime)
				return &cloudwatchlogs.StartQueryOutput{QueryId: aws.String("doc-q-1")}, nil
			},
			getQueryResultsFn: func(_ context.Context, in *cloudwatchlogs.GetQueryResultsInput) (*cloudwatchlogs.GetQueryResultsOutput, error) {
				cwGetCalled = true
				if aws.ToString(in.QueryId) != "doc-q-1" {
					t.Errorf("unexpected QueryId %q", aws.ToString(in.QueryId))
				}
				return &cloudwatchlogs.GetQueryResultsOutput{Status: cwtypes.QueryStatusComplete}, nil
			},
		}

		res, err := RunDoctor(context.Background(), &Clients{
			STS:    &mockSTS{},
			EC2:    ec2Mock,
			RDS:    rdsMock,
			CWLogs: cwMock,
			Region: "us-east-1",
		}, "/aws/vpc/flow-logs")
		if err != nil {
			t.Fatalf("RunDoctor unexpected error: %v", err)
		}
		if res.AccountID != "123456789012" || res.ARN == "" || res.Region != "us-east-1" {
			t.Fatalf("unexpected doctor identity: %+v", res)
		}
		if res.AllOK || !res.HasAccessDenied {
			t.Fatalf("expected AllOK=false HasAccessDenied=true, got %+v", res)
		}
		if !cwDescribeCalled || !cwStartCalled || !cwGetCalled {
			t.Fatalf("expected all 3 CW probes called, got describe=%v start=%v get=%v", cwDescribeCalled, cwStartCalled, cwGetCalled)
		}
		if startDelta != 60 {
			t.Fatalf("expected 60s CW doctor window, got %ds", startDelta)
		}
		if len(res.Probes) != 16 {
			t.Fatalf("expected 16 probes (13 core + 3 CW), got %d: %+v", len(res.Probes), res.Probes)
		}
		var flowStatus string
		for _, p := range res.Probes {
			if p.Action == "ec2:DescribeFlowLogs" {
				flowStatus = p.Status
			}
		}
		if flowStatus != "access_denied" {
			t.Fatalf("expected ec2:DescribeFlowLogs status access_denied, got %q", flowStatus)
		}
	})

	t.Run("all core ok without cw log group", func(t *testing.T) {
		cwCalled := false
		res, err := RunDoctor(context.Background(), &Clients{
			STS: &mockSTS{},
			EC2: &mockEC2{},
			RDS: &mockRDS{},
			CWLogs: &mockCWLogs{
				describeLogGroupsFn: func(_ context.Context, _ *cloudwatchlogs.DescribeLogGroupsInput) (*cloudwatchlogs.DescribeLogGroupsOutput, error) {
					cwCalled = true
					return &cloudwatchlogs.DescribeLogGroupsOutput{}, nil
				},
			},
			Region: "us-east-1",
		}, "")
		if err != nil {
			t.Fatalf("RunDoctor unexpected error: %v", err)
		}
		if cwCalled {
			t.Fatalf("CW probes must not run when cwLogGroup is empty")
		}
		if !res.AllOK || res.HasAccessDenied || len(res.Probes) != 13 {
			t.Fatalf("expected 13 ok probes, got %+v", res)
		}
	})

	t.Run("sts access denied still probes remaining actions", func(t *testing.T) {
		res, err := RunDoctor(context.Background(), &Clients{
			STS: &mockSTS{
				fn: func(_ context.Context, _ *sts.GetCallerIdentityInput) (*sts.GetCallerIdentityOutput, error) {
					return nil, apiErr("AccessDenied", "sts denied")
				},
			},
			EC2:    &mockEC2{},
			RDS:    &mockRDS{},
			Region: "us-east-1",
		}, "")
		if err != nil {
			t.Fatalf("expected doctor result on STS AccessDenied, got error: %v", err)
		}
		if res.AllOK || !res.HasAccessDenied || len(res.Probes) != 13 {
			t.Fatalf("expected AllOK=false HasAccessDenied=true and 13 probes, got %+v", res)
		}
	})

	t.Run("sts non-access-denied returns operational error", func(t *testing.T) {
		_, err := RunDoctor(context.Background(), &Clients{
			STS: &mockSTS{
				fn: func(_ context.Context, _ *sts.GetCallerIdentityInput) (*sts.GetCallerIdentityOutput, error) {
					return nil, apiErr("AuthFailure", "bad creds")
				},
			},
			EC2:    &mockEC2{},
			RDS:    &mockRDS{},
			Region: "us-east-1",
		}, "")
		if err == nil {
			t.Fatalf("expected operational error on STS AuthFailure")
		}
	})
}

func TestCollectSecurityGroupRulesChunksLargeVPC(t *testing.T) {
	const totalSGs = 250
	sgs := make([]ec2types.SecurityGroup, 0, totalSGs)
	for i := range totalSGs {
		id := fmt.Sprintf("sg-%03d", i)
		sgs = append(sgs, ec2types.SecurityGroup{
			GroupId:   aws.String(id),
			GroupName: aws.String(fmt.Sprintf("sg-name-%03d", i)),
			VpcId:     aws.String("vpc-big"),
		})
	}

	var batchSizes []int
	seenRuleSGs := make(map[string]bool, totalSGs)
	ec2Mock := &mockEC2{
		describeSecurityGroupsFn: func(_ context.Context, in *ec2.DescribeSecurityGroupsInput) (*ec2.DescribeSecurityGroupsOutput, error) {
			if !hasFilter(in.Filters, "vpc-id", "vpc-big") {
				t.Errorf("DescribeSecurityGroups missing vpc-id filter: %+v", in.Filters)
			}
			return &ec2.DescribeSecurityGroupsOutput{SecurityGroups: sgs}, nil
		},
		describeSecurityGroupRulesFn: func(_ context.Context, in *ec2.DescribeSecurityGroupRulesInput) (*ec2.DescribeSecurityGroupRulesOutput, error) {
			var groupIDs []string
			for _, f := range in.Filters {
				if aws.ToString(f.Name) == "group-id" {
					groupIDs = f.Values
				}
			}
			if len(groupIDs) == 0 || len(groupIDs) > 200 {
				return nil, fmt.Errorf("invalid group-id filter size: %d", len(groupIDs))
			}
			if in.NextToken == nil {
				batchSizes = append(batchSizes, len(groupIDs))
				if len(groupIDs) > 1 {
					return &ec2.DescribeSecurityGroupRulesOutput{
						NextToken: aws.String("page-2"),
						SecurityGroupRules: []ec2types.SecurityGroupRule{{
							GroupId:    aws.String(groupIDs[0]),
							IsEgress:   aws.Bool(false),
							IpProtocol: aws.String("tcp"),
							FromPort:   aws.Int32(443),
							ToPort:     aws.Int32(443),
							CidrIpv4:   aws.String("10.0.0.0/8"),
						}},
					}, nil
				}
			}
			start := 0
			if in.NextToken != nil && len(groupIDs) > 1 {
				start = 1
			}
			rules := make([]ec2types.SecurityGroupRule, 0, len(groupIDs)-start)
			for _, gid := range groupIDs[start:] {
				rules = append(rules, ec2types.SecurityGroupRule{
					GroupId:    aws.String(gid),
					IsEgress:   aws.Bool(false),
					IpProtocol: aws.String("tcp"),
					FromPort:   aws.Int32(443),
					ToPort:     aws.Int32(443),
					CidrIpv4:   aws.String("10.0.0.0/8"),
				})
				seenRuleSGs[gid] = true
			}
			if start == 1 {
				seenRuleSGs[groupIDs[0]] = true
			}
			return &ec2.DescribeSecurityGroupRulesOutput{SecurityGroupRules: rules}, nil
		},
	}

	res, err := Collect(context.Background(), &Clients{
		STS:    &mockSTS{},
		EC2:    ec2Mock,
		RDS:    &mockRDS{},
		Region: "us-east-1",
	}, CollectOptions{VPCIDs: []string{"vpc-big"}})
	if err != nil {
		t.Fatalf("Collect unexpected error: %v", err)
	}
	if len(res.Errors) != 0 {
		t.Fatalf("expected no collector errors, got %+v", res.Errors)
	}
	if !slices.Equal(batchSizes, []int{200, 50}) {
		t.Fatalf("expected group-id batch sizes [200 50], got %v", batchSizes)
	}
	if len(seenRuleSGs) != totalSGs {
		t.Fatalf("expected rules requested for %d SGs, got %d", totalSGs, len(seenRuleSGs))
	}
	for i := range totalSGs {
		id := fmt.Sprintf("sg-%03d", i)
		sg := res.Snapshot.SecurityGroups[id]
		if sg == nil || len(sg.IngressRules) != 1 || sg.IngressRules[0].CanonicalKey() != "tcp:443-443:cidr_v4:10.0.0.0/8" {
			t.Fatalf("unexpected ingress rules for %s: %+v", id, sg)
		}
	}
}
