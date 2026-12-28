package aws

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/athena"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs"
	cwtypes "github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs/types"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/aws-sdk-go-v2/service/ecs"
	ecstypes "github.com/aws/aws-sdk-go-v2/service/ecs/types"
	"github.com/aws/aws-sdk-go-v2/service/eks"
	ekstypes "github.com/aws/aws-sdk-go-v2/service/eks/types"
	"github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2"
	elbv2types "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2/types"
	"github.com/aws/aws-sdk-go-v2/service/rds"
	rdstypes "github.com/aws/aws-sdk-go-v2/service/rds/types"
	"github.com/aws/aws-sdk-go-v2/service/s3"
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

type mockEC2Extras struct {
	describeNetworkAclsFn         func(ctx context.Context, in *ec2.DescribeNetworkAclsInput) (*ec2.DescribeNetworkAclsOutput, error)
	describeManagedPrefixListsFn  func(ctx context.Context, in *ec2.DescribeManagedPrefixListsInput) (*ec2.DescribeManagedPrefixListsOutput, error)
	getManagedPrefixListEntriesFn func(ctx context.Context, in *ec2.GetManagedPrefixListEntriesInput) (*ec2.GetManagedPrefixListEntriesOutput, error)
}

func (m *mockEC2Extras) DescribeNetworkAcls(ctx context.Context, in *ec2.DescribeNetworkAclsInput, _ ...func(*ec2.Options)) (*ec2.DescribeNetworkAclsOutput, error) {
	if m.describeNetworkAclsFn != nil {
		return m.describeNetworkAclsFn(ctx, in)
	}
	return &ec2.DescribeNetworkAclsOutput{}, nil
}

func (m *mockEC2Extras) DescribeManagedPrefixLists(ctx context.Context, in *ec2.DescribeManagedPrefixListsInput, _ ...func(*ec2.Options)) (*ec2.DescribeManagedPrefixListsOutput, error) {
	if m.describeManagedPrefixListsFn != nil {
		return m.describeManagedPrefixListsFn(ctx, in)
	}
	return &ec2.DescribeManagedPrefixListsOutput{}, nil
}

func (m *mockEC2Extras) GetManagedPrefixListEntries(ctx context.Context, in *ec2.GetManagedPrefixListEntriesInput, _ ...func(*ec2.Options)) (*ec2.GetManagedPrefixListEntriesOutput, error) {
	if m.getManagedPrefixListEntriesFn != nil {
		return m.getManagedPrefixListEntriesFn(ctx, in)
	}
	return &ec2.GetManagedPrefixListEntriesOutput{}, nil
}

type mockEC2WithExtras struct {
	*mockEC2
	*mockEC2Extras
}

type mockELBv2 struct {
	describeLoadBalancersFn func(ctx context.Context, in *elasticloadbalancingv2.DescribeLoadBalancersInput) (*elasticloadbalancingv2.DescribeLoadBalancersOutput, error)
	describeListenersFn     func(ctx context.Context, in *elasticloadbalancingv2.DescribeListenersInput) (*elasticloadbalancingv2.DescribeListenersOutput, error)
	describeRulesFn         func(ctx context.Context, in *elasticloadbalancingv2.DescribeRulesInput) (*elasticloadbalancingv2.DescribeRulesOutput, error)
	describeTargetGroupsFn  func(ctx context.Context, in *elasticloadbalancingv2.DescribeTargetGroupsInput) (*elasticloadbalancingv2.DescribeTargetGroupsOutput, error)
	describeTargetHealthFn  func(ctx context.Context, in *elasticloadbalancingv2.DescribeTargetHealthInput) (*elasticloadbalancingv2.DescribeTargetHealthOutput, error)
}

func (m *mockELBv2) DescribeLoadBalancers(ctx context.Context, in *elasticloadbalancingv2.DescribeLoadBalancersInput, _ ...func(*elasticloadbalancingv2.Options)) (*elasticloadbalancingv2.DescribeLoadBalancersOutput, error) {
	if m.describeLoadBalancersFn != nil {
		return m.describeLoadBalancersFn(ctx, in)
	}
	return &elasticloadbalancingv2.DescribeLoadBalancersOutput{}, nil
}

func (m *mockELBv2) DescribeListeners(ctx context.Context, in *elasticloadbalancingv2.DescribeListenersInput, _ ...func(*elasticloadbalancingv2.Options)) (*elasticloadbalancingv2.DescribeListenersOutput, error) {
	if m.describeListenersFn != nil {
		return m.describeListenersFn(ctx, in)
	}
	return &elasticloadbalancingv2.DescribeListenersOutput{}, nil
}

func (m *mockELBv2) DescribeRules(ctx context.Context, in *elasticloadbalancingv2.DescribeRulesInput, _ ...func(*elasticloadbalancingv2.Options)) (*elasticloadbalancingv2.DescribeRulesOutput, error) {
	if m.describeRulesFn != nil {
		return m.describeRulesFn(ctx, in)
	}
	return &elasticloadbalancingv2.DescribeRulesOutput{}, nil
}

func (m *mockELBv2) DescribeTargetGroups(ctx context.Context, in *elasticloadbalancingv2.DescribeTargetGroupsInput, _ ...func(*elasticloadbalancingv2.Options)) (*elasticloadbalancingv2.DescribeTargetGroupsOutput, error) {
	if m.describeTargetGroupsFn != nil {
		return m.describeTargetGroupsFn(ctx, in)
	}
	return &elasticloadbalancingv2.DescribeTargetGroupsOutput{}, nil
}

func (m *mockELBv2) DescribeTargetHealth(ctx context.Context, in *elasticloadbalancingv2.DescribeTargetHealthInput, _ ...func(*elasticloadbalancingv2.Options)) (*elasticloadbalancingv2.DescribeTargetHealthOutput, error) {
	if m.describeTargetHealthFn != nil {
		return m.describeTargetHealthFn(ctx, in)
	}
	return &elasticloadbalancingv2.DescribeTargetHealthOutput{}, nil
}

type mockECS struct {
	listClustersFn     func(ctx context.Context, in *ecs.ListClustersInput) (*ecs.ListClustersOutput, error)
	listServicesFn     func(ctx context.Context, in *ecs.ListServicesInput) (*ecs.ListServicesOutput, error)
	describeServicesFn func(ctx context.Context, in *ecs.DescribeServicesInput) (*ecs.DescribeServicesOutput, error)
	listTasksFn        func(ctx context.Context, in *ecs.ListTasksInput) (*ecs.ListTasksOutput, error)
	describeTasksFn    func(ctx context.Context, in *ecs.DescribeTasksInput) (*ecs.DescribeTasksOutput, error)
}

func (m *mockECS) ListClusters(ctx context.Context, in *ecs.ListClustersInput, _ ...func(*ecs.Options)) (*ecs.ListClustersOutput, error) {
	if m.listClustersFn != nil {
		return m.listClustersFn(ctx, in)
	}
	return &ecs.ListClustersOutput{}, nil
}

func (m *mockECS) ListServices(ctx context.Context, in *ecs.ListServicesInput, _ ...func(*ecs.Options)) (*ecs.ListServicesOutput, error) {
	if m.listServicesFn != nil {
		return m.listServicesFn(ctx, in)
	}
	return &ecs.ListServicesOutput{}, nil
}

func (m *mockECS) DescribeServices(ctx context.Context, in *ecs.DescribeServicesInput, _ ...func(*ecs.Options)) (*ecs.DescribeServicesOutput, error) {
	if m.describeServicesFn != nil {
		return m.describeServicesFn(ctx, in)
	}
	return &ecs.DescribeServicesOutput{}, nil
}

func (m *mockECS) ListTasks(ctx context.Context, in *ecs.ListTasksInput, _ ...func(*ecs.Options)) (*ecs.ListTasksOutput, error) {
	if m.listTasksFn != nil {
		return m.listTasksFn(ctx, in)
	}
	return &ecs.ListTasksOutput{}, nil
}

func (m *mockECS) DescribeTasks(ctx context.Context, in *ecs.DescribeTasksInput, _ ...func(*ecs.Options)) (*ecs.DescribeTasksOutput, error) {
	if m.describeTasksFn != nil {
		return m.describeTasksFn(ctx, in)
	}
	return &ecs.DescribeTasksOutput{}, nil
}

type mockEKS struct {
	listClustersFn    func(ctx context.Context, in *eks.ListClustersInput) (*eks.ListClustersOutput, error)
	describeClusterFn func(ctx context.Context, in *eks.DescribeClusterInput) (*eks.DescribeClusterOutput, error)
}

func (m *mockEKS) ListClusters(ctx context.Context, in *eks.ListClustersInput, _ ...func(*eks.Options)) (*eks.ListClustersOutput, error) {
	if m.listClustersFn != nil {
		return m.listClustersFn(ctx, in)
	}
	return &eks.ListClustersOutput{}, nil
}

func (m *mockEKS) DescribeCluster(ctx context.Context, in *eks.DescribeClusterInput, _ ...func(*eks.Options)) (*eks.DescribeClusterOutput, error) {
	if m.describeClusterFn != nil {
		return m.describeClusterFn(ctx, in)
	}
	return &eks.DescribeClusterOutput{}, nil
}

type mockS3 struct {
	listObjectsV2Fn func(ctx context.Context, in *s3.ListObjectsV2Input) (*s3.ListObjectsV2Output, error)
	getObjectFn     func(ctx context.Context, in *s3.GetObjectInput) (*s3.GetObjectOutput, error)
}

func (m *mockS3) ListObjectsV2(ctx context.Context, in *s3.ListObjectsV2Input, _ ...func(*s3.Options)) (*s3.ListObjectsV2Output, error) {
	if m.listObjectsV2Fn != nil {
		return m.listObjectsV2Fn(ctx, in)
	}
	return &s3.ListObjectsV2Output{}, nil
}

func (m *mockS3) GetObject(ctx context.Context, in *s3.GetObjectInput, _ ...func(*s3.Options)) (*s3.GetObjectOutput, error) {
	if m.getObjectFn != nil {
		return m.getObjectFn(ctx, in)
	}
	return &s3.GetObjectOutput{}, nil
}

type mockAthena struct {
	startQueryExecutionFn func(ctx context.Context, in *athena.StartQueryExecutionInput) (*athena.StartQueryExecutionOutput, error)
	getQueryExecutionFn   func(ctx context.Context, in *athena.GetQueryExecutionInput) (*athena.GetQueryExecutionOutput, error)
	getQueryResultsFn     func(ctx context.Context, in *athena.GetQueryResultsInput) (*athena.GetQueryResultsOutput, error)
	getWorkGroupFn        func(ctx context.Context, in *athena.GetWorkGroupInput) (*athena.GetWorkGroupOutput, error)
}

func (m *mockAthena) StartQueryExecution(ctx context.Context, in *athena.StartQueryExecutionInput, _ ...func(*athena.Options)) (*athena.StartQueryExecutionOutput, error) {
	if m.startQueryExecutionFn != nil {
		return m.startQueryExecutionFn(ctx, in)
	}
	return &athena.StartQueryExecutionOutput{}, nil
}

func (m *mockAthena) GetQueryExecution(ctx context.Context, in *athena.GetQueryExecutionInput, _ ...func(*athena.Options)) (*athena.GetQueryExecutionOutput, error) {
	if m.getQueryExecutionFn != nil {
		return m.getQueryExecutionFn(ctx, in)
	}
	return &athena.GetQueryExecutionOutput{}, nil
}

func (m *mockAthena) GetQueryResults(ctx context.Context, in *athena.GetQueryResultsInput, _ ...func(*athena.Options)) (*athena.GetQueryResultsOutput, error) {
	if m.getQueryResultsFn != nil {
		return m.getQueryResultsFn(ctx, in)
	}
	return &athena.GetQueryResultsOutput{}, nil
}

func (m *mockAthena) GetWorkGroup(ctx context.Context, in *athena.GetWorkGroupInput, _ ...func(*athena.Options)) (*athena.GetWorkGroupOutput, error) {
	if m.getWorkGroupFn != nil {
		return m.getWorkGroupFn(ctx, in)
	}
	return &athena.GetWorkGroupOutput{}, nil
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

func TestCollectNetworkAcls(t *testing.T) {
	t.Run("paginated vpc scoped with type-asserted EC2Extras", func(t *testing.T) {
		var calls int
		combinedEC2 := &mockEC2WithExtras{
			mockEC2: &mockEC2{},
			mockEC2Extras: &mockEC2Extras{
				describeNetworkAclsFn: func(_ context.Context, in *ec2.DescribeNetworkAclsInput) (*ec2.DescribeNetworkAclsOutput, error) {
					calls++
					if !hasFilter(in.Filters, "vpc-id", "vpc-target") {
						t.Errorf("DescribeNetworkAcls missing vpc-id filter: %+v", in.Filters)
					}
					if in.NextToken == nil {
						return &ec2.DescribeNetworkAclsOutput{
							NextToken: aws.String("nacl-p2"),
							NetworkAcls: []ec2types.NetworkAcl{{
								NetworkAclId: aws.String("acl-custom"),
								VpcId:        aws.String("vpc-target"),
								IsDefault:    aws.Bool(false),
								Associations: []ec2types.NetworkAclAssociation{
									{SubnetId: aws.String("subnet-b")},
									{SubnetId: aws.String("subnet-a")},
									{SubnetId: aws.String("subnet-a")},
								},
								Entries: []ec2types.NetworkAclEntry{
									{
										RuleNumber: aws.Int32(32767),
										Protocol:   aws.String("-1"),
										RuleAction: ec2types.RuleActionDeny,
										Egress:     aws.Bool(false),
										CidrBlock:  aws.String("0.0.0.0/0"),
									},
									{
										RuleNumber: aws.Int32(100),
										Protocol:   aws.String("6"),
										RuleAction: ec2types.RuleActionAllow,
										Egress:     aws.Bool(false),
										CidrBlock:  aws.String("198.51.100.9/24"),
										PortRange:  &ec2types.PortRange{From: aws.Int32(443), To: aws.Int32(443)},
									},
									{
										RuleNumber:    aws.Int32(50),
										Protocol:      aws.String("6"),
										RuleAction:    ec2types.RuleActionDeny,
										Egress:        aws.Bool(false),
										Ipv6CidrBlock: aws.String("2001:db8::1/32"),
										PortRange:     &ec2types.PortRange{From: aws.Int32(22), To: aws.Int32(22)},
									},
									{
										RuleNumber: aws.Int32(100),
										Protocol:   aws.String("-1"),
										RuleAction: ec2types.RuleActionAllow,
										Egress:     aws.Bool(true),
										CidrBlock:  aws.String("0.0.0.0/0"),
									},
								},
							}},
						}, nil
					}
					return &ec2.DescribeNetworkAclsOutput{
						NetworkAcls: []ec2types.NetworkAcl{
							{
								NetworkAclId: aws.String("acl-default"),
								VpcId:        aws.String("vpc-target"),
								IsDefault:    aws.Bool(true),
								Entries: []ec2types.NetworkAclEntry{{
									RuleNumber: aws.Int32(100),
									Protocol:   aws.String("-1"),
									RuleAction: ec2types.RuleActionAllow,
									Egress:     aws.Bool(false),
									CidrBlock:  aws.String("0.0.0.0/0"),
								}},
							},
							{
								NetworkAclId: aws.String("acl-other"),
								VpcId:        aws.String("vpc-other"),
								IsDefault:    aws.Bool(true),
							},
						},
					}, nil
				},
			},
		}

		res, err := Collect(context.Background(), &Clients{
			STS:    &mockSTS{},
			EC2:    combinedEC2,
			RDS:    &mockRDS{},
			Region: "us-east-1",
		}, CollectOptions{VPCIDs: []string{"vpc-target"}})
		if err != nil {
			t.Fatalf("Collect unexpected error: %v", err)
		}
		if len(res.Errors) != 0 {
			t.Fatalf("expected no collector errors, got %+v", res.Errors)
		}
		if calls != 2 {
			t.Fatalf("expected 2 pages of DescribeNetworkAcls, got %d", calls)
		}
		if _, ok := res.Snapshot.NetworkACLs["acl-other"]; ok {
			t.Fatalf("out-of-scope NACL acl-other should be excluded")
		}
		custom := res.Snapshot.NetworkACLs["acl-custom"]
		if custom == nil || custom.IsDefault || custom.VPCKey != "vpc-target" || custom.OriginLayer != model.LayerLive {
			t.Fatalf("unexpected acl-custom: %+v", custom)
		}
		if !slices.Equal(custom.SubnetKeys, []string{"subnet-a", "subnet-b"}) {
			t.Fatalf("unexpected subnet keys: %v", custom.SubnetKeys)
		}
		if len(custom.IngressRules) != 3 {
			t.Fatalf("expected 3 ingress rules, got %+v", custom.IngressRules)
		}
		if custom.IngressRules[0].RuleNumber != 50 || custom.IngressRules[0].CIDR != "2001:db8::/32" || custom.IngressRules[0].Action != "deny" || custom.IngressRules[0].FromPort != 22 || custom.IngressRules[0].ToPort != 22 {
			t.Fatalf("unexpected ingress[0]: %+v", custom.IngressRules[0])
		}
		if custom.IngressRules[1].RuleNumber != 100 || custom.IngressRules[1].CIDR != "198.51.100.0/24" || custom.IngressRules[1].Protocol != "tcp" || custom.IngressRules[1].Action != "allow" {
			t.Fatalf("unexpected ingress[1]: %+v", custom.IngressRules[1])
		}
		if custom.IngressRules[2].RuleNumber != 32767 || custom.IngressRules[2].Protocol != "all" || custom.IngressRules[2].FromPort != 0 || custom.IngressRules[2].ToPort != 65535 || custom.IngressRules[2].Action != "deny" {
			t.Fatalf("unexpected ingress[2] catch-all: %+v", custom.IngressRules[2])
		}
		if len(custom.EgressRules) != 1 || !custom.EgressRules[0].Egress || custom.EgressRules[0].FromPort != 0 || custom.EgressRules[0].ToPort != 65535 {
			t.Fatalf("unexpected egress rules: %+v", custom.EgressRules)
		}
		def := res.Snapshot.NetworkACLs["acl-default"]
		if def == nil || !def.IsDefault {
			t.Fatalf("unexpected acl-default: %+v", def)
		}
	})

	t.Run("access denied records collector error without aborting", func(t *testing.T) {
		res, err := Collect(context.Background(), &Clients{
			STS: &mockSTS{},
			EC2: &mockEC2{
				describeVpcsFn: func(_ context.Context, _ *ec2.DescribeVpcsInput) (*ec2.DescribeVpcsOutput, error) {
					return &ec2.DescribeVpcsOutput{Vpcs: []ec2types.Vpc{{VpcId: aws.String("vpc-1")}}}, nil
				},
			},
			EC2Extras: &mockEC2Extras{
				describeNetworkAclsFn: func(_ context.Context, _ *ec2.DescribeNetworkAclsInput) (*ec2.DescribeNetworkAclsOutput, error) {
					return nil, apiErr("UnauthorizedOperation", "nacl denied")
				},
			},
			RDS:    &mockRDS{},
			Region: "us-east-1",
		}, CollectOptions{})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if _, ok := res.Snapshot.VPCs["vpc-1"]; !ok {
			t.Fatalf("expected healthy vpc-1 preserved")
		}
		if len(res.Errors) != 1 || res.Errors[0].Action != "ec2:DescribeNetworkAcls" || !res.Errors[0].AccessDenied {
			t.Fatalf("expected AccessDenied error for DescribeNetworkAcls, got %+v", res.Errors)
		}
	})
}

func TestCollectManagedPrefixLists(t *testing.T) {
	t.Run("chunked describe and paginated entries with normalization", func(t *testing.T) {
		const totalPLs = 105
		sgRules := make([]ec2types.SecurityGroupRule, 0, totalPLs)
		for i := range totalPLs {
			sgRules = append(sgRules, ec2types.SecurityGroupRule{
				GroupId:      aws.String("sg-1"),
				IsEgress:     aws.Bool(false),
				IpProtocol:   aws.String("tcp"),
				FromPort:     aws.Int32(443),
				ToPort:       aws.Int32(443),
				PrefixListId: aws.String(fmt.Sprintf("pl-%03d", i)),
			})
		}

		var describeBatches []int
		var entryCalls int
		res, err := Collect(context.Background(), &Clients{
			STS: &mockSTS{},
			EC2: &mockEC2{
				describeSecurityGroupsFn: func(_ context.Context, _ *ec2.DescribeSecurityGroupsInput) (*ec2.DescribeSecurityGroupsOutput, error) {
					return &ec2.DescribeSecurityGroupsOutput{
						SecurityGroups: []ec2types.SecurityGroup{{GroupId: aws.String("sg-1"), VpcId: aws.String("vpc-1")}},
					}, nil
				},
				describeSecurityGroupRulesFn: func(_ context.Context, _ *ec2.DescribeSecurityGroupRulesInput) (*ec2.DescribeSecurityGroupRulesOutput, error) {
					return &ec2.DescribeSecurityGroupRulesOutput{SecurityGroupRules: sgRules}, nil
				},
			},
			EC2Extras: &mockEC2Extras{
				describeManagedPrefixListsFn: func(_ context.Context, in *ec2.DescribeManagedPrefixListsInput) (*ec2.DescribeManagedPrefixListsOutput, error) {
					if len(in.PrefixListIds) == 0 || len(in.PrefixListIds) > 100 {
						return nil, fmt.Errorf("invalid PrefixListIds batch size %d", len(in.PrefixListIds))
					}
					describeBatches = append(describeBatches, len(in.PrefixListIds))
					out := make([]ec2types.ManagedPrefixList, 0, len(in.PrefixListIds))
					for _, id := range in.PrefixListIds {
						out = append(out, ec2types.ManagedPrefixList{
							PrefixListId:   aws.String(id),
							PrefixListName: aws.String("name-" + id),
							AddressFamily:  aws.String("IPv4"),
						})
					}
					return &ec2.DescribeManagedPrefixListsOutput{PrefixLists: out}, nil
				},
				getManagedPrefixListEntriesFn: func(_ context.Context, in *ec2.GetManagedPrefixListEntriesInput) (*ec2.GetManagedPrefixListEntriesOutput, error) {
					entryCalls++
					if aws.ToString(in.PrefixListId) == "pl-000" {
						if in.NextToken == nil {
							return &ec2.GetManagedPrefixListEntriesOutput{
								NextToken: aws.String("p2"),
								Entries:   []ec2types.PrefixListEntry{{Cidr: aws.String("203.0.113.5/24")}},
							}, nil
						}
						return &ec2.GetManagedPrefixListEntriesOutput{
							Entries: []ec2types.PrefixListEntry{{Cidr: aws.String("2001:db8::9/32")}},
						}, nil
					}
					return &ec2.GetManagedPrefixListEntriesOutput{
						Entries: []ec2types.PrefixListEntry{{Cidr: aws.String("10.0.0.0/8")}},
					}, nil
				},
			},
			RDS:    &mockRDS{},
			Region: "us-east-1",
		}, CollectOptions{})
		if err != nil {
			t.Fatalf("Collect unexpected error: %v", err)
		}
		if len(res.Errors) != 0 {
			t.Fatalf("expected no collector errors, got %+v", res.Errors)
		}
		if !slices.Equal(describeBatches, []int{100, 5}) {
			t.Fatalf("expected DescribeManagedPrefixLists batches [100 5], got %v", describeBatches)
		}
		if entryCalls != totalPLs+1 {
			t.Fatalf("expected %d GetManagedPrefixListEntries calls, got %d", totalPLs+1, entryCalls)
		}
		pl0 := res.Snapshot.ManagedPrefixLists["pl-000"]
		if pl0 == nil || pl0.Name != "name-pl-000" || pl0.AddressFamily != "IPv4" || pl0.OriginLayer != model.LayerLive {
			t.Fatalf("unexpected pl-000: %+v", pl0)
		}
		if !slices.Equal(pl0.CIDRs, []string{"2001:db8::/32", "203.0.113.0/24"}) {
			t.Fatalf("unexpected pl-000 CIDRs: %v", pl0.CIDRs)
		}
		if len(res.Snapshot.ManagedPrefixLists) != totalPLs {
			t.Fatalf("expected %d prefix lists, got %d", totalPLs, len(res.Snapshot.ManagedPrefixLists))
		}
	})

	t.Run("access denied records both describe and entries errors cleanly", func(t *testing.T) {
		var describeCalls, entriesCalls int
		res, err := Collect(context.Background(), &Clients{
			STS: &mockSTS{},
			EC2: &mockEC2{
				describeSecurityGroupsFn: func(_ context.Context, _ *ec2.DescribeSecurityGroupsInput) (*ec2.DescribeSecurityGroupsOutput, error) {
					return &ec2.DescribeSecurityGroupsOutput{
						SecurityGroups: []ec2types.SecurityGroup{{GroupId: aws.String("sg-1"), VpcId: aws.String("vpc-1")}},
					}, nil
				},
				describeSecurityGroupRulesFn: func(_ context.Context, _ *ec2.DescribeSecurityGroupRulesInput) (*ec2.DescribeSecurityGroupRulesOutput, error) {
					return &ec2.DescribeSecurityGroupRulesOutput{
						SecurityGroupRules: []ec2types.SecurityGroupRule{
							{GroupId: aws.String("sg-1"), IsEgress: aws.Bool(false), IpProtocol: aws.String("tcp"), FromPort: aws.Int32(443), ToPort: aws.Int32(443), PrefixListId: aws.String("pl-a")},
							{GroupId: aws.String("sg-1"), IsEgress: aws.Bool(false), IpProtocol: aws.String("tcp"), FromPort: aws.Int32(443), ToPort: aws.Int32(443), PrefixListId: aws.String("pl-b")},
						},
					}, nil
				},
			},
			EC2Extras: &mockEC2Extras{
				describeManagedPrefixListsFn: func(_ context.Context, _ *ec2.DescribeManagedPrefixListsInput) (*ec2.DescribeManagedPrefixListsOutput, error) {
					describeCalls++
					return nil, apiErr("UnauthorizedOperation", "describe pl denied")
				},
				getManagedPrefixListEntriesFn: func(_ context.Context, _ *ec2.GetManagedPrefixListEntriesInput) (*ec2.GetManagedPrefixListEntriesOutput, error) {
					entriesCalls++
					return nil, apiErr("AccessDenied", "get pl entries denied")
				},
			},
			RDS:    &mockRDS{},
			Region: "us-east-1",
		}, CollectOptions{})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if describeCalls != 1 || entriesCalls != 1 {
			t.Fatalf("expected short-circuit on AccessDenied (1 call each), got describe=%d entries=%d", describeCalls, entriesCalls)
		}
		if len(res.Snapshot.ManagedPrefixLists) != 0 {
			t.Fatalf("expected no incomplete prefix lists stored when entries denied, got %+v", res.Snapshot.ManagedPrefixLists)
		}
		denied := make(map[string]bool)
		for _, ce := range res.Errors {
			if ce.AccessDenied {
				denied[ce.Action] = true
			}
		}
		if !denied["ec2:DescribeManagedPrefixLists"] || !denied["ec2:GetManagedPrefixListEntries"] {
			t.Fatalf("expected AccessDenied errors for DescribeManagedPrefixLists and GetManagedPrefixListEntries, got %+v", res.Errors)
		}
	})

	t.Run("skips prefix list APIs when no SG rules reference prefix lists", func(t *testing.T) {
		called := false
		res, err := Collect(context.Background(), &Clients{
			STS: &mockSTS{},
			EC2: &mockEC2{},
			EC2Extras: &mockEC2Extras{
				describeManagedPrefixListsFn: func(_ context.Context, _ *ec2.DescribeManagedPrefixListsInput) (*ec2.DescribeManagedPrefixListsOutput, error) {
					called = true
					return &ec2.DescribeManagedPrefixListsOutput{}, nil
				},
				getManagedPrefixListEntriesFn: func(_ context.Context, _ *ec2.GetManagedPrefixListEntriesInput) (*ec2.GetManagedPrefixListEntriesOutput, error) {
					called = true
					return &ec2.GetManagedPrefixListEntriesOutput{}, nil
				},
			},
			RDS:    &mockRDS{},
			Region: "us-east-1",
		}, CollectOptions{})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if called {
			t.Fatalf("prefix list APIs should not be called when no prefix lists are referenced")
		}
		if len(res.Errors) != 0 {
			t.Fatalf("expected no errors, got %+v", res.Errors)
		}
	})
}

func TestCollectELBv2(t *testing.T) {
	albARN := "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/public-alb/1111"
	nlbARN := "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/net/internal-nlb/2222"
	gwlbARN := "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/gwy/gw-lb/3333"
	otherARN := "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/other-alb/4444"
	albListenerARN := "arn:aws:elasticloadbalancing:us-east-1:123456789012:listener/app/public-alb/1111/aaaa"
	nlbListenerARN := "arn:aws:elasticloadbalancing:us-east-1:123456789012:listener/net/internal-nlb/2222/bbbb"
	tgDefaultARN := "arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/tg-default/aaaa"
	tgRuleARN := "arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/tg-rule/bbbb"
	tgOtherARN := "arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/tg-other/cccc"

	elbMock := &mockELBv2{
		describeLoadBalancersFn: func(_ context.Context, in *elasticloadbalancingv2.DescribeLoadBalancersInput) (*elasticloadbalancingv2.DescribeLoadBalancersOutput, error) {
			if in.Marker == nil {
				return &elasticloadbalancingv2.DescribeLoadBalancersOutput{
					NextMarker: aws.String("lb-p2"),
					LoadBalancers: []elbv2types.LoadBalancer{
						{
							LoadBalancerArn:  aws.String(albARN),
							LoadBalancerName: aws.String("public-alb"),
							Type:             elbv2types.LoadBalancerTypeEnumApplication,
							Scheme:           elbv2types.LoadBalancerSchemeEnumInternetFacing,
							VpcId:            aws.String("vpc-target"),
							DNSName:          aws.String("public-alb.us-east-1.elb.amazonaws.com"),
							SecurityGroups:   []string{"sg-alb"},
							AvailabilityZones: []elbv2types.AvailabilityZone{
								{SubnetId: aws.String("subnet-pub-2")},
								{SubnetId: aws.String("subnet-pub-1")},
							},
						},
						{
							LoadBalancerArn:  aws.String(gwlbARN),
							LoadBalancerName: aws.String("gw-lb"),
							Type:             elbv2types.LoadBalancerTypeEnumGateway,
							VpcId:            aws.String("vpc-target"),
						},
					},
				}, nil
			}
			return &elasticloadbalancingv2.DescribeLoadBalancersOutput{
				LoadBalancers: []elbv2types.LoadBalancer{
					{
						LoadBalancerArn:  aws.String(nlbARN),
						LoadBalancerName: aws.String("internal-nlb"),
						Type:             elbv2types.LoadBalancerTypeEnumNetwork,
						Scheme:           elbv2types.LoadBalancerSchemeEnumInternal,
						VpcId:            aws.String("vpc-target"),
						DNSName:          aws.String("internal-nlb.elb.us-east-1.amazonaws.com"),
						AvailabilityZones: []elbv2types.AvailabilityZone{
							{SubnetId: aws.String("subnet-priv-1")},
						},
					},
					{
						LoadBalancerArn:  aws.String(otherARN),
						LoadBalancerName: aws.String("other-alb"),
						Type:             elbv2types.LoadBalancerTypeEnumApplication,
						VpcId:            aws.String("vpc-other"),
					},
				},
			}, nil
		},
		describeListenersFn: func(_ context.Context, in *elasticloadbalancingv2.DescribeListenersInput) (*elasticloadbalancingv2.DescribeListenersOutput, error) {
			switch aws.ToString(in.LoadBalancerArn) {
			case albARN:
				return &elasticloadbalancingv2.DescribeListenersOutput{
					Listeners: []elbv2types.Listener{{
						ListenerArn: aws.String(albListenerARN),
						Port:        aws.Int32(443),
						Protocol:    elbv2types.ProtocolEnumHttps,
						DefaultActions: []elbv2types.Action{{
							Type:           elbv2types.ActionTypeEnumForward,
							TargetGroupArn: aws.String(tgDefaultARN),
						}},
					}},
				}, nil
			case nlbARN:
				return &elasticloadbalancingv2.DescribeListenersOutput{
					Listeners: []elbv2types.Listener{{
						ListenerArn: aws.String(nlbListenerARN),
						Port:        aws.Int32(5432),
						Protocol:    elbv2types.ProtocolEnumTcp,
						DefaultActions: []elbv2types.Action{{
							Type: elbv2types.ActionTypeEnumForward,
							ForwardConfig: &elbv2types.ForwardActionConfig{
								TargetGroups: []elbv2types.TargetGroupTuple{{
									TargetGroupArn: aws.String(tgRuleARN),
									Weight:         aws.Int32(100),
								}},
							},
						}},
					}},
				}, nil
			default:
				return &elasticloadbalancingv2.DescribeListenersOutput{}, nil
			}
		},
		describeRulesFn: func(_ context.Context, in *elasticloadbalancingv2.DescribeRulesInput) (*elasticloadbalancingv2.DescribeRulesOutput, error) {
			if aws.ToString(in.ListenerArn) == albListenerARN {
				return &elasticloadbalancingv2.DescribeRulesOutput{
					Rules: []elbv2types.Rule{
						{
							IsDefault: aws.Bool(true),
							Actions: []elbv2types.Action{{
								Type:           elbv2types.ActionTypeEnumForward,
								TargetGroupArn: aws.String(tgDefaultARN),
							}},
						},
						{
							IsDefault: aws.Bool(false),
							Actions: []elbv2types.Action{
								{
									Type: elbv2types.ActionTypeEnumRedirect,
								},
								{
									Type: elbv2types.ActionTypeEnumForward,
									ForwardConfig: &elbv2types.ForwardActionConfig{
										TargetGroups: []elbv2types.TargetGroupTuple{{
											TargetGroupArn: aws.String(tgRuleARN),
											Weight:         aws.Int32(1),
										}},
									},
								},
							},
						},
					},
				}, nil
			}
			return &elasticloadbalancingv2.DescribeRulesOutput{}, nil
		},
		describeTargetGroupsFn: func(_ context.Context, in *elasticloadbalancingv2.DescribeTargetGroupsInput) (*elasticloadbalancingv2.DescribeTargetGroupsOutput, error) {
			if in.Marker == nil {
				return &elasticloadbalancingv2.DescribeTargetGroupsOutput{
					NextMarker: aws.String("tg-p2"),
					TargetGroups: []elbv2types.TargetGroup{{
						TargetGroupArn:  aws.String(tgDefaultARN),
						TargetGroupName: aws.String("tg-default"),
						VpcId:           aws.String("vpc-target"),
						Port:            aws.Int32(8080),
						Protocol:        elbv2types.ProtocolEnumHttp,
						TargetType:      elbv2types.TargetTypeEnumInstance,
					}},
				}, nil
			}
			return &elasticloadbalancingv2.DescribeTargetGroupsOutput{
				TargetGroups: []elbv2types.TargetGroup{
					{
						TargetGroupArn:  aws.String(tgRuleARN),
						TargetGroupName: aws.String("tg-rule"),
						VpcId:           aws.String("vpc-target"),
						Port:            aws.Int32(5432),
						Protocol:        elbv2types.ProtocolEnumTcp,
						TargetType:      elbv2types.TargetTypeEnumIp,
					},
					{
						TargetGroupArn:  aws.String(tgOtherARN),
						TargetGroupName: aws.String("tg-other"),
						VpcId:           aws.String("vpc-other"),
						Port:            aws.Int32(80),
						Protocol:        elbv2types.ProtocolEnumHttp,
						TargetType:      elbv2types.TargetTypeEnumInstance,
					},
				},
			}, nil
		},
		describeTargetHealthFn: func(_ context.Context, in *elasticloadbalancingv2.DescribeTargetHealthInput) (*elasticloadbalancingv2.DescribeTargetHealthOutput, error) {
			switch aws.ToString(in.TargetGroupArn) {
			case tgDefaultARN:
				return &elasticloadbalancingv2.DescribeTargetHealthOutput{
					TargetHealthDescriptions: []elbv2types.TargetHealthDescription{
						{Target: &elbv2types.TargetDescription{Id: aws.String("i-2"), Port: aws.Int32(8080)}},
						{Target: &elbv2types.TargetDescription{Id: aws.String("i-1"), Port: aws.Int32(8080)}},
					},
				}, nil
			case tgRuleARN:
				return &elasticloadbalancingv2.DescribeTargetHealthOutput{
					TargetHealthDescriptions: []elbv2types.TargetHealthDescription{
						{Target: &elbv2types.TargetDescription{Id: aws.String("10.0.1.50"), Port: aws.Int32(5432)}},
					},
				}, nil
			default:
				return &elasticloadbalancingv2.DescribeTargetHealthOutput{}, nil
			}
		},
	}

	res, err := Collect(context.Background(), &Clients{
		STS:    &mockSTS{},
		EC2:    &mockEC2{},
		RDS:    &mockRDS{},
		ELBv2:  elbMock,
		Region: "us-east-1",
	}, CollectOptions{VPCIDs: []string{"vpc-target"}})
	if err != nil {
		t.Fatalf("Collect unexpected error: %v", err)
	}
	if len(res.Errors) != 0 {
		t.Fatalf("expected no errors, got %+v", res.Errors)
	}

	snap := res.Snapshot
	if len(snap.LoadBalancers) != 2 {
		t.Fatalf("expected 2 scoped LBs (ALB + NLB, excluding GWLB and other VPC), got %d: %+v", len(snap.LoadBalancers), snap.LoadBalancers)
	}
	alb := snap.LoadBalancers[albARN]
	if alb == nil || alb.Name != "public-alb" || alb.Type != "application" || alb.Scheme != "internet-facing" || alb.DNSName != "public-alb.us-east-1.elb.amazonaws.com" {
		t.Fatalf("unexpected ALB: %+v", alb)
	}
	if !slices.Equal(alb.SubnetKeys, []string{"subnet-pub-1", "subnet-pub-2"}) || !slices.Equal(alb.SecurityGroupKeys, []string{"sg-alb"}) {
		t.Fatalf("unexpected ALB subnets/SGs: %v / %v", alb.SubnetKeys, alb.SecurityGroupKeys)
	}
	if len(alb.Listeners) != 1 || alb.Listeners[0].Port != 443 || alb.Listeners[0].Protocol != "HTTPS" {
		t.Fatalf("unexpected ALB listeners: %+v", alb.Listeners)
	}
	if !slices.Equal(alb.Listeners[0].DefaultTargetGroupKeys, []string{tgDefaultARN}) || !slices.Equal(alb.Listeners[0].RuleTargetGroupKeys, []string{tgRuleARN}) {
		t.Fatalf("unexpected ALB listener target groups: default=%v rules=%v", alb.Listeners[0].DefaultTargetGroupKeys, alb.Listeners[0].RuleTargetGroupKeys)
	}

	nlb := snap.LoadBalancers[nlbARN]
	if nlb == nil || nlb.Type != "network" || nlb.Scheme != "internal" || len(nlb.Listeners) != 1 {
		t.Fatalf("unexpected NLB: %+v", nlb)
	}
	if !slices.Equal(nlb.Listeners[0].DefaultTargetGroupKeys, []string{tgRuleARN}) {
		t.Fatalf("unexpected NLB listener default TGs: %v", nlb.Listeners[0].DefaultTargetGroupKeys)
	}

	if len(snap.TargetGroups) != 2 {
		t.Fatalf("expected 2 scoped TGs, got %d", len(snap.TargetGroups))
	}
	tgDef := snap.TargetGroups[tgDefaultARN]
	if tgDef == nil || tgDef.Port != 8080 || tgDef.Protocol != "HTTP" || tgDef.TargetType != "instance" {
		t.Fatalf("unexpected tg-default: %+v", tgDef)
	}
	wantDefTargets := []model.LBTarget{{ID: "i-1", Port: 8080}, {ID: "i-2", Port: 8080}}
	if !slices.Equal(tgDef.Targets, wantDefTargets) {
		t.Fatalf("unexpected tg-default targets: got %+v, want %+v", tgDef.Targets, wantDefTargets)
	}
	tgRule := snap.TargetGroups[tgRuleARN]
	if tgRule == nil || tgRule.TargetType != "ip" || len(tgRule.Targets) != 1 || tgRule.Targets[0].ID != "10.0.1.50" || tgRule.Targets[0].Port != 5432 {
		t.Fatalf("unexpected tg-rule: %+v", tgRule)
	}
}

func TestCollectECS(t *testing.T) {
	clusterARN := "arn:aws:ecs:us-east-1:123456789012:cluster/prod-cluster"
	tgARN := "arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/ecs-api/9999"

	serviceARNs := make([]string, 0, 12)
	for i := range 12 {
		serviceARNs = append(serviceARNs, fmt.Sprintf("arn:aws:ecs:us-east-1:123456789012:service/prod-cluster/svc-%02d", i))
	}
	var describeBatchSizes []int

	ecsMock := &mockECS{
		listClustersFn: func(_ context.Context, in *ecs.ListClustersInput) (*ecs.ListClustersOutput, error) {
			if in.NextToken == nil {
				return &ecs.ListClustersOutput{
					NextToken:   aws.String("c-p2"),
					ClusterArns: []string{clusterARN},
				}, nil
			}
			return &ecs.ListClustersOutput{}, nil
		},
		listServicesFn: func(_ context.Context, in *ecs.ListServicesInput) (*ecs.ListServicesOutput, error) {
			if aws.ToString(in.Cluster) != clusterARN {
				t.Errorf("unexpected cluster %q", aws.ToString(in.Cluster))
			}
			if in.NextToken == nil {
				return &ecs.ListServicesOutput{
					NextToken:   aws.String("s-p2"),
					ServiceArns: serviceARNs[:6],
				}, nil
			}
			return &ecs.ListServicesOutput{
				ServiceArns: serviceARNs[6:],
			}, nil
		},
		describeServicesFn: func(_ context.Context, in *ecs.DescribeServicesInput) (*ecs.DescribeServicesOutput, error) {
			if len(in.Services) == 0 || len(in.Services) > 10 {
				return nil, fmt.Errorf("invalid DescribeServices batch size %d", len(in.Services))
			}
			describeBatchSizes = append(describeBatchSizes, len(in.Services))
			var out []ecstypes.Service
			for _, arn := range in.Services {
				switch arn {
				case serviceARNs[0]:
					out = append(out, ecstypes.Service{
						ServiceArn:  aws.String(arn),
						ServiceName: aws.String("svc-00"),
						ClusterArn:  aws.String(clusterARN),
						Status:      aws.String("ACTIVE"),
						NetworkConfiguration: &ecstypes.NetworkConfiguration{
							AwsvpcConfiguration: &ecstypes.AwsVpcConfiguration{
								Subnets:        []string{"subnet-pub"},
								SecurityGroups: []string{"sg-ecs"},
								AssignPublicIp: ecstypes.AssignPublicIpEnabled,
							},
						},
						LoadBalancers: []ecstypes.LoadBalancer{{
							TargetGroupArn: aws.String(tgARN),
							ContainerPort:  aws.Int32(8080),
						}},
					})
				case serviceARNs[1]:
					// Out-of-scope VPC subnet should be filtered out.
					out = append(out, ecstypes.Service{
						ServiceArn:  aws.String(arn),
						ServiceName: aws.String("svc-01"),
						ClusterArn:  aws.String(clusterARN),
						Status:      aws.String("ACTIVE"),
						NetworkConfiguration: &ecstypes.NetworkConfiguration{
							AwsvpcConfiguration: &ecstypes.AwsVpcConfiguration{
								Subnets:        []string{"subnet-other"},
								SecurityGroups: []string{"sg-other"},
								AssignPublicIp: ecstypes.AssignPublicIpDisabled,
							},
						},
					})
				case serviceARNs[2]:
					// Inactive service should be skipped.
					out = append(out, ecstypes.Service{
						ServiceArn:  aws.String(arn),
						ServiceName: aws.String("svc-02"),
						Status:      aws.String("INACTIVE"),
						NetworkConfiguration: &ecstypes.NetworkConfiguration{
							AwsvpcConfiguration: &ecstypes.AwsVpcConfiguration{
								Subnets: []string{"subnet-pub"},
							},
						},
					})
				default:
					// No awsvpc and no load balancers -> skipped.
					out = append(out, ecstypes.Service{
						ServiceArn:  aws.String(arn),
						ServiceName: aws.String(ecsShortName(arn)),
						Status:      aws.String("ACTIVE"),
					})
				}
			}
			return &ecs.DescribeServicesOutput{Services: out}, nil
		},
		listTasksFn: func(_ context.Context, in *ecs.ListTasksInput) (*ecs.ListTasksOutput, error) {
			if in.DesiredStatus != ecstypes.DesiredStatusRunning {
				t.Errorf("expected DesiredStatus RUNNING, got %q", in.DesiredStatus)
			}
			if aws.ToString(in.ServiceName) != "svc-00" {
				t.Errorf("unexpected ListTasks serviceName %q", aws.ToString(in.ServiceName))
			}
			return &ecs.ListTasksOutput{
				TaskArns: []string{"arn:aws:ecs:us-east-1:123456789012:task/prod-cluster/task-1"},
			}, nil
		},
		describeTasksFn: func(_ context.Context, in *ecs.DescribeTasksInput) (*ecs.DescribeTasksOutput, error) {
			if len(in.Tasks) != 1 || in.Tasks[0] != "arn:aws:ecs:us-east-1:123456789012:task/prod-cluster/task-1" {
				t.Errorf("unexpected DescribeTasks input: %+v", in.Tasks)
			}
			return &ecs.DescribeTasksOutput{
				Tasks: []ecstypes.Task{{
					TaskArn: aws.String(in.Tasks[0]),
					Attachments: []ecstypes.Attachment{{
						Type: aws.String("ElasticNetworkInterface"),
						Details: []ecstypes.KeyValuePair{
							{Name: aws.String("subnetId"), Value: aws.String("subnet-pub")},
							{Name: aws.String("networkInterfaceId"), Value: aws.String("eni-ecs-1")},
						},
					}},
				}},
			}, nil
		},
	}

	res, err := Collect(context.Background(), &Clients{
		STS: &mockSTS{},
		EC2: &mockEC2{
			describeSubnetsFn: func(_ context.Context, _ *ec2.DescribeSubnetsInput) (*ec2.DescribeSubnetsOutput, error) {
				return &ec2.DescribeSubnetsOutput{
					Subnets: []ec2types.Subnet{{
						SubnetId: aws.String("subnet-pub"),
						VpcId:    aws.String("vpc-target"),
					}},
				}, nil
			},
			describeNetworkInterfacesFn: func(_ context.Context, _ *ec2.DescribeNetworkInterfacesInput) (*ec2.DescribeNetworkInterfacesOutput, error) {
				return &ec2.DescribeNetworkInterfacesOutput{
					NetworkInterfaces: []ec2types.NetworkInterface{{
						NetworkInterfaceId: aws.String("eni-ecs-1"),
						VpcId:              aws.String("vpc-target"),
						SubnetId:           aws.String("subnet-pub"),
						AvailabilityZone:   aws.String("us-east-1a"),
						PrivateIpAddress:   aws.String("10.0.1.33"),
						Association:        &ec2types.NetworkInterfaceAssociation{PublicIp: aws.String("198.51.100.77")},
						Groups:             []ec2types.GroupIdentifier{{GroupId: aws.String("sg-ecs")}},
					}},
				}, nil
			},
		},
		RDS:    &mockRDS{},
		ECS:    ecsMock,
		Region: "us-east-1",
	}, CollectOptions{VPCIDs: []string{"vpc-target"}})
	if err != nil {
		t.Fatalf("Collect unexpected error: %v", err)
	}
	if len(res.Errors) != 0 {
		t.Fatalf("expected no errors, got %+v", res.Errors)
	}
	if !slices.Equal(describeBatchSizes, []int{10, 2}) {
		t.Fatalf("expected DescribeServices batch sizes [10 2], got %v", describeBatchSizes)
	}

	w := res.Snapshot.Workloads[serviceARNs[0]]
	if w == nil {
		t.Fatalf("expected ECS workload %s, got workloads %+v", serviceARNs[0], res.Snapshot.Workloads)
	}
	if w.Kind != "ecs" || w.CloudID != serviceARNs[0] || w.ClusterName != "prod-cluster" || w.VPCKey != "vpc-target" {
		t.Fatalf("unexpected ECS workload metadata: %+v", w)
	}
	if w.AssociatePublicIP == nil || !*w.AssociatePublicIP {
		t.Fatalf("expected AssociatePublicIP == true, got %v", w.AssociatePublicIP)
	}
	if !slices.Equal(w.SubnetKeys, []string{"subnet-pub"}) || !slices.Equal(w.AttachedSGKeys, []string{"sg-ecs"}) {
		t.Fatalf("unexpected subnets/SGs: %v / %v", w.SubnetKeys, w.AttachedSGKeys)
	}
	if !slices.Equal(w.TargetGroupKeys, []string{tgARN}) || !slices.Equal(w.ContainerPorts, []int{8080}) {
		t.Fatalf("unexpected TGs/ports: %v / %v", w.TargetGroupKeys, w.ContainerPorts)
	}
	if w.ENIMatchConfidence != "exact" || len(w.ResolvedENIs) != 1 || w.ResolvedENIs[0].ID != "eni-ecs-1" || w.PublicIP != "198.51.100.77" {
		t.Fatalf("unexpected ECS ENI binding: conf=%q enis=%+v pubIP=%q", w.ENIMatchConfidence, w.ResolvedENIs, w.PublicIP)
	}
	if !w.PublicAddressing.HasPublic {
		t.Fatalf("expected ECS PublicAddressing.HasPublic == true")
	}
	if _, ok := res.Snapshot.Workloads[serviceARNs[1]]; ok {
		t.Fatalf("out-of-scope ECS service svc-01 should be excluded")
	}
	if _, ok := res.Snapshot.Workloads[serviceARNs[2]]; ok {
		t.Fatalf("inactive ECS service svc-02 should be excluded")
	}
}

func TestCollectEKS(t *testing.T) {
	eksMock := &mockEKS{
		listClustersFn: func(_ context.Context, in *eks.ListClustersInput) (*eks.ListClustersOutput, error) {
			if in.NextToken == nil {
				return &eks.ListClustersOutput{
					NextToken: aws.String("eks-p2"),
					Clusters:  []string{"prod-eks", "other-eks"},
				}, nil
			}
			return &eks.ListClustersOutput{
				Clusters: []string{"private-eks"},
			}, nil
		},
		describeClusterFn: func(_ context.Context, in *eks.DescribeClusterInput) (*eks.DescribeClusterOutput, error) {
			switch aws.ToString(in.Name) {
			case "prod-eks":
				return &eks.DescribeClusterOutput{
					Cluster: &ekstypes.Cluster{
						Name:     aws.String("prod-eks"),
						Endpoint: aws.String("https://ABC123.gr7.us-east-1.eks.amazonaws.com"),
						ResourcesVpcConfig: &ekstypes.VpcConfigResponse{
							VpcId:                  aws.String("vpc-target"),
							SubnetIds:              []string{"subnet-b", "subnet-a"},
							SecurityGroupIds:       []string{"sg-extra"},
							ClusterSecurityGroupId: aws.String("sg-eks-managed"),
							EndpointPublicAccess:   true,
							PublicAccessCidrs:      []string{"0.0.0.0/0", "198.51.100.5/24"},
						},
					},
				}, nil
			case "private-eks":
				return &eks.DescribeClusterOutput{
					Cluster: &ekstypes.Cluster{
						Name:     aws.String("private-eks"),
						Endpoint: aws.String("https://DEF456.gr7.us-east-1.eks.amazonaws.com"),
						ResourcesVpcConfig: &ekstypes.VpcConfigResponse{
							VpcId:                aws.String("vpc-target"),
							SubnetIds:            []string{"subnet-priv"},
							EndpointPublicAccess: false,
						},
					},
				}, nil
			case "other-eks":
				return &eks.DescribeClusterOutput{
					Cluster: &ekstypes.Cluster{
						Name:     aws.String("other-eks"),
						Endpoint: aws.String("https://OTHER.gr7.us-east-1.eks.amazonaws.com"),
						ResourcesVpcConfig: &ekstypes.VpcConfigResponse{
							VpcId:                aws.String("vpc-other"),
							EndpointPublicAccess: true,
						},
					},
				}, nil
			default:
				return &eks.DescribeClusterOutput{}, nil
			}
		},
	}

	res, err := Collect(context.Background(), &Clients{
		STS:    &mockSTS{},
		EC2:    &mockEC2{},
		RDS:    &mockRDS{},
		EKS:    eksMock,
		Region: "us-east-1",
	}, CollectOptions{VPCIDs: []string{"vpc-target"}})
	if err != nil {
		t.Fatalf("Collect unexpected error: %v", err)
	}
	if len(res.Errors) != 0 {
		t.Fatalf("expected no errors, got %+v", res.Errors)
	}

	if _, ok := res.Snapshot.Workloads["eks:other-eks"]; ok {
		t.Fatalf("other-eks in vpc-other should be excluded")
	}
	pub := res.Snapshot.Workloads["eks:prod-eks"]
	if pub == nil {
		t.Fatalf("missing eks:prod-eks workload")
	}
	if pub.Kind != "eks" || pub.LogicalKey != "eks:prod-eks" || pub.CloudID != "prod-eks" || pub.ClusterName != "prod-eks" || pub.VPCKey != "vpc-target" || pub.Port != 6443 || pub.OriginLayer != model.LayerLive {
		t.Fatalf("unexpected prod-eks workload: %+v", pub)
	}
	if !pub.EndpointPublicAccess || !pub.PublicAddressing.HasPublic || pub.Endpoint != "https://ABC123.gr7.us-east-1.eks.amazonaws.com" {
		t.Fatalf("unexpected prod-eks endpoint flags: %+v", pub)
	}
	if !slices.Equal(pub.PublicAccessCIDRs, []string{"0.0.0.0/0", "198.51.100.0/24"}) {
		t.Fatalf("unexpected PublicAccessCIDRs: %v", pub.PublicAccessCIDRs)
	}
	if !slices.Equal(pub.SubnetKeys, []string{"subnet-a", "subnet-b"}) || !slices.Equal(pub.AttachedSGKeys, []string{"sg-eks-managed", "sg-extra"}) {
		t.Fatalf("unexpected EKS subnets/SGs: %v / %v", pub.SubnetKeys, pub.AttachedSGKeys)
	}

	priv := res.Snapshot.Workloads["eks:private-eks"]
	if priv == nil || priv.EndpointPublicAccess || priv.PublicAddressing.HasPublic {
		t.Fatalf("unexpected private-eks workload: %+v", priv)
	}
}

func TestRunDoctorWithOptionsAllProbes(t *testing.T) {
	t.Run("probes optional services plus S3 and Athena with default workgroup", func(t *testing.T) {
		var s3Called, athenaCalled bool
		var gotS3Prefix, gotWorkgroup string

		res, err := RunDoctorWithOptions(context.Background(), &Clients{
			STS: &mockSTS{},
			EC2: &mockEC2{},
			EC2Extras: &mockEC2Extras{
				describeNetworkAclsFn: func(_ context.Context, in *ec2.DescribeNetworkAclsInput) (*ec2.DescribeNetworkAclsOutput, error) {
					if in.DryRun != nil && *in.DryRun {
						t.Errorf("DescribeNetworkAcls set DryRun=true")
					}
					if aws.ToInt32(in.MaxResults) != 5 {
						t.Errorf("DescribeNetworkAcls MaxResults = %d, want 5", aws.ToInt32(in.MaxResults))
					}
					return &ec2.DescribeNetworkAclsOutput{}, nil
				},
				describeManagedPrefixListsFn: func(_ context.Context, in *ec2.DescribeManagedPrefixListsInput) (*ec2.DescribeManagedPrefixListsOutput, error) {
					if in.DryRun != nil && *in.DryRun {
						t.Errorf("DescribeManagedPrefixLists set DryRun=true")
					}
					if aws.ToInt32(in.MaxResults) != 5 {
						t.Errorf("DescribeManagedPrefixLists MaxResults = %d, want 5", aws.ToInt32(in.MaxResults))
					}
					return &ec2.DescribeManagedPrefixListsOutput{}, nil
				},
			},
			RDS: &mockRDS{},
			ELBv2: &mockELBv2{
				describeLoadBalancersFn: func(_ context.Context, in *elasticloadbalancingv2.DescribeLoadBalancersInput) (*elasticloadbalancingv2.DescribeLoadBalancersOutput, error) {
					if aws.ToInt32(in.PageSize) != 5 {
						t.Errorf("DescribeLoadBalancers PageSize = %d, want 5", aws.ToInt32(in.PageSize))
					}
					return &elasticloadbalancingv2.DescribeLoadBalancersOutput{}, nil
				},
				describeTargetGroupsFn: func(_ context.Context, in *elasticloadbalancingv2.DescribeTargetGroupsInput) (*elasticloadbalancingv2.DescribeTargetGroupsOutput, error) {
					if aws.ToInt32(in.PageSize) != 5 {
						t.Errorf("DescribeTargetGroups PageSize = %d, want 5", aws.ToInt32(in.PageSize))
					}
					return &elasticloadbalancingv2.DescribeTargetGroupsOutput{}, nil
				},
			},
			ECS: &mockECS{
				listClustersFn: func(_ context.Context, in *ecs.ListClustersInput) (*ecs.ListClustersOutput, error) {
					if aws.ToInt32(in.MaxResults) != 5 {
						t.Errorf("ecs:ListClusters MaxResults = %d, want 5", aws.ToInt32(in.MaxResults))
					}
					return &ecs.ListClustersOutput{}, nil
				},
			},
			EKS: &mockEKS{
				listClustersFn: func(_ context.Context, in *eks.ListClustersInput) (*eks.ListClustersOutput, error) {
					if aws.ToInt32(in.MaxResults) != 5 {
						t.Errorf("eks:ListClusters MaxResults = %d, want 5", aws.ToInt32(in.MaxResults))
					}
					return nil, apiErr("AccessDeniedException", "eks denied")
				},
			},
			S3: &mockS3{
				listObjectsV2Fn: func(_ context.Context, in *s3.ListObjectsV2Input) (*s3.ListObjectsV2Output, error) {
					s3Called = true
					if aws.ToString(in.Bucket) != "flow-logs-bucket" {
						t.Errorf("unexpected S3 bucket %q", aws.ToString(in.Bucket))
					}
					if aws.ToInt32(in.MaxKeys) != 1 {
						t.Errorf("S3 MaxKeys = %d, want 1", aws.ToInt32(in.MaxKeys))
					}
					gotS3Prefix = aws.ToString(in.Prefix)
					return &s3.ListObjectsV2Output{}, nil
				},
			},
			Athena: &mockAthena{
				getWorkGroupFn: func(_ context.Context, in *athena.GetWorkGroupInput) (*athena.GetWorkGroupOutput, error) {
					athenaCalled = true
					gotWorkgroup = aws.ToString(in.WorkGroup)
					return &athena.GetWorkGroupOutput{}, nil
				},
			},
			Region: "us-east-1",
		}, DoctorOptions{
			S3Bucket:       "flow-logs-bucket",
			S3Prefix:       "AWSLogs/123456789012/vpcflowlogs/",
			AthenaDatabase: "vpc_flow_logs",
		})
		if err != nil {
			t.Fatalf("RunDoctorWithOptions unexpected error: %v", err)
		}
		if !s3Called || gotS3Prefix != "AWSLogs/123456789012/vpcflowlogs/" {
			t.Fatalf("expected S3 probe with prefix, got called=%v prefix=%q", s3Called, gotS3Prefix)
		}
		if !athenaCalled || gotWorkgroup != "primary" {
			t.Fatalf("expected Athena probe with default workgroup primary, got called=%v wg=%q", athenaCalled, gotWorkgroup)
		}
		if res.AllOK || !res.HasAccessDenied {
			t.Fatalf("expected AllOK=false HasAccessDenied=true (eks denied), got %+v", res)
		}
		// 13 core + 2 EC2Extras + 2 ELBv2 + 1 ECS + 1 EKS + 1 S3 + 1 Athena = 21 probes.
		if len(res.Probes) != 21 {
			t.Fatalf("expected 21 probes, got %d: %+v", len(res.Probes), res.Probes)
		}
		statusByAction := make(map[string]string, len(res.Probes))
		for _, p := range res.Probes {
			statusByAction[p.Action] = p.Status
		}
		for _, action := range []string{
			"ec2:DescribeNetworkAcls",
			"ec2:DescribeManagedPrefixLists",
			"elasticloadbalancing:DescribeLoadBalancers",
			"elasticloadbalancing:DescribeTargetGroups",
			"ecs:ListClusters",
			"s3:ListObjectsV2",
			"athena:GetWorkGroup",
		} {
			if statusByAction[action] != "ok" {
				t.Errorf("probe %s = %q, want ok", action, statusByAction[action])
			}
		}
		if statusByAction["eks:ListClusters"] != "access_denied" {
			t.Errorf("probe eks:ListClusters = %q, want access_denied", statusByAction["eks:ListClusters"])
		}
	})

	t.Run("custom athena workgroup and nil runtime clients report errors", func(t *testing.T) {
		var gotWorkgroup string
		res, err := RunDoctorWithOptions(context.Background(), &Clients{
			STS: &mockSTS{},
			EC2: &mockEC2{},
			RDS: &mockRDS{},
			Athena: &mockAthena{
				getWorkGroupFn: func(_ context.Context, in *athena.GetWorkGroupInput) (*athena.GetWorkGroupOutput, error) {
					gotWorkgroup = aws.ToString(in.WorkGroup)
					return &athena.GetWorkGroupOutput{}, nil
				},
			},
			Region: "us-east-1",
		}, DoctorOptions{
			S3Bucket:        "missing-client-bucket",
			AthenaDatabase:  "flow_db",
			AthenaWorkgroup: "analytics-wg",
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if gotWorkgroup != "analytics-wg" {
			t.Fatalf("expected workgroup analytics-wg, got %q", gotWorkgroup)
		}
		if res.AllOK {
			t.Fatalf("expected AllOK=false when S3 client is nil")
		}
		var s3Status string
		for _, p := range res.Probes {
			if p.Action == "s3:ListObjectsV2" {
				s3Status = p.Status
			}
		}
		if s3Status != "error" {
			t.Fatalf("expected s3:ListObjectsV2 status error when client nil, got %q", s3Status)
		}
	})
}

func TestNewLiveClientsInitializesAllServices(t *testing.T) {
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")
	t.Setenv("AWS_ACCESS_KEY_ID", "test")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test")

	clients, err := NewLiveClients(context.Background(), "us-east-1", "")
	if err != nil {
		t.Fatalf("NewLiveClients unexpected error: %v", err)
	}
	if clients.STS == nil || clients.EC2 == nil || clients.EC2Extras == nil || clients.RDS == nil ||
		clients.ELBv2 == nil || clients.ECS == nil || clients.EKS == nil ||
		clients.CWLogs == nil || clients.S3 == nil || clients.Athena == nil {
		t.Fatalf("expected all live clients initialized, got %+v", clients)
	}
	if clients.Region != "us-east-1" {
		t.Fatalf("expected Region us-east-1, got %q", clients.Region)
	}
}

func TestCollectV2PartialErrorsAndFallbacks(t *testing.T) {
	t.Run("elbv2 partial access denied keeps load balancers and target groups", func(t *testing.T) {
		albARN := "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/alb/1111"
		listenerARN := "arn:aws:elasticloadbalancing:us-east-1:123456789012:listener/app/alb/1111/aaaa"
		tg1ARN := "arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/tg1/1111"
		tg2ARN := "arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/tg2/2222"
		var healthCalls int

		res, err := Collect(context.Background(), &Clients{
			STS: &mockSTS{},
			EC2: &mockEC2{},
			RDS: &mockRDS{},
			ELBv2: &mockELBv2{
				describeLoadBalancersFn: func(_ context.Context, _ *elasticloadbalancingv2.DescribeLoadBalancersInput) (*elasticloadbalancingv2.DescribeLoadBalancersOutput, error) {
					return &elasticloadbalancingv2.DescribeLoadBalancersOutput{
						LoadBalancers: []elbv2types.LoadBalancer{{
							LoadBalancerArn:  aws.String(albARN),
							LoadBalancerName: aws.String("alb"),
							Type:             elbv2types.LoadBalancerTypeEnumApplication,
							Scheme:           elbv2types.LoadBalancerSchemeEnumInternetFacing,
							VpcId:            aws.String("vpc-1"),
						}},
					}, nil
				},
				describeListenersFn: func(_ context.Context, _ *elasticloadbalancingv2.DescribeListenersInput) (*elasticloadbalancingv2.DescribeListenersOutput, error) {
					return &elasticloadbalancingv2.DescribeListenersOutput{
						Listeners: []elbv2types.Listener{{
							ListenerArn: aws.String(listenerARN),
							Port:        aws.Int32(80),
							Protocol:    elbv2types.ProtocolEnumHttp,
							DefaultActions: []elbv2types.Action{{
								Type:           elbv2types.ActionTypeEnumForward,
								TargetGroupArn: aws.String(tg1ARN),
							}},
						}},
					}, nil
				},
				describeRulesFn: func(_ context.Context, _ *elasticloadbalancingv2.DescribeRulesInput) (*elasticloadbalancingv2.DescribeRulesOutput, error) {
					return nil, apiErr("AccessDenied", "rules denied")
				},
				describeTargetGroupsFn: func(_ context.Context, _ *elasticloadbalancingv2.DescribeTargetGroupsInput) (*elasticloadbalancingv2.DescribeTargetGroupsOutput, error) {
					return &elasticloadbalancingv2.DescribeTargetGroupsOutput{
						TargetGroups: []elbv2types.TargetGroup{
							{TargetGroupArn: aws.String(tg1ARN), TargetGroupName: aws.String("tg1"), VpcId: aws.String("vpc-1"), Port: aws.Int32(80), Protocol: elbv2types.ProtocolEnumHttp, TargetType: elbv2types.TargetTypeEnumInstance},
							{TargetGroupArn: aws.String(tg2ARN), TargetGroupName: aws.String("tg2"), VpcId: aws.String("vpc-1"), Port: aws.Int32(80), Protocol: elbv2types.ProtocolEnumHttp, TargetType: elbv2types.TargetTypeEnumInstance},
						},
					}, nil
				},
				describeTargetHealthFn: func(_ context.Context, _ *elasticloadbalancingv2.DescribeTargetHealthInput) (*elasticloadbalancingv2.DescribeTargetHealthOutput, error) {
					healthCalls++
					return nil, apiErr("AccessDenied", "health denied")
				},
			},
			Region: "us-east-1",
		}, CollectOptions{})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if healthCalls != 1 {
			t.Fatalf("expected DescribeTargetHealth to short-circuit on AccessDenied, got %d calls", healthCalls)
		}
		if _, ok := res.Snapshot.LoadBalancers[albARN]; !ok {
			t.Fatalf("expected ALB preserved")
		}
		if len(res.Snapshot.TargetGroups) != 2 {
			t.Fatalf("expected 2 target groups preserved, got %d", len(res.Snapshot.TargetGroups))
		}
		denied := make(map[string]bool)
		for _, ce := range res.Errors {
			if ce.AccessDenied {
				denied[ce.Action] = true
			}
		}
		if !denied["elasticloadbalancing:DescribeRules"] || !denied["elasticloadbalancing:DescribeTargetHealth"] {
			t.Fatalf("expected AccessDenied for DescribeRules and DescribeTargetHealth, got %+v", res.Errors)
		}
	})

	t.Run("ecs vpc scoping via rawENIs fallback and ListTasks access denied", func(t *testing.T) {
		svcARN := "arn:aws:ecs:us-east-1:123456789012:service/app/api"
		res, err := Collect(context.Background(), &Clients{
			STS: &mockSTS{},
			EC2: &mockEC2{
				describeNetworkInterfacesFn: func(_ context.Context, _ *ec2.DescribeNetworkInterfacesInput) (*ec2.DescribeNetworkInterfacesOutput, error) {
					return &ec2.DescribeNetworkInterfacesOutput{
						NetworkInterfaces: []ec2types.NetworkInterface{{
							NetworkInterfaceId: aws.String("eni-fallback"),
							VpcId:              aws.String("vpc-target"),
							SubnetId:           aws.String("subnet-pub"),
							PrivateIpAddress:   aws.String("10.0.1.88"),
						}},
					}, nil
				},
			},
			RDS: &mockRDS{},
			ECS: &mockECS{
				listClustersFn: func(_ context.Context, _ *ecs.ListClustersInput) (*ecs.ListClustersOutput, error) {
					return &ecs.ListClustersOutput{ClusterArns: []string{"arn:aws:ecs:us-east-1:123456789012:cluster/app"}}, nil
				},
				listServicesFn: func(_ context.Context, _ *ecs.ListServicesInput) (*ecs.ListServicesOutput, error) {
					return &ecs.ListServicesOutput{ServiceArns: []string{svcARN}}, nil
				},
				describeServicesFn: func(_ context.Context, _ *ecs.DescribeServicesInput) (*ecs.DescribeServicesOutput, error) {
					return &ecs.DescribeServicesOutput{
						Services: []ecstypes.Service{{
							ServiceArn:  aws.String(svcARN),
							ServiceName: aws.String("api"),
							Status:      aws.String("ACTIVE"),
							NetworkConfiguration: &ecstypes.NetworkConfiguration{
								AwsvpcConfiguration: &ecstypes.AwsVpcConfiguration{
									Subnets:        []string{"subnet-pub"},
									AssignPublicIp: ecstypes.AssignPublicIpDisabled,
								},
							},
						}},
					}, nil
				},
				listTasksFn: func(_ context.Context, _ *ecs.ListTasksInput) (*ecs.ListTasksOutput, error) {
					return &ecs.ListTasksOutput{TaskArns: []string{"task-1"}}, nil
				},
				describeTasksFn: func(_ context.Context, _ *ecs.DescribeTasksInput) (*ecs.DescribeTasksOutput, error) {
					return &ecs.DescribeTasksOutput{
						Tasks: []ecstypes.Task{{
							Attachments: []ecstypes.Attachment{{
								Type: aws.String("ElasticNetworkInterface"),
								Details: []ecstypes.KeyValuePair{
									{Name: aws.String("networkInterfaceId"), Value: aws.String("eni-fallback")},
								},
							}},
						}},
					}, nil
				},
			},
			Region: "us-east-1",
		}, CollectOptions{VPCIDs: []string{"vpc-target"}})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		w := res.Snapshot.Workloads[svcARN]
		if w == nil || w.VPCKey != "vpc-target" || w.ENIMatchConfidence != "exact" || len(w.ResolvedENIs) != 1 || w.ResolvedENIs[0].ID != "eni-fallback" {
			t.Fatalf("expected ECS resolved via rawENIs fallback, got %+v", w)
		}
		if w.AssociatePublicIP == nil || *w.AssociatePublicIP {
			t.Fatalf("expected AssociatePublicIP == false, got %v", w.AssociatePublicIP)
		}
	})

	t.Run("eks describe cluster access denied records error and short-circuits", func(t *testing.T) {
		var descCalls int
		res, err := Collect(context.Background(), &Clients{
			STS: &mockSTS{},
			EC2: &mockEC2{},
			RDS: &mockRDS{},
			EKS: &mockEKS{
				listClustersFn: func(_ context.Context, _ *eks.ListClustersInput) (*eks.ListClustersOutput, error) {
					return &eks.ListClustersOutput{Clusters: []string{"c1", "c2"}}, nil
				},
				describeClusterFn: func(_ context.Context, _ *eks.DescribeClusterInput) (*eks.DescribeClusterOutput, error) {
					descCalls++
					return nil, apiErr("AccessDeniedException", "eks describe denied")
				},
			},
			Region: "us-east-1",
		}, CollectOptions{})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if descCalls != 1 {
			t.Fatalf("expected DescribeCluster to short-circuit on AccessDenied, got %d calls", descCalls)
		}
		if len(res.Errors) != 1 || res.Errors[0].Action != "eks:DescribeCluster" || !res.Errors[0].AccessDenied {
			t.Fatalf("expected AccessDenied error for eks:DescribeCluster, got %+v", res.Errors)
		}
	})

	t.Run("doctor s3 URI parsing splits bucket and prefix", func(t *testing.T) {
		var gotBucket, gotPrefix string
		res, err := RunDoctorWithOptions(context.Background(), &Clients{
			STS: &mockSTS{},
			EC2: &mockEC2{},
			RDS: &mockRDS{},
			S3: &mockS3{
				listObjectsV2Fn: func(_ context.Context, in *s3.ListObjectsV2Input) (*s3.ListObjectsV2Output, error) {
					gotBucket = aws.ToString(in.Bucket)
					gotPrefix = aws.ToString(in.Prefix)
					return &s3.ListObjectsV2Output{}, nil
				},
			},
			Region: "us-east-1",
		}, DoctorOptions{
			S3Bucket: "s3://flow-bucket/AWSLogs",
			S3Prefix: "vpcflowlogs/",
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !res.AllOK || gotBucket != "flow-bucket" || gotPrefix != "AWSLogs/vpcflowlogs/" {
			t.Fatalf("unexpected S3 URI probe result: allOK=%v bucket=%q prefix=%q", res.AllOK, gotBucket, gotPrefix)
		}
	})
}
