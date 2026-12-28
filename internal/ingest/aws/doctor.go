package aws

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/athena"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/ecs"
	"github.com/aws/aws-sdk-go-v2/service/eks"
	"github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2"
	"github.com/aws/aws-sdk-go-v2/service/rds"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/sts"

	"github.com/alexno10/TerraTrack/internal/model"
)

// ProbeResult aliases model.ProbeResult so reporters stay decoupled from AWS SDK packages.
type ProbeResult = model.ProbeResult

// DoctorResult aliases model.DoctorResult so reporters stay decoupled from AWS SDK packages.
type DoctorResult = model.DoctorResult

// DoctorOptions configures optional runtime backend probes for RunDoctorWithOptions.
type DoctorOptions struct {
	CWLogGroup      string
	S3Bucket        string
	S3Prefix        string
	AthenaDatabase  string
	AthenaWorkgroup string
}

const (
	doctorEC2Limit   = int32(5)
	doctorRDSLimit   = int32(20)
	doctorELBv2Limit = int32(5)
	doctorECSLimit   = int32(5)
	doctorEKSLimit   = int32(5)
	doctorCWLimit    = int32(5)
	doctorS3Limit    = int32(1)
)

// RunDoctor verifies caller identity and read-only IAM permissions using small paginated probes
// without setting DryRun on any request.
func RunDoctor(ctx context.Context, c *Clients, cwLogGroup string) (*DoctorResult, error) {
	return RunDoctorWithOptions(ctx, c, DoctorOptions{CWLogGroup: cwLogGroup})
}

// RunDoctorWithOptions verifies caller identity and read-only IAM permissions across core and
// optional service clients plus configured runtime backends, without setting DryRun on any request.
func RunDoctorWithOptions(ctx context.Context, c *Clients, opts DoctorOptions) (*DoctorResult, error) {
	if err := validateCoreClients(c); err != nil {
		return nil, err
	}

	res := &DoctorResult{
		Region: strings.TrimSpace(c.Region),
	}
	record := func(action string, err error) {
		if err == nil {
			res.Probes = append(res.Probes, ProbeResult{Action: action, Status: "ok"})
			return
		}
		if isAccessDenied(err) {
			res.Probes = append(res.Probes, ProbeResult{Action: action, Status: "access_denied", Message: err.Error()})
			return
		}
		res.Probes = append(res.Probes, ProbeResult{Action: action, Status: "error", Message: err.Error()})
	}

	idOut, err := c.STS.GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	if err != nil {
		if !isAccessDenied(err) {
			return nil, fmt.Errorf("sts:GetCallerIdentity: %w", err)
		}
		record("sts:GetCallerIdentity", err)
	} else {
		if idOut != nil {
			res.AccountID = strings.TrimSpace(aws.ToString(idOut.Account))
			res.ARN = strings.TrimSpace(aws.ToString(idOut.Arn))
		}
		record("sts:GetCallerIdentity", nil)
	}

	_, err = c.EC2.DescribeVpcs(ctx, &ec2.DescribeVpcsInput{MaxResults: aws.Int32(doctorEC2Limit)})
	record("ec2:DescribeVpcs", err)

	_, err = c.EC2.DescribeSubnets(ctx, &ec2.DescribeSubnetsInput{MaxResults: aws.Int32(doctorEC2Limit)})
	record("ec2:DescribeSubnets", err)

	_, err = c.EC2.DescribeRouteTables(ctx, &ec2.DescribeRouteTablesInput{MaxResults: aws.Int32(doctorEC2Limit)})
	record("ec2:DescribeRouteTables", err)

	_, err = c.EC2.DescribeInternetGateways(ctx, &ec2.DescribeInternetGatewaysInput{MaxResults: aws.Int32(doctorEC2Limit)})
	record("ec2:DescribeInternetGateways", err)

	_, err = c.EC2.DescribeAddresses(ctx, &ec2.DescribeAddressesInput{})
	record("ec2:DescribeAddresses", err)

	_, err = c.EC2.DescribeSecurityGroups(ctx, &ec2.DescribeSecurityGroupsInput{MaxResults: aws.Int32(doctorEC2Limit)})
	record("ec2:DescribeSecurityGroups", err)

	_, err = c.EC2.DescribeSecurityGroupRules(ctx, &ec2.DescribeSecurityGroupRulesInput{MaxResults: aws.Int32(doctorEC2Limit)})
	record("ec2:DescribeSecurityGroupRules", err)

	_, err = c.EC2.DescribeInstances(ctx, &ec2.DescribeInstancesInput{MaxResults: aws.Int32(doctorEC2Limit)})
	record("ec2:DescribeInstances", err)

	_, err = c.EC2.DescribeNetworkInterfaces(ctx, &ec2.DescribeNetworkInterfacesInput{MaxResults: aws.Int32(doctorEC2Limit)})
	record("ec2:DescribeNetworkInterfaces", err)

	_, err = c.EC2.DescribeFlowLogs(ctx, &ec2.DescribeFlowLogsInput{MaxResults: aws.Int32(doctorEC2Limit)})
	record("ec2:DescribeFlowLogs", err)

	if ec2Extras := c.ec2Extras(); ec2Extras != nil {
		_, err = ec2Extras.DescribeNetworkAcls(ctx, &ec2.DescribeNetworkAclsInput{MaxResults: aws.Int32(doctorEC2Limit)})
		record("ec2:DescribeNetworkAcls", err)

		_, err = ec2Extras.DescribeManagedPrefixLists(ctx, &ec2.DescribeManagedPrefixListsInput{MaxResults: aws.Int32(doctorEC2Limit)})
		record("ec2:DescribeManagedPrefixLists", err)
	}

	_, err = c.RDS.DescribeDBInstances(ctx, &rds.DescribeDBInstancesInput{MaxRecords: aws.Int32(doctorRDSLimit)})
	record("rds:DescribeDBInstances", err)

	_, err = c.RDS.DescribeDBSubnetGroups(ctx, &rds.DescribeDBSubnetGroupsInput{MaxRecords: aws.Int32(doctorRDSLimit)})
	record("rds:DescribeDBSubnetGroups", err)

	if c.ELBv2 != nil {
		_, err = c.ELBv2.DescribeLoadBalancers(ctx, &elasticloadbalancingv2.DescribeLoadBalancersInput{PageSize: aws.Int32(doctorELBv2Limit)})
		record("elasticloadbalancing:DescribeLoadBalancers", err)

		_, err = c.ELBv2.DescribeTargetGroups(ctx, &elasticloadbalancingv2.DescribeTargetGroupsInput{PageSize: aws.Int32(doctorELBv2Limit)})
		record("elasticloadbalancing:DescribeTargetGroups", err)
	}

	if c.ECS != nil {
		_, err = c.ECS.ListClusters(ctx, &ecs.ListClustersInput{MaxResults: aws.Int32(doctorECSLimit)})
		record("ecs:ListClusters", err)
	}

	if c.EKS != nil {
		_, err = c.EKS.ListClusters(ctx, &eks.ListClustersInput{MaxResults: aws.Int32(doctorEKSLimit)})
		record("eks:ListClusters", err)
	}

	if group := strings.TrimSpace(opts.CWLogGroup); group != "" {
		probeCloudWatchLogs(ctx, c.CWLogs, group, record)
	}

	if bucket := strings.TrimSpace(opts.S3Bucket); bucket != "" {
		probeS3(ctx, c.S3, bucket, strings.TrimSpace(opts.S3Prefix), record)
	}

	if db := strings.TrimSpace(opts.AthenaDatabase); db != "" {
		probeAthena(ctx, c.Athena, strings.TrimSpace(opts.AthenaWorkgroup), record)
	}

	res.AllOK = true
	for _, p := range res.Probes {
		switch p.Status {
		case "ok":
		case "access_denied":
			res.HasAccessDenied = true
			res.AllOK = false
		default:
			res.AllOK = false
		}
	}
	return res, nil
}

func probeCloudWatchLogs(ctx context.Context, client CWLogsClient, group string, record func(string, error)) {
	if client == nil {
		record("logs:DescribeLogGroups", fmt.Errorf("cloudwatch logs client is nil"))
		return
	}

	_, err := client.DescribeLogGroups(ctx, &cloudwatchlogs.DescribeLogGroupsInput{
		LogGroupNamePrefix: aws.String(group),
		Limit:              aws.Int32(doctorCWLimit),
	})
	record("logs:DescribeLogGroups", err)

	end := time.Now().UTC()
	start := end.Add(-time.Minute)
	startOut, err := client.StartQuery(ctx, &cloudwatchlogs.StartQueryInput{
		LogGroupName: aws.String(group),
		StartTime:    aws.Int64(start.Unix()),
		EndTime:      aws.Int64(end.Unix()),
		QueryString:  aws.String("fields @timestamp | limit 1"),
		Limit:        aws.Int32(1),
	})
	record("logs:StartQuery", err)
	if err != nil || startOut == nil {
		return
	}
	queryID := strings.TrimSpace(aws.ToString(startOut.QueryId))
	if queryID == "" {
		record("logs:GetQueryResults", fmt.Errorf("logs:StartQuery returned empty query id"))
		return
	}
	_, err = client.GetQueryResults(ctx, &cloudwatchlogs.GetQueryResultsInput{
		QueryId: aws.String(queryID),
	})
	record("logs:GetQueryResults", err)
}

func probeS3(ctx context.Context, client S3Client, bucket, prefix string, record func(string, error)) {
	if client == nil {
		record("s3:ListObjectsV2", fmt.Errorf("s3 client is nil"))
		return
	}
	parsedBucket, parsedPrefix := parseDoctorS3Target(bucket, prefix)
	in := &s3.ListObjectsV2Input{
		Bucket:  aws.String(parsedBucket),
		MaxKeys: aws.Int32(doctorS3Limit),
	}
	if parsedPrefix != "" {
		in.Prefix = aws.String(parsedPrefix)
	}
	_, err := client.ListObjectsV2(ctx, in)
	record("s3:ListObjectsV2", err)
}

func parseDoctorS3Target(bucketOrURI, prefix string) (string, string) {
	raw := strings.TrimSpace(bucketOrURI)
	extraPrefix := strings.TrimLeft(strings.TrimSpace(prefix), "/")
	if len(raw) >= 5 && strings.EqualFold(raw[:5], "s3://") {
		rest := raw[5:]
		var uriPrefix string
		if slash := strings.IndexByte(rest, '/'); slash >= 0 {
			raw = strings.TrimSpace(rest[:slash])
			uriPrefix = strings.TrimLeft(rest[slash+1:], "/")
		} else {
			raw = strings.TrimSpace(rest)
		}
		switch {
		case uriPrefix != "" && extraPrefix != "":
			return raw, strings.TrimSuffix(uriPrefix, "/") + "/" + extraPrefix
		case uriPrefix != "":
			return raw, uriPrefix
		default:
			return raw, extraPrefix
		}
	}
	return raw, strings.TrimSpace(prefix)
}

func probeAthena(ctx context.Context, client AthenaClient, workgroup string, record func(string, error)) {
	if client == nil {
		record("athena:GetWorkGroup", fmt.Errorf("athena client is nil"))
		return
	}
	if workgroup == "" {
		workgroup = "primary"
	}
	_, err := client.GetWorkGroup(ctx, &athena.GetWorkGroupInput{
		WorkGroup: aws.String(workgroup),
	})
	record("athena:GetWorkGroup", err)
}
