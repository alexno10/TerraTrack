package aws

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/rds"
	"github.com/aws/aws-sdk-go-v2/service/sts"

	"github.com/alexno10/TerraTrack/internal/model"
)

// ProbeResult aliases model.ProbeResult so reporters stay decoupled from AWS SDK packages.
type ProbeResult = model.ProbeResult

// DoctorResult aliases model.DoctorResult so reporters stay decoupled from AWS SDK packages.
type DoctorResult = model.DoctorResult

const (
	doctorEC2Limit = int32(5)
	doctorRDSLimit = int32(20)
	doctorCWLimit  = int32(5)
)

// RunDoctor verifies caller identity and read-only IAM permissions using small paginated probes
// without setting DryRun on any request.
func RunDoctor(ctx context.Context, c *Clients, cwLogGroup string) (*DoctorResult, error) {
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

	_, err = c.RDS.DescribeDBInstances(ctx, &rds.DescribeDBInstancesInput{MaxRecords: aws.Int32(doctorRDSLimit)})
	record("rds:DescribeDBInstances", err)

	_, err = c.RDS.DescribeDBSubnetGroups(ctx, &rds.DescribeDBSubnetGroupsInput{MaxRecords: aws.Int32(doctorRDSLimit)})
	record("rds:DescribeDBSubnetGroups", err)

	if group := strings.TrimSpace(cwLogGroup); group != "" {
		probeCloudWatchLogs(ctx, c.CWLogs, group, record)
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
