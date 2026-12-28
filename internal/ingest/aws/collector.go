package aws

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/aws-sdk-go-v2/service/ecs"
	ecstypes "github.com/aws/aws-sdk-go-v2/service/ecs/types"
	"github.com/aws/aws-sdk-go-v2/service/eks"
	"github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2"
	elbv2types "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2/types"
	"github.com/aws/aws-sdk-go-v2/service/rds"
	"github.com/aws/aws-sdk-go-v2/service/sts"

	"github.com/alexno10/TerraTrack/internal/model"
)

// CollectorError records a partial read-only API failure without aborting healthy layers.
type CollectorError struct {
	Service      string
	Action       string
	AccessDenied bool
	Err          error
}

func (e CollectorError) Error() string {
	return fmt.Sprintf("%s: %v", e.Action, e.Err)
}

func (e CollectorError) Unwrap() error {
	return e.Err
}

// CollectOptions configures live AWS collection scope.
type CollectOptions struct {
	VPCIDs []string
}

// CollectResult holds the live LayerSnapshot along with account identity and partial errors.
type CollectResult struct {
	Snapshot  *model.LayerSnapshot
	AccountID string
	Region    string
	Errors    []CollectorError
}

type rawENI struct {
	vpcID string
	eni   model.ENI
}

type rdsSignature struct {
	vpcKey      string
	subnetGroup string
	sgSet       string
}

// Collect executes all read-only STS, EC2, and RDS discovery calls with full pagination,
// keeping partial results whenever any non-fatal collector encounters AccessDenied or an API error.
func Collect(ctx context.Context, c *Clients, opts CollectOptions) (*CollectResult, error) {
	if err := validateCoreClients(c); err != nil {
		return nil, err
	}

	vpcIDs := dedupeSortStrings(opts.VPCIDs)
	scoped := len(vpcIDs) > 0
	vpcFilterSet := makeSet(vpcIDs)

	res := &CollectResult{
		Snapshot: model.NewLayerSnapshot(model.LayerLive),
		Region:   strings.TrimSpace(c.Region),
	}
	recordErr := func(service, action string, err error) {
		res.Errors = append(res.Errors, CollectorError{
			Service:      service,
			Action:       action,
			AccessDenied: isAccessDenied(err),
			Err:          err,
		})
	}

	idOut, err := c.STS.GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	if err != nil {
		if !isAccessDenied(err) {
			return nil, fmt.Errorf("sts:GetCallerIdentity: %w", err)
		}
		recordErr("sts", "sts:GetCallerIdentity", err)
	} else if idOut != nil {
		res.AccountID = strings.TrimSpace(aws.ToString(idOut.Account))
	}

	snap := res.Snapshot
	vpcFilters := ec2Filter("vpc-id", vpcIDs)
	igwFilters := ec2Filter("attachment.vpc-id", vpcIDs)

	collectVPCs(ctx, c.EC2, vpcFilters, snap, recordErr)
	collectSubnets(ctx, c.EC2, vpcFilters, snap, recordErr)
	collectInternetGateways(ctx, c.EC2, igwFilters, scoped, vpcFilterSet, snap, recordErr)
	collectRouteTables(ctx, c.EC2, vpcFilters, snap, recordErr)
	ec2Extras := c.ec2Extras()
	if ec2Extras != nil {
		collectNetworkAcls(ctx, ec2Extras, vpcFilters, scoped, vpcFilterSet, snap, recordErr)
	}
	collectSecurityGroups(ctx, c.EC2, vpcFilters, snap, recordErr)
	collectSecurityGroupRules(ctx, c.EC2, scoped, snap, recordErr)
	if ec2Extras != nil {
		collectManagedPrefixLists(ctx, ec2Extras, snap, recordErr)
	}
	collectInstances(ctx, c.EC2, vpcFilters, snap, recordErr)
	rawENIs := collectNetworkInterfaces(ctx, c.EC2, vpcFilters, snap, recordErr)
	collectAddresses(ctx, c.EC2, scoped, rawENIs, snap, recordErr)
	updateEC2PublicAddressing(snap)
	collectFlowLogs(ctx, c.EC2, scoped, vpcFilterSet, rawENIs, snap, recordErr)
	collectDBSubnetGroups(ctx, c.RDS, scoped, vpcFilterSet, snap, recordErr)
	collectDBInstances(ctx, c.RDS, scoped, vpcFilterSet, snap, recordErr)
	resolveRDSENIs(snap, rawENIs)
	if c.ELBv2 != nil {
		collectELBv2(ctx, c.ELBv2, scoped, vpcFilterSet, snap, recordErr)
	}
	if c.ECS != nil {
		collectECS(ctx, c.ECS, scoped, vpcFilterSet, rawENIs, snap, recordErr)
	}
	if c.EKS != nil {
		collectEKS(ctx, c.EKS, scoped, vpcFilterSet, snap, recordErr)
	}

	return res, nil
}

func collectVPCs(ctx context.Context, client EC2Client, filters []ec2types.Filter, snap *model.LayerSnapshot, recordErr func(string, string, error)) {
	var token *string
	for {
		out, err := client.DescribeVpcs(ctx, &ec2.DescribeVpcsInput{
			Filters:   filters,
			NextToken: token,
		})
		if err != nil {
			recordErr("ec2", "ec2:DescribeVpcs", err)
			return
		}
		if out == nil {
			return
		}
		for _, v := range out.Vpcs {
			id := strings.TrimSpace(aws.ToString(v.VpcId))
			if id == "" {
				continue
			}
			snap.VPCs[id] = &model.VPC{
				LogicalKey:  id,
				CloudID:     id,
				CIDRBlock:   strings.TrimSpace(aws.ToString(v.CidrBlock)),
				OriginLayer: model.LayerLive,
			}
		}
		next, ok := nextPageToken(token, out.NextToken)
		if !ok {
			if repeatedToken(token, out.NextToken) {
				recordErr("ec2", "ec2:DescribeVpcs", fmt.Errorf("repeated pagination token %q", aws.ToString(out.NextToken)))
			}
			return
		}
		token = next
	}
}

func collectSubnets(ctx context.Context, client EC2Client, filters []ec2types.Filter, snap *model.LayerSnapshot, recordErr func(string, string, error)) {
	var token *string
	for {
		out, err := client.DescribeSubnets(ctx, &ec2.DescribeSubnetsInput{
			Filters:   filters,
			NextToken: token,
		})
		if err != nil {
			recordErr("ec2", "ec2:DescribeSubnets", err)
			return
		}
		if out == nil {
			return
		}
		for _, s := range out.Subnets {
			id := strings.TrimSpace(aws.ToString(s.SubnetId))
			if id == "" {
				continue
			}
			snap.Subnets[id] = &model.Subnet{
				LogicalKey:           id,
				CloudID:              id,
				VPCKey:               strings.TrimSpace(aws.ToString(s.VpcId)),
				CIDRBlock:            strings.TrimSpace(aws.ToString(s.CidrBlock)),
				AvailabilityZone:     strings.TrimSpace(aws.ToString(s.AvailabilityZone)),
				MapPublicIPOnLaunch:  aws.ToBool(s.MapPublicIpOnLaunch),
				AssignIPv6OnCreation: aws.ToBool(s.AssignIpv6AddressOnCreation),
				OriginLayer:          model.LayerLive,
			}
		}
		next, ok := nextPageToken(token, out.NextToken)
		if !ok {
			if repeatedToken(token, out.NextToken) {
				recordErr("ec2", "ec2:DescribeSubnets", fmt.Errorf("repeated pagination token %q", aws.ToString(out.NextToken)))
			}
			return
		}
		token = next
	}
}

func collectInternetGateways(ctx context.Context, client EC2Client, filters []ec2types.Filter, scoped bool, vpcFilterSet map[string]struct{}, snap *model.LayerSnapshot, recordErr func(string, string, error)) {
	var token *string
	for {
		out, err := client.DescribeInternetGateways(ctx, &ec2.DescribeInternetGatewaysInput{
			Filters:   filters,
			NextToken: token,
		})
		if err != nil {
			recordErr("ec2", "ec2:DescribeInternetGateways", err)
			return
		}
		if out == nil {
			return
		}
		for _, igw := range out.InternetGateways {
			id := strings.TrimSpace(aws.ToString(igw.InternetGatewayId))
			if id == "" {
				continue
			}
			vpcID := ""
			for _, att := range igw.Attachments {
				candidate := strings.TrimSpace(aws.ToString(att.VpcId))
				if candidate == "" {
					continue
				}
				if !scoped {
					vpcID = candidate
					break
				}
				if _, ok := vpcFilterSet[candidate]; ok {
					vpcID = candidate
					break
				}
			}
			snap.InternetGateways[id] = &model.InternetGateway{
				LogicalKey:   id,
				CloudID:      id,
				VPCKey:       vpcID,
				IsEgressOnly: strings.HasPrefix(strings.ToLower(id), "eigw-"),
				OriginLayer:  model.LayerLive,
			}
		}
		next, ok := nextPageToken(token, out.NextToken)
		if !ok {
			if repeatedToken(token, out.NextToken) {
				recordErr("ec2", "ec2:DescribeInternetGateways", fmt.Errorf("repeated pagination token %q", aws.ToString(out.NextToken)))
			}
			return
		}
		token = next
	}
}

func collectRouteTables(ctx context.Context, client EC2Client, filters []ec2types.Filter, snap *model.LayerSnapshot, recordErr func(string, string, error)) {
	var token *string
	for {
		out, err := client.DescribeRouteTables(ctx, &ec2.DescribeRouteTablesInput{
			Filters:   filters,
			NextToken: token,
		})
		if err != nil {
			recordErr("ec2", "ec2:DescribeRouteTables", err)
			return
		}
		if out == nil {
			return
		}
		for _, rt := range out.RouteTables {
			id := strings.TrimSpace(aws.ToString(rt.RouteTableId))
			if id == "" {
				continue
			}
			isMain := false
			var subnetKeys []string
			for _, assoc := range rt.Associations {
				if aws.ToBool(assoc.Main) {
					isMain = true
				}
				if sid := strings.TrimSpace(aws.ToString(assoc.SubnetId)); sid != "" {
					subnetKeys = append(subnetKeys, sid)
				}
			}
			var routes []model.Route
			for _, r := range rt.Routes {
				dest := firstNonEmpty(aws.ToString(r.DestinationCidrBlock), aws.ToString(r.DestinationIpv6CidrBlock))
				if dest == "" {
					continue
				}
				gw := firstNonEmpty(
					aws.ToString(r.GatewayId),
					aws.ToString(r.EgressOnlyInternetGatewayId),
					aws.ToString(r.NatGatewayId),
				)
				routes = append(routes, model.Route{
					DestinationCIDR: dest,
					GatewayID:       gw,
					State:           strings.ToLower(strings.TrimSpace(string(r.State))),
				})
			}
			snap.RouteTables[id] = &model.RouteTable{
				LogicalKey:  id,
				CloudID:     id,
				VPCKey:      strings.TrimSpace(aws.ToString(rt.VpcId)),
				IsMain:      isMain,
				SubnetKeys:  dedupeSortStrings(subnetKeys),
				Routes:      routes,
				OriginLayer: model.LayerLive,
			}
		}
		next, ok := nextPageToken(token, out.NextToken)
		if !ok {
			if repeatedToken(token, out.NextToken) {
				recordErr("ec2", "ec2:DescribeRouteTables", fmt.Errorf("repeated pagination token %q", aws.ToString(out.NextToken)))
			}
			return
		}
		token = next
	}
}

func collectSecurityGroups(ctx context.Context, client EC2Client, filters []ec2types.Filter, snap *model.LayerSnapshot, recordErr func(string, string, error)) {
	var token *string
	for {
		out, err := client.DescribeSecurityGroups(ctx, &ec2.DescribeSecurityGroupsInput{
			Filters:   filters,
			NextToken: token,
		})
		if err != nil {
			recordErr("ec2", "ec2:DescribeSecurityGroups", err)
			return
		}
		if out == nil {
			return
		}
		for _, sg := range out.SecurityGroups {
			id := strings.TrimSpace(aws.ToString(sg.GroupId))
			if id == "" {
				continue
			}
			snap.SecurityGroups[id] = &model.SecurityGroup{
				LogicalKey:  id,
				CloudID:     id,
				Name:        strings.TrimSpace(aws.ToString(sg.GroupName)),
				VPCKey:      strings.TrimSpace(aws.ToString(sg.VpcId)),
				OriginLayer: model.LayerLive,
			}
		}
		next, ok := nextPageToken(token, out.NextToken)
		if !ok {
			if repeatedToken(token, out.NextToken) {
				recordErr("ec2", "ec2:DescribeSecurityGroups", fmt.Errorf("repeated pagination token %q", aws.ToString(out.NextToken)))
			}
			return
		}
		token = next
	}
}

const maxEC2FilterValues = 200

func collectSecurityGroupRules(ctx context.Context, client EC2Client, scoped bool, snap *model.LayerSnapshot, recordErr func(string, string, error)) {
	var filterBatches [][]ec2types.Filter
	if scoped {
		sgIDs := slices.Sorted(maps.Keys(snap.SecurityGroups))
		for i := 0; i < len(sgIDs); i += maxEC2FilterValues {
			end := min(i+maxEC2FilterValues, len(sgIDs))
			filterBatches = append(filterBatches, ec2Filter("group-id", sgIDs[i:end]))
		}
	}
	if len(filterBatches) == 0 {
		filterBatches = [][]ec2types.Filter{nil}
	}

	defer func() {
		for _, sg := range snap.SecurityGroups {
			slices.SortFunc(sg.IngressRules, func(a, b model.IngressRule) int {
				return cmp.Compare(a.CanonicalKey(), b.CanonicalKey())
			})
		}
	}()

	for _, filters := range filterBatches {
		var token *string
		for {
			out, err := client.DescribeSecurityGroupRules(ctx, &ec2.DescribeSecurityGroupRulesInput{
				Filters:   filters,
				NextToken: token,
			})
			if err != nil {
				recordErr("ec2", "ec2:DescribeSecurityGroupRules", err)
				if isAccessDenied(err) {
					return
				}
				break
			}
			if out == nil {
				break
			}
			for _, rule := range out.SecurityGroupRules {
				if aws.ToBool(rule.IsEgress) {
					continue
				}
				gid := strings.TrimSpace(aws.ToString(rule.GroupId))
				if gid == "" {
					continue
				}
				sg, ok := snap.SecurityGroups[gid]
				if !ok {
					if scoped {
						continue
					}
					sg = &model.SecurityGroup{
						LogicalKey:  gid,
						CloudID:     gid,
						OriginLayer: model.LayerLive,
					}
					snap.SecurityGroups[gid] = sg
				}
				ingress, ok := normalizeSecurityGroupRule(gid, rule)
				if !ok {
					continue
				}
				sg.IngressRules = append(sg.IngressRules, ingress)
			}
			next, ok := nextPageToken(token, out.NextToken)
			if !ok {
				if repeatedToken(token, out.NextToken) {
					recordErr("ec2", "ec2:DescribeSecurityGroupRules", fmt.Errorf("repeated pagination token %q", aws.ToString(out.NextToken)))
				}
				break
			}
			token = next
		}
	}
}

func normalizeSecurityGroupRule(sgID string, rule ec2types.SecurityGroupRule) (model.IngressRule, bool) {
	proto := model.NormalizeProtocol(aws.ToString(rule.IpProtocol))
	fromPort := int(aws.ToInt32(rule.FromPort))
	toPort := int(aws.ToInt32(rule.ToPort))
	if proto == "all" {
		fromPort, toPort = 0, 65535
	}

	var targetType, target string
	switch {
	case strings.TrimSpace(aws.ToString(rule.CidrIpv4)) != "":
		raw := strings.TrimSpace(aws.ToString(rule.CidrIpv4))
		if norm, err := model.NormalizeCIDR(raw); err == nil {
			raw = norm
		}
		targetType = "cidr_v4"
		target = raw
	case strings.TrimSpace(aws.ToString(rule.CidrIpv6)) != "":
		raw := strings.TrimSpace(aws.ToString(rule.CidrIpv6))
		if norm, err := model.NormalizeCIDR(raw); err == nil {
			raw = norm
		}
		targetType = "cidr_v6"
		target = raw
	case rule.ReferencedGroupInfo != nil && strings.TrimSpace(aws.ToString(rule.ReferencedGroupInfo.GroupId)) != "":
		targetType = "source_sg"
		target = strings.TrimSpace(aws.ToString(rule.ReferencedGroupInfo.GroupId))
	case strings.TrimSpace(aws.ToString(rule.PrefixListId)) != "":
		targetType = "prefix_list"
		target = strings.TrimSpace(aws.ToString(rule.PrefixListId))
	default:
		return model.IngressRule{}, false
	}

	return model.IngressRule{
		SGKey:           sgID,
		Protocol:        proto,
		FromPort:        fromPort,
		ToPort:          toPort,
		TargetType:      targetType,
		CanonicalTarget: target,
		OriginLayer:     model.LayerLive,
	}, true
}

func collectInstances(ctx context.Context, client EC2Client, filters []ec2types.Filter, snap *model.LayerSnapshot, recordErr func(string, string, error)) {
	var token *string
	for {
		out, err := client.DescribeInstances(ctx, &ec2.DescribeInstancesInput{
			Filters:   filters,
			NextToken: token,
		})
		if err != nil {
			recordErr("ec2", "ec2:DescribeInstances", err)
			return
		}
		if out == nil {
			return
		}
		for _, reservation := range out.Reservations {
			for _, inst := range reservation.Instances {
				if inst.State != nil && inst.State.Name == ec2types.InstanceStateNameTerminated {
					continue
				}
				id := strings.TrimSpace(aws.ToString(inst.InstanceId))
				if id == "" {
					continue
				}
				var subnetKeys []string
				if sid := strings.TrimSpace(aws.ToString(inst.SubnetId)); sid != "" {
					subnetKeys = append(subnetKeys, sid)
				}
				var sgKeys []string
				for _, g := range inst.SecurityGroups {
					if gid := strings.TrimSpace(aws.ToString(g.GroupId)); gid != "" {
						sgKeys = append(sgKeys, gid)
					}
				}
				var ipv6s []string
				if v6 := strings.TrimSpace(aws.ToString(inst.Ipv6Address)); v6 != "" {
					ipv6s = append(ipv6s, v6)
				}

				resolvedENIs := make([]model.ENI, 0, len(inst.NetworkInterfaces))
				for _, ni := range inst.NetworkInterfaces {
					eniID := strings.TrimSpace(aws.ToString(ni.NetworkInterfaceId))
					subnetID := strings.TrimSpace(aws.ToString(ni.SubnetId))
					if subnetID != "" {
						subnetKeys = append(subnetKeys, subnetID)
					}
					var niSGs []string
					for _, g := range ni.Groups {
						if gid := strings.TrimSpace(aws.ToString(g.GroupId)); gid != "" {
							niSGs = append(niSGs, gid)
							sgKeys = append(sgKeys, gid)
						}
					}
					var niIPv6s []string
					for _, addr := range ni.Ipv6Addresses {
						if v6 := strings.TrimSpace(aws.ToString(addr.Ipv6Address)); v6 != "" {
							niIPv6s = append(niIPv6s, v6)
							ipv6s = append(ipv6s, v6)
						}
					}
					pubIP := ""
					if ni.Association != nil {
						pubIP = strings.TrimSpace(aws.ToString(ni.Association.PublicIp))
					}
					resolvedENIs = append(resolvedENIs, model.ENI{
						ID:                   eniID,
						SubnetID:             subnetID,
						PrivateIP:            strings.TrimSpace(aws.ToString(ni.PrivateIpAddress)),
						PublicIP:             pubIP,
						IPv6Addresses:        dedupeSortStrings(niIPv6s),
						SecurityGroupIDs:     dedupeSortStrings(niSGs),
						Description:          strings.TrimSpace(aws.ToString(ni.Description)),
						AttachmentInstanceID: id,
					})
				}

				confidence := "none"
				if len(resolvedENIs) > 0 {
					confidence = "exact"
				}
				pubIP := strings.TrimSpace(aws.ToString(inst.PublicIpAddress))
				if pubIP == "" {
					for _, eni := range resolvedENIs {
						if eni.PublicIP != "" {
							pubIP = eni.PublicIP
							break
						}
					}
				}
				snap.Workloads[id] = &model.Workload{
					LogicalKey:         id,
					CloudID:            id,
					Kind:               "ec2",
					VPCKey:             strings.TrimSpace(aws.ToString(inst.VpcId)),
					SubnetKeys:         dedupeSortStrings(subnetKeys),
					AttachedSGKeys:     dedupeSortStrings(sgKeys),
					ResolvedENIs:       resolvedENIs,
					ENIMatchConfidence: confidence,
					PublicIP:           pubIP,
					IPv6Addresses:      dedupeSortStrings(ipv6s),
					OriginLayer:        model.LayerLive,
				}
			}
		}
		next, ok := nextPageToken(token, out.NextToken)
		if !ok {
			if repeatedToken(token, out.NextToken) {
				recordErr("ec2", "ec2:DescribeInstances", fmt.Errorf("repeated pagination token %q", aws.ToString(out.NextToken)))
			}
			return
		}
		token = next
	}
}

func collectNetworkInterfaces(ctx context.Context, client EC2Client, filters []ec2types.Filter, snap *model.LayerSnapshot, recordErr func(string, string, error)) map[string]rawENI {
	collected := make(map[string]rawENI)
	var token *string
	for {
		out, err := client.DescribeNetworkInterfaces(ctx, &ec2.DescribeNetworkInterfacesInput{
			Filters:   filters,
			NextToken: token,
		})
		if err != nil {
			recordErr("ec2", "ec2:DescribeNetworkInterfaces", err)
			break
		}
		if out == nil {
			break
		}
		for _, ni := range out.NetworkInterfaces {
			id := strings.TrimSpace(aws.ToString(ni.NetworkInterfaceId))
			if id == "" {
				continue
			}
			var sgIDs []string
			for _, g := range ni.Groups {
				if gid := strings.TrimSpace(aws.ToString(g.GroupId)); gid != "" {
					sgIDs = append(sgIDs, gid)
				}
			}
			var ipv6s []string
			for _, addr := range ni.Ipv6Addresses {
				if v6 := strings.TrimSpace(aws.ToString(addr.Ipv6Address)); v6 != "" {
					ipv6s = append(ipv6s, v6)
				}
			}
			pubIP := ""
			if ni.Association != nil {
				pubIP = strings.TrimSpace(aws.ToString(ni.Association.PublicIp))
			}
			instID := ""
			if ni.Attachment != nil {
				instID = strings.TrimSpace(aws.ToString(ni.Attachment.InstanceId))
			}
			collected[id] = rawENI{
				vpcID: strings.TrimSpace(aws.ToString(ni.VpcId)),
				eni: model.ENI{
					ID:                   id,
					SubnetID:             strings.TrimSpace(aws.ToString(ni.SubnetId)),
					AvailabilityZone:     strings.TrimSpace(aws.ToString(ni.AvailabilityZone)),
					PrivateIP:            strings.TrimSpace(aws.ToString(ni.PrivateIpAddress)),
					PublicIP:             pubIP,
					IPv6Addresses:        dedupeSortStrings(ipv6s),
					SecurityGroupIDs:     dedupeSortStrings(sgIDs),
					Description:          strings.TrimSpace(aws.ToString(ni.Description)),
					AttachmentInstanceID: instID,
				},
			}
		}
		next, ok := nextPageToken(token, out.NextToken)
		if !ok {
			if repeatedToken(token, out.NextToken) {
				recordErr("ec2", "ec2:DescribeNetworkInterfaces", fmt.Errorf("repeated pagination token %q", aws.ToString(out.NextToken)))
			}
			break
		}
		token = next
	}

	for _, id := range slices.Sorted(maps.Keys(collected)) {
		re := collected[id]
		if re.eni.AttachmentInstanceID == "" {
			continue
		}
		w, ok := snap.Workloads[re.eni.AttachmentInstanceID]
		if !ok || w.Kind != "ec2" {
			continue
		}
		merged := false
		for i := range w.ResolvedENIs {
			if w.ResolvedENIs[i].ID == re.eni.ID {
				w.ResolvedENIs[i] = mergeENI(w.ResolvedENIs[i], re.eni)
				merged = true
				break
			}
		}
		if !merged {
			w.ResolvedENIs = append(w.ResolvedENIs, re.eni)
		}
		if re.eni.SubnetID != "" {
			w.SubnetKeys = dedupeSortStrings(append(w.SubnetKeys, re.eni.SubnetID))
		}
		if len(re.eni.SecurityGroupIDs) > 0 {
			w.AttachedSGKeys = dedupeSortStrings(append(w.AttachedSGKeys, re.eni.SecurityGroupIDs...))
		}
		if len(re.eni.IPv6Addresses) > 0 {
			w.IPv6Addresses = dedupeSortStrings(append(w.IPv6Addresses, re.eni.IPv6Addresses...))
		}
		if w.PublicIP == "" && re.eni.PublicIP != "" {
			w.PublicIP = re.eni.PublicIP
		}
		w.ENIMatchConfidence = "exact"
	}

	return collected
}

func mergeENI(base, enriched model.ENI) model.ENI {
	out := enriched
	if out.SubnetID == "" {
		out.SubnetID = base.SubnetID
	}
	if out.PrivateIP == "" {
		out.PrivateIP = base.PrivateIP
	}
	if out.PublicIP == "" {
		out.PublicIP = base.PublicIP
	}
	if len(out.IPv6Addresses) == 0 {
		out.IPv6Addresses = base.IPv6Addresses
	}
	if len(out.SecurityGroupIDs) == 0 {
		out.SecurityGroupIDs = base.SecurityGroupIDs
	}
	if out.Description == "" {
		out.Description = base.Description
	}
	if out.AttachmentInstanceID == "" {
		out.AttachmentInstanceID = base.AttachmentInstanceID
	}
	return out
}

func collectAddresses(ctx context.Context, client EC2Client, scoped bool, rawENIs map[string]rawENI, snap *model.LayerSnapshot, recordErr func(string, string, error)) {
	out, err := client.DescribeAddresses(ctx, &ec2.DescribeAddressesInput{})
	if err != nil {
		recordErr("ec2", "ec2:DescribeAddresses", err)
		return
	}
	if out == nil {
		return
	}

	for _, addr := range out.Addresses {
		allocID := strings.TrimSpace(aws.ToString(addr.AllocationId))
		publicIP := strings.TrimSpace(aws.ToString(addr.PublicIp))
		instID := strings.TrimSpace(aws.ToString(addr.InstanceId))
		eniID := strings.TrimSpace(aws.ToString(addr.NetworkInterfaceId))

		key := firstNonEmpty(allocID, publicIP)
		if key == "" {
			continue
		}

		if scoped {
			_, matchInst := snap.Workloads[instID]
			_, matchENI := rawENIs[eniID]
			if !matchInst && !matchENI {
				continue
			}
		}

		snap.EIPs[key] = &model.EIP{
			LogicalKey:  key,
			CloudID:     allocID,
			PublicIP:    publicIP,
			InstanceKey: instID,
			ENIKey:      eniID,
			OriginLayer: model.LayerLive,
		}

		if publicIP == "" {
			continue
		}
		if w, ok := snap.Workloads[instID]; ok && w.Kind == "ec2" {
			if w.PublicIP == "" {
				w.PublicIP = publicIP
			}
			for i := range w.ResolvedENIs {
				if eniID != "" && w.ResolvedENIs[i].ID == eniID && w.ResolvedENIs[i].PublicIP == "" {
					w.ResolvedENIs[i].PublicIP = publicIP
				}
			}
			continue
		}
		if eniID == "" {
			continue
		}
		for _, w := range snap.Workloads {
			if w.Kind != "ec2" {
				continue
			}
			for i := range w.ResolvedENIs {
				if w.ResolvedENIs[i].ID != eniID {
					continue
				}
				if w.ResolvedENIs[i].PublicIP == "" {
					w.ResolvedENIs[i].PublicIP = publicIP
				}
				if w.PublicIP == "" {
					w.PublicIP = publicIP
				}
			}
		}
	}
}

func updateEC2PublicAddressing(snap *model.LayerSnapshot) {
	eipInstances := make(map[string]struct{})
	eipENIs := make(map[string]struct{})
	for _, eip := range snap.EIPs {
		if eip.InstanceKey != "" {
			eipInstances[eip.InstanceKey] = struct{}{}
		}
		if eip.ENIKey != "" {
			eipENIs[eip.ENIKey] = struct{}{}
		}
	}

	for _, w := range snap.Workloads {
		if w.Kind != "ec2" {
			continue
		}
		var reasons []string
		if w.PublicIP != "" {
			reasons = append(reasons, "public_ip")
		}
		if _, ok := eipInstances[w.CloudID]; ok {
			reasons = append(reasons, "eip_association")
		}
		hasPublicV6 := hasPublicIP(w.IPv6Addresses)
		for _, eni := range w.ResolvedENIs {
			if eni.PublicIP != "" {
				reasons = append(reasons, "eni_public_ip")
			}
			if _, ok := eipENIs[eni.ID]; ok {
				reasons = append(reasons, "eip_association")
			}
			if hasPublicIP(eni.IPv6Addresses) {
				hasPublicV6 = true
			}
		}
		if hasPublicV6 {
			reasons = append(reasons, "ipv6_address")
		}
		reasons = dedupeSortStrings(reasons)
		w.PublicAddressing = model.PublicAddressing{
			HasPublic: len(reasons) > 0,
			Reasons:   reasons,
		}
	}
}

func collectFlowLogs(ctx context.Context, client EC2Client, scoped bool, vpcFilterSet map[string]struct{}, rawENIs map[string]rawENI, snap *model.LayerSnapshot, recordErr func(string, string, error)) {
	subnetSet := make(map[string]struct{}, len(snap.Subnets))
	for id := range snap.Subnets {
		subnetSet[id] = struct{}{}
	}
	eniSet := make(map[string]struct{}, len(rawENIs))
	for id := range rawENIs {
		eniSet[id] = struct{}{}
	}
	for _, w := range snap.Workloads {
		for _, eni := range w.ResolvedENIs {
			if eni.ID != "" {
				eniSet[eni.ID] = struct{}{}
			}
		}
	}

	var token *string
	for {
		out, err := client.DescribeFlowLogs(ctx, &ec2.DescribeFlowLogsInput{
			NextToken: token,
		})
		if err != nil {
			recordErr("ec2", "ec2:DescribeFlowLogs", err)
			return
		}
		if out == nil {
			return
		}
		for _, fl := range out.FlowLogs {
			rid := strings.TrimSpace(aws.ToString(fl.ResourceId))
			if rid == "" {
				continue
			}
			rtype := inferFlowLogResourceType(rid)
			if rtype == "" {
				continue
			}
			if scoped && !flowLogInScope(rtype, rid, vpcFilterSet, subnetSet, eniSet) {
				continue
			}
			var createdAt *time.Time
			if fl.CreationTime != nil {
				t := fl.CreationTime.UTC()
				createdAt = &t
			}
			logFormat := aws.ToString(fl.LogFormat)
			snap.FlowLogCoverages = append(snap.FlowLogCoverages, model.FlowLogCoverage{
				ResourceID:       rid,
				ResourceType:     rtype,
				Active:           strings.EqualFold(strings.TrimSpace(aws.ToString(fl.FlowLogStatus)), "ACTIVE"),
				TrafficType:      strings.ToUpper(strings.TrimSpace(string(fl.TrafficType))),
				CreatedAt:        createdAt,
				HasFlowDirection: strings.Contains(logFormat, "${flow-direction}"),
				HasTCPFlags:      strings.Contains(logFormat, "${tcp-flags}"),
			})
		}
		next, ok := nextPageToken(token, out.NextToken)
		if !ok {
			if repeatedToken(token, out.NextToken) {
				recordErr("ec2", "ec2:DescribeFlowLogs", fmt.Errorf("repeated pagination token %q", aws.ToString(out.NextToken)))
			}
			return
		}
		token = next
	}
}

func inferFlowLogResourceType(resourceID string) string {
	lower := strings.ToLower(resourceID)
	switch {
	case strings.HasPrefix(lower, "vpc-"):
		return "vpc"
	case strings.HasPrefix(lower, "subnet-"):
		return "subnet"
	case strings.HasPrefix(lower, "eni-"):
		return "eni"
	default:
		return ""
	}
}

func flowLogInScope(rtype, rid string, vpcs, subnets, enis map[string]struct{}) bool {
	switch rtype {
	case "vpc":
		_, ok := vpcs[rid]
		return ok
	case "subnet":
		_, ok := subnets[rid]
		return ok
	case "eni":
		_, ok := enis[rid]
		return ok
	default:
		return false
	}
}

func collectDBSubnetGroups(ctx context.Context, client RDSClient, scoped bool, vpcFilterSet map[string]struct{}, snap *model.LayerSnapshot, recordErr func(string, string, error)) {
	var marker *string
	for {
		out, err := client.DescribeDBSubnetGroups(ctx, &rds.DescribeDBSubnetGroupsInput{
			Marker: marker,
		})
		if err != nil {
			recordErr("rds", "rds:DescribeDBSubnetGroups", err)
			return
		}
		if out == nil {
			return
		}
		for _, grp := range out.DBSubnetGroups {
			name := strings.TrimSpace(aws.ToString(grp.DBSubnetGroupName))
			if name == "" {
				continue
			}
			vpcID := strings.TrimSpace(aws.ToString(grp.VpcId))
			if scoped {
				if _, ok := vpcFilterSet[vpcID]; !ok {
					continue
				}
			}
			var subnetKeys []string
			for _, sub := range grp.Subnets {
				if sid := strings.TrimSpace(aws.ToString(sub.SubnetIdentifier)); sid != "" {
					subnetKeys = append(subnetKeys, sid)
				}
			}
			snap.DBSubnetGroups[name] = &model.DBSubnetGroup{
				LogicalKey:  name,
				Name:        name,
				VPCKey:      vpcID,
				SubnetKeys:  dedupeSortStrings(subnetKeys),
				OriginLayer: model.LayerLive,
			}
		}
		next, ok := nextPageToken(marker, out.Marker)
		if !ok {
			if repeatedToken(marker, out.Marker) {
				recordErr("rds", "rds:DescribeDBSubnetGroups", fmt.Errorf("repeated pagination marker %q", aws.ToString(out.Marker)))
			}
			return
		}
		marker = next
	}
}

func collectDBInstances(ctx context.Context, client RDSClient, scoped bool, vpcFilterSet map[string]struct{}, snap *model.LayerSnapshot, recordErr func(string, string, error)) {
	var marker *string
	for {
		out, err := client.DescribeDBInstances(ctx, &rds.DescribeDBInstancesInput{
			Marker: marker,
		})
		if err != nil {
			recordErr("rds", "rds:DescribeDBInstances", err)
			return
		}
		if out == nil {
			return
		}
		for _, db := range out.DBInstances {
			id := strings.TrimSpace(aws.ToString(db.DBInstanceIdentifier))
			if id == "" {
				continue
			}
			var subnetGroupName, vpcID string
			var subnetKeys []string
			if db.DBSubnetGroup != nil {
				subnetGroupName = strings.TrimSpace(aws.ToString(db.DBSubnetGroup.DBSubnetGroupName))
				vpcID = strings.TrimSpace(aws.ToString(db.DBSubnetGroup.VpcId))
				for _, sub := range db.DBSubnetGroup.Subnets {
					if sid := strings.TrimSpace(aws.ToString(sub.SubnetIdentifier)); sid != "" {
						subnetKeys = append(subnetKeys, sid)
					}
				}
			}
			if grp, ok := snap.DBSubnetGroups[subnetGroupName]; ok {
				if vpcID == "" {
					vpcID = grp.VPCKey
				}
				if len(subnetKeys) == 0 {
					subnetKeys = append(subnetKeys, grp.SubnetKeys...)
				}
			}
			if scoped {
				if _, ok := vpcFilterSet[vpcID]; !ok {
					continue
				}
			}
			var sgIDs []string
			for _, m := range db.VpcSecurityGroups {
				status := strings.TrimSpace(aws.ToString(m.Status))
				if status != "" && !strings.EqualFold(status, "active") {
					continue
				}
				if gid := strings.TrimSpace(aws.ToString(m.VpcSecurityGroupId)); gid != "" {
					sgIDs = append(sgIDs, gid)
				}
			}
			var endpoint string
			var port int
			if db.Endpoint != nil {
				endpoint = strings.TrimSpace(aws.ToString(db.Endpoint.Address))
				port = int(aws.ToInt32(db.Endpoint.Port))
			}
			pubAccessible := aws.ToBool(db.PubliclyAccessible)
			var pubAddr model.PublicAddressing
			if pubAccessible {
				pubAddr = model.PublicAddressing{
					HasPublic: true,
					Reasons:   []string{"publicly_accessible"},
				}
			}
			snap.Workloads[id] = &model.Workload{
				LogicalKey:         id,
				CloudID:            id,
				Kind:               "rds",
				VPCKey:             vpcID,
				SubnetKeys:         dedupeSortStrings(subnetKeys),
				AttachedSGKeys:     dedupeSortStrings(sgIDs),
				ENIMatchConfidence: "none",
				PubliclyAccessible: pubAccessible,
				DBSubnetGroupName:  subnetGroupName,
				Port:               port,
				Endpoint:           endpoint,
				PublicAddressing:   pubAddr,
				OriginLayer:        model.LayerLive,
			}
		}
		next, ok := nextPageToken(marker, out.Marker)
		if !ok {
			if repeatedToken(marker, out.Marker) {
				recordErr("rds", "rds:DescribeDBInstances", fmt.Errorf("repeated pagination marker %q", aws.ToString(out.Marker)))
			}
			return
		}
		marker = next
	}
}

func resolveRDSENIs(snap *model.LayerSnapshot, rawENIs map[string]rawENI) {
	sortedENIIDs := slices.Sorted(maps.Keys(rawENIs))
	sigCount := make(map[rdsSignature]int)
	claimCount := make(map[string]int)
	var rdsWorkloads []*model.Workload
	var rdsSigs []rdsSignature
	var candidatesByIdx [][]model.ENI

	for _, id := range slices.Sorted(maps.Keys(snap.Workloads)) {
		w := snap.Workloads[id]
		if w == nil || w.Kind != "rds" {
			continue
		}
		w.ResolvedENIs = nil
		w.ENIMatchConfidence = "none"

		canonSGs := strings.Join(dedupeSortStrings(w.AttachedSGKeys), ",")
		sig := rdsSignature{
			vpcKey:      w.VPCKey,
			subnetGroup: w.DBSubnetGroupName,
			sgSet:       canonSGs,
		}
		if w.VPCKey != "" && w.DBSubnetGroupName != "" {
			sigCount[sig]++
		}

		var matches []model.ENI
		subnetList := append([]string(nil), w.SubnetKeys...)
		if grp, ok := snap.DBSubnetGroups[w.DBSubnetGroupName]; ok {
			subnetList = append(subnetList, grp.SubnetKeys...)
		}
		subnetSet := makeSet(subnetList)
		if w.VPCKey != "" && w.DBSubnetGroupName != "" && len(subnetSet) > 0 {
			for _, eniID := range sortedENIIDs {
				re := rawENIs[eniID]
				if re.vpcID != w.VPCKey {
					continue
				}
				if re.eni.Description != "RDSNetworkInterface" {
					continue
				}
				if _, ok := subnetSet[re.eni.SubnetID]; !ok {
					continue
				}
				if strings.Join(dedupeSortStrings(re.eni.SecurityGroupIDs), ",") != canonSGs {
					continue
				}
				matches = append(matches, re.eni)
				claimCount[eniID]++
			}
		}

		rdsWorkloads = append(rdsWorkloads, w)
		rdsSigs = append(rdsSigs, sig)
		candidatesByIdx = append(candidatesByIdx, matches)
	}

	for i, w := range rdsWorkloads {
		if w.VPCKey == "" || w.DBSubnetGroupName == "" {
			continue
		}
		if sigCount[rdsSigs[i]] > 1 {
			w.ENIMatchConfidence = "ambiguous"
			w.ResolvedENIs = nil
			continue
		}

		matches := candidatesByIdx[i]
		contended := false
		for _, eni := range matches {
			if claimCount[eni.ID] > 1 {
				contended = true
				break
			}
		}
		if contended {
			w.ENIMatchConfidence = "ambiguous"
			w.ResolvedENIs = nil
			continue
		}

		switch len(matches) {
		case 0:
			w.ENIMatchConfidence = "none"
		case 1:
			w.ENIMatchConfidence = "exact"
			w.ResolvedENIs = matches
		case 2:
			az0 := strings.TrimSpace(matches[0].AvailabilityZone)
			az1 := strings.TrimSpace(matches[1].AvailabilityZone)
			if az0 != "" && az1 != "" && az0 != az1 {
				w.ENIMatchConfidence = "exact"
				w.ResolvedENIs = matches
			} else {
				w.ENIMatchConfidence = "ambiguous"
			}
		default:
			w.ENIMatchConfidence = "ambiguous"
		}
	}
}

const (
	maxPrefixListDescribeBatch = 100
	maxECSDescribeServices     = 10
	maxECSDescribeTasks        = 100
)

func collectNetworkAcls(ctx context.Context, client EC2ExtrasClient, filters []ec2types.Filter, scoped bool, vpcFilterSet map[string]struct{}, snap *model.LayerSnapshot, recordErr func(string, string, error)) {
	var token *string
	for {
		out, err := client.DescribeNetworkAcls(ctx, &ec2.DescribeNetworkAclsInput{
			Filters:   filters,
			NextToken: token,
		})
		if err != nil {
			recordErr("ec2", "ec2:DescribeNetworkAcls", err)
			return
		}
		if out == nil {
			return
		}
		for _, acl := range out.NetworkAcls {
			id := strings.TrimSpace(aws.ToString(acl.NetworkAclId))
			if id == "" {
				continue
			}
			vpcID := strings.TrimSpace(aws.ToString(acl.VpcId))
			if scoped && vpcID != "" {
				if _, ok := vpcFilterSet[vpcID]; !ok {
					continue
				}
			}
			var subnetKeys []string
			for _, assoc := range acl.Associations {
				if sid := strings.TrimSpace(aws.ToString(assoc.SubnetId)); sid != "" {
					subnetKeys = append(subnetKeys, sid)
				}
			}
			var ingressRules, egressRules []model.NACLRule
			for _, entry := range acl.Entries {
				rawCIDR := firstNonEmpty(aws.ToString(entry.CidrBlock), aws.ToString(entry.Ipv6CidrBlock))
				if rawCIDR == "" {
					continue
				}
				if norm, err := model.NormalizeCIDR(rawCIDR); err == nil {
					rawCIDR = norm
				}
				action := strings.ToLower(strings.TrimSpace(string(entry.RuleAction)))
				if action == "" {
					continue
				}
				proto := model.NormalizeProtocol(aws.ToString(entry.Protocol))
				fromPort, toPort := 0, 65535
				if entry.PortRange != nil && proto != "all" && (entry.PortRange.From != nil || entry.PortRange.To != nil) {
					fromPort = int(aws.ToInt32(entry.PortRange.From))
					toPort = int(aws.ToInt32(entry.PortRange.To))
				}
				egress := aws.ToBool(entry.Egress)
				rule := model.NACLRule{
					RuleNumber: int(aws.ToInt32(entry.RuleNumber)),
					Protocol:   proto,
					FromPort:   fromPort,
					ToPort:     toPort,
					CIDR:       rawCIDR,
					Action:     action,
					Egress:     egress,
				}
				if egress {
					egressRules = append(egressRules, rule)
				} else {
					ingressRules = append(ingressRules, rule)
				}
			}
			sortNACLRules(ingressRules)
			sortNACLRules(egressRules)

			snap.NetworkACLs[id] = &model.NetworkACL{
				LogicalKey:   id,
				CloudID:      id,
				VPCKey:       vpcID,
				IsDefault:    aws.ToBool(acl.IsDefault),
				SubnetKeys:   dedupeSortStrings(subnetKeys),
				IngressRules: ingressRules,
				EgressRules:  egressRules,
				OriginLayer:  model.LayerLive,
			}
		}
		next, ok := nextPageToken(token, out.NextToken)
		if !ok {
			if repeatedToken(token, out.NextToken) {
				recordErr("ec2", "ec2:DescribeNetworkAcls", fmt.Errorf("repeated pagination token %q", aws.ToString(out.NextToken)))
			}
			return
		}
		token = next
	}
}

func sortNACLRules(rules []model.NACLRule) {
	slices.SortFunc(rules, func(a, b model.NACLRule) int {
		if c := cmp.Compare(a.RuleNumber, b.RuleNumber); c != 0 {
			return c
		}
		if c := cmp.Compare(a.CIDR, b.CIDR); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Protocol, b.Protocol); c != 0 {
			return c
		}
		if c := cmp.Compare(a.FromPort, b.FromPort); c != 0 {
			return c
		}
		if c := cmp.Compare(a.ToPort, b.ToPort); c != 0 {
			return c
		}
		return cmp.Compare(a.Action, b.Action)
	})
}

type prefixListMeta struct {
	name          string
	addressFamily string
}

func collectManagedPrefixLists(ctx context.Context, client EC2ExtrasClient, snap *model.LayerSnapshot, recordErr func(string, string, error)) {
	var rawIDs []string
	for _, sg := range snap.SecurityGroups {
		if sg == nil {
			continue
		}
		for _, rule := range sg.IngressRules {
			if rule.TargetType != "prefix_list" {
				continue
			}
			if id := strings.TrimSpace(rule.CanonicalTarget); id != "" {
				rawIDs = append(rawIDs, id)
			}
		}
	}
	plIDs := dedupeSortStrings(rawIDs)
	if len(plIDs) == 0 {
		return
	}

	metaByID := make(map[string]prefixListMeta, len(plIDs))
	describeDenied := false
	for i := 0; i < len(plIDs) && !describeDenied; i += maxPrefixListDescribeBatch {
		end := min(i+maxPrefixListDescribeBatch, len(plIDs))
		batch := plIDs[i:end]
		var token *string
		for {
			out, err := client.DescribeManagedPrefixLists(ctx, &ec2.DescribeManagedPrefixListsInput{
				PrefixListIds: batch,
				NextToken:     token,
			})
			if err != nil {
				recordErr("ec2", "ec2:DescribeManagedPrefixLists", err)
				if isAccessDenied(err) {
					describeDenied = true
				}
				break
			}
			if out == nil {
				break
			}
			for _, pl := range out.PrefixLists {
				id := strings.TrimSpace(aws.ToString(pl.PrefixListId))
				if id == "" {
					continue
				}
				metaByID[id] = prefixListMeta{
					name:          strings.TrimSpace(aws.ToString(pl.PrefixListName)),
					addressFamily: strings.TrimSpace(aws.ToString(pl.AddressFamily)),
				}
			}
			next, ok := nextPageToken(token, out.NextToken)
			if !ok {
				if repeatedToken(token, out.NextToken) {
					recordErr("ec2", "ec2:DescribeManagedPrefixLists", fmt.Errorf("repeated pagination token %q", aws.ToString(out.NextToken)))
				}
				break
			}
			token = next
		}
	}

	for _, plID := range plIDs {
		var cidrs []string
		var token *string
		entriesOK := true
		for {
			out, err := client.GetManagedPrefixListEntries(ctx, &ec2.GetManagedPrefixListEntriesInput{
				PrefixListId: aws.String(plID),
				NextToken:    token,
			})
			if err != nil {
				recordErr("ec2", "ec2:GetManagedPrefixListEntries", err)
				if isAccessDenied(err) {
					return
				}
				entriesOK = false
				break
			}
			if out == nil {
				break
			}
			for _, entry := range out.Entries {
				raw := strings.TrimSpace(aws.ToString(entry.Cidr))
				if raw == "" {
					continue
				}
				if norm, err := model.NormalizeCIDR(raw); err == nil {
					raw = norm
				}
				cidrs = append(cidrs, raw)
			}
			next, ok := nextPageToken(token, out.NextToken)
			if !ok {
				if repeatedToken(token, out.NextToken) {
					recordErr("ec2", "ec2:GetManagedPrefixListEntries", fmt.Errorf("repeated pagination token %q", aws.ToString(out.NextToken)))
					entriesOK = false
				}
				break
			}
			token = next
		}
		if !entriesOK {
			continue
		}
		meta := metaByID[plID]
		snap.ManagedPrefixLists[plID] = &model.ManagedPrefixList{
			LogicalKey:    plID,
			CloudID:       plID,
			Name:          meta.name,
			AddressFamily: meta.addressFamily,
			CIDRs:         dedupeSortStrings(cidrs),
			OriginLayer:   model.LayerLive,
		}
	}
}

func collectELBv2(ctx context.Context, client ELBv2Client, scoped bool, vpcFilterSet map[string]struct{}, snap *model.LayerSnapshot, recordErr func(string, string, error)) {
	var lbMarker *string
	for {
		out, err := client.DescribeLoadBalancers(ctx, &elasticloadbalancingv2.DescribeLoadBalancersInput{
			Marker: lbMarker,
		})
		if err != nil {
			recordErr("elasticloadbalancing", "elasticloadbalancing:DescribeLoadBalancers", err)
			break
		}
		if out == nil {
			break
		}
		for _, lb := range out.LoadBalancers {
			arn := strings.TrimSpace(aws.ToString(lb.LoadBalancerArn))
			if arn == "" {
				continue
			}
			lbType := strings.ToLower(strings.TrimSpace(string(lb.Type)))
			if lbType != "application" && lbType != "network" {
				continue
			}
			vpcID := strings.TrimSpace(aws.ToString(lb.VpcId))
			if scoped {
				if _, ok := vpcFilterSet[vpcID]; !ok {
					continue
				}
			}
			var subnetKeys []string
			for _, az := range lb.AvailabilityZones {
				if sid := strings.TrimSpace(aws.ToString(az.SubnetId)); sid != "" {
					subnetKeys = append(subnetKeys, sid)
				}
			}
			snap.LoadBalancers[arn] = &model.LoadBalancer{
				LogicalKey:        arn,
				CloudID:           arn,
				Name:              strings.TrimSpace(aws.ToString(lb.LoadBalancerName)),
				Type:              lbType,
				Scheme:            strings.ToLower(strings.TrimSpace(string(lb.Scheme))),
				VPCKey:            vpcID,
				SubnetKeys:        dedupeSortStrings(subnetKeys),
				SecurityGroupKeys: dedupeSortStrings(lb.SecurityGroups),
				DNSName:           strings.TrimSpace(aws.ToString(lb.DNSName)),
				OriginLayer:       model.LayerLive,
			}
		}
		next, ok := nextPageToken(lbMarker, out.NextMarker)
		if !ok {
			if repeatedToken(lbMarker, out.NextMarker) {
				recordErr("elasticloadbalancing", "elasticloadbalancing:DescribeLoadBalancers", fmt.Errorf("repeated pagination marker %q", aws.ToString(out.NextMarker)))
			}
			break
		}
		lbMarker = next
	}

	listenersDenied := false
	rulesDenied := false
	for _, lbARN := range slices.Sorted(maps.Keys(snap.LoadBalancers)) {
		if listenersDenied {
			break
		}
		lb := snap.LoadBalancers[lbARN]
		var lMarker *string
		for {
			out, err := client.DescribeListeners(ctx, &elasticloadbalancingv2.DescribeListenersInput{
				LoadBalancerArn: aws.String(lbARN),
				Marker:          lMarker,
			})
			if err != nil {
				recordErr("elasticloadbalancing", "elasticloadbalancing:DescribeListeners", err)
				if isAccessDenied(err) {
					listenersDenied = true
				}
				break
			}
			if out == nil {
				break
			}
			for _, l := range out.Listeners {
				lARN := strings.TrimSpace(aws.ToString(l.ListenerArn))
				if lARN == "" {
					continue
				}
				defaultTGs := extractForwardTargetGroups(l.DefaultActions)
				var ruleTGs []string
				if !rulesDenied {
					var rMarker *string
					for {
						rOut, rErr := client.DescribeRules(ctx, &elasticloadbalancingv2.DescribeRulesInput{
							ListenerArn: aws.String(lARN),
							Marker:      rMarker,
						})
						if rErr != nil {
							recordErr("elasticloadbalancing", "elasticloadbalancing:DescribeRules", rErr)
							if isAccessDenied(rErr) {
								rulesDenied = true
							}
							break
						}
						if rOut == nil {
							break
						}
						for _, rule := range rOut.Rules {
							tgs := extractForwardTargetGroups(rule.Actions)
							if aws.ToBool(rule.IsDefault) {
								defaultTGs = append(defaultTGs, tgs...)
							} else {
								ruleTGs = append(ruleTGs, tgs...)
							}
						}
						nextR, okR := nextPageToken(rMarker, rOut.NextMarker)
						if !okR {
							if repeatedToken(rMarker, rOut.NextMarker) {
								recordErr("elasticloadbalancing", "elasticloadbalancing:DescribeRules", fmt.Errorf("repeated pagination marker %q", aws.ToString(rOut.NextMarker)))
							}
							break
						}
						rMarker = nextR
					}
				}
				lb.Listeners = append(lb.Listeners, model.LBListener{
					LogicalKey:             lARN,
					CloudID:                lARN,
					Port:                   int(aws.ToInt32(l.Port)),
					Protocol:               strings.ToUpper(strings.TrimSpace(string(l.Protocol))),
					DefaultTargetGroupKeys: dedupeSortStrings(defaultTGs),
					RuleTargetGroupKeys:    dedupeSortStrings(ruleTGs),
				})
			}
			nextL, okL := nextPageToken(lMarker, out.NextMarker)
			if !okL {
				if repeatedToken(lMarker, out.NextMarker) {
					recordErr("elasticloadbalancing", "elasticloadbalancing:DescribeListeners", fmt.Errorf("repeated pagination marker %q", aws.ToString(out.NextMarker)))
				}
				break
			}
			lMarker = nextL
		}
		slices.SortFunc(lb.Listeners, func(a, b model.LBListener) int {
			if c := cmp.Compare(a.Port, b.Port); c != 0 {
				return c
			}
			if c := cmp.Compare(a.Protocol, b.Protocol); c != 0 {
				return c
			}
			return cmp.Compare(a.CloudID, b.CloudID)
		})
	}

	var tgMarker *string
	for {
		out, err := client.DescribeTargetGroups(ctx, &elasticloadbalancingv2.DescribeTargetGroupsInput{
			Marker: tgMarker,
		})
		if err != nil {
			recordErr("elasticloadbalancing", "elasticloadbalancing:DescribeTargetGroups", err)
			return
		}
		if out == nil {
			break
		}
		for _, tg := range out.TargetGroups {
			arn := strings.TrimSpace(aws.ToString(tg.TargetGroupArn))
			if arn == "" {
				continue
			}
			vpcID := strings.TrimSpace(aws.ToString(tg.VpcId))
			if scoped {
				if _, ok := vpcFilterSet[vpcID]; !ok {
					continue
				}
			}
			snap.TargetGroups[arn] = &model.TargetGroup{
				LogicalKey:  arn,
				CloudID:     arn,
				Name:        strings.TrimSpace(aws.ToString(tg.TargetGroupName)),
				VPCKey:      vpcID,
				Port:        int(aws.ToInt32(tg.Port)),
				Protocol:    strings.ToUpper(strings.TrimSpace(string(tg.Protocol))),
				TargetType:  strings.ToLower(strings.TrimSpace(string(tg.TargetType))),
				OriginLayer: model.LayerLive,
			}
		}
		next, ok := nextPageToken(tgMarker, out.NextMarker)
		if !ok {
			if repeatedToken(tgMarker, out.NextMarker) {
				recordErr("elasticloadbalancing", "elasticloadbalancing:DescribeTargetGroups", fmt.Errorf("repeated pagination marker %q", aws.ToString(out.NextMarker)))
			}
			break
		}
		tgMarker = next
	}

	for _, tgARN := range slices.Sorted(maps.Keys(snap.TargetGroups)) {
		out, err := client.DescribeTargetHealth(ctx, &elasticloadbalancingv2.DescribeTargetHealthInput{
			TargetGroupArn: aws.String(tgARN),
		})
		if err != nil {
			recordErr("elasticloadbalancing", "elasticloadbalancing:DescribeTargetHealth", err)
			if isAccessDenied(err) {
				return
			}
			continue
		}
		if out == nil {
			continue
		}
		tg := snap.TargetGroups[tgARN]
		seen := make(map[model.LBTarget]struct{}, len(out.TargetHealthDescriptions))
		targets := make([]model.LBTarget, 0, len(out.TargetHealthDescriptions))
		for _, desc := range out.TargetHealthDescriptions {
			if desc.Target == nil {
				continue
			}
			id := strings.TrimSpace(aws.ToString(desc.Target.Id))
			if id == "" {
				continue
			}
			target := model.LBTarget{
				ID:   id,
				Port: int(aws.ToInt32(desc.Target.Port)),
			}
			if _, ok := seen[target]; ok {
				continue
			}
			seen[target] = struct{}{}
			targets = append(targets, target)
		}
		slices.SortFunc(targets, func(a, b model.LBTarget) int {
			if c := cmp.Compare(a.ID, b.ID); c != 0 {
				return c
			}
			return cmp.Compare(a.Port, b.Port)
		})
		tg.Targets = targets
	}
}

func extractForwardTargetGroups(actions []elbv2types.Action) []string {
	var out []string
	for _, action := range actions {
		if !strings.EqualFold(strings.TrimSpace(string(action.Type)), string(elbv2types.ActionTypeEnumForward)) {
			continue
		}
		if tgARN := strings.TrimSpace(aws.ToString(action.TargetGroupArn)); tgARN != "" {
			out = append(out, tgARN)
		}
		if action.ForwardConfig != nil {
			for _, tuple := range action.ForwardConfig.TargetGroups {
				if tgARN := strings.TrimSpace(aws.ToString(tuple.TargetGroupArn)); tgARN != "" {
					out = append(out, tgARN)
				}
			}
		}
	}
	return out
}

func collectECS(ctx context.Context, client ECSClient, scoped bool, vpcFilterSet map[string]struct{}, rawENIs map[string]rawENI, snap *model.LayerSnapshot, recordErr func(string, string, error)) {
	var rawClusterARNs []string
	var cToken *string
	for {
		out, err := client.ListClusters(ctx, &ecs.ListClustersInput{
			NextToken: cToken,
		})
		if err != nil {
			recordErr("ecs", "ecs:ListClusters", err)
			return
		}
		if out == nil {
			break
		}
		rawClusterARNs = append(rawClusterARNs, out.ClusterArns...)
		next, ok := nextPageToken(cToken, out.NextToken)
		if !ok {
			if repeatedToken(cToken, out.NextToken) {
				recordErr("ecs", "ecs:ListClusters", fmt.Errorf("repeated pagination token %q", aws.ToString(out.NextToken)))
			}
			break
		}
		cToken = next
	}
	clusterARNs := dedupeSortStrings(rawClusterARNs)
	if len(clusterARNs) == 0 {
		return
	}

	describeServicesDenied := false
	listTasksDenied := false
	describeTasksDenied := false

	for _, clusterARN := range clusterARNs {
		var rawServiceARNs []string
		var sToken *string
		for {
			out, err := client.ListServices(ctx, &ecs.ListServicesInput{
				Cluster:   aws.String(clusterARN),
				NextToken: sToken,
			})
			if err != nil {
				recordErr("ecs", "ecs:ListServices", err)
				if isAccessDenied(err) {
					return
				}
				break
			}
			if out == nil {
				break
			}
			rawServiceARNs = append(rawServiceARNs, out.ServiceArns...)
			next, ok := nextPageToken(sToken, out.NextToken)
			if !ok {
				if repeatedToken(sToken, out.NextToken) {
					recordErr("ecs", "ecs:ListServices", fmt.Errorf("repeated pagination token %q", aws.ToString(out.NextToken)))
				}
				break
			}
			sToken = next
		}
		serviceARNs := dedupeSortStrings(rawServiceARNs)
		if len(serviceARNs) == 0 || describeServicesDenied {
			continue
		}

		var described []ecstypes.Service
		for i := 0; i < len(serviceARNs); i += maxECSDescribeServices {
			end := min(i+maxECSDescribeServices, len(serviceARNs))
			out, err := client.DescribeServices(ctx, &ecs.DescribeServicesInput{
				Cluster:  aws.String(clusterARN),
				Services: serviceARNs[i:end],
			})
			if err != nil {
				recordErr("ecs", "ecs:DescribeServices", err)
				if isAccessDenied(err) {
					describeServicesDenied = true
					break
				}
				continue
			}
			if out == nil {
				continue
			}
			described = append(described, out.Services...)
		}
		slices.SortFunc(described, func(a, b ecstypes.Service) int {
			ka := firstNonEmpty(aws.ToString(a.ServiceArn), aws.ToString(a.ServiceName))
			kb := firstNonEmpty(aws.ToString(b.ServiceArn), aws.ToString(b.ServiceName))
			return cmp.Compare(ka, kb)
		})

		for _, svc := range described {
			if strings.EqualFold(strings.TrimSpace(aws.ToString(svc.Status)), "INACTIVE") {
				continue
			}
			hasAwsvpc := svc.NetworkConfiguration != nil && svc.NetworkConfiguration.AwsvpcConfiguration != nil
			hasLBs := len(svc.LoadBalancers) > 0
			if !hasAwsvpc && !hasLBs {
				continue
			}

			svcARN := strings.TrimSpace(aws.ToString(svc.ServiceArn))
			svcName := strings.TrimSpace(aws.ToString(svc.ServiceName))
			key := firstNonEmpty(svcARN, svcName)
			if key == "" {
				continue
			}

			var subnetKeys, sgKeys []string
			var associatePublicIP *bool
			if hasAwsvpc {
				cfg := svc.NetworkConfiguration.AwsvpcConfiguration
				subnetKeys = dedupeSortStrings(cfg.Subnets)
				sgKeys = dedupeSortStrings(cfg.SecurityGroups)
				switch strings.ToUpper(strings.TrimSpace(string(cfg.AssignPublicIp))) {
				case string(ecstypes.AssignPublicIpEnabled):
					v := true
					associatePublicIP = &v
				case string(ecstypes.AssignPublicIpDisabled):
					v := false
					associatePublicIP = &v
				}
			}

			var tgKeys []string
			var containerPorts []int
			for _, lb := range svc.LoadBalancers {
				if tgARN := strings.TrimSpace(aws.ToString(lb.TargetGroupArn)); tgARN != "" {
					tgKeys = append(tgKeys, tgARN)
				}
				if p := int(aws.ToInt32(lb.ContainerPort)); p > 0 {
					containerPorts = append(containerPorts, p)
				}
			}
			tgKeys = dedupeSortStrings(tgKeys)
			containerPorts = dedupeSortInts(containerPorts)

			vpcID := resolveECSVPCID(subnetKeys, tgKeys, snap)
			if scoped {
				if vpcID != "" {
					if _, ok := vpcFilterSet[vpcID]; !ok {
						continue
					}
				} else if hasAwsvpc && len(snap.Subnets) > 0 {
					// All scoped VPC subnets are known in snap.Subnets and none matched this service.
					continue
				}
			}

			var resolvedENIs []model.ENI
			var ipv6s []string
			publicIP := ""
			svcQueryName := firstNonEmpty(svcName, ecsShortName(svcARN))
			if !listTasksDenied && svcQueryName != "" {
				taskENIs := collectECSTaskENIs(ctx, client, clusterARN, svcQueryName, &listTasksDenied, &describeTasksDenied, recordErr)
				for _, eniID := range taskENIs {
					re, ok := rawENIs[eniID]
					if !ok {
						continue
					}
					resolvedENIs = append(resolvedENIs, re.eni)
					if vpcID == "" && re.vpcID != "" {
						vpcID = re.vpcID
					}
					if re.eni.SubnetID != "" {
						subnetKeys = append(subnetKeys, re.eni.SubnetID)
					}
					if len(re.eni.SecurityGroupIDs) > 0 {
						sgKeys = append(sgKeys, re.eni.SecurityGroupIDs...)
					}
					if len(re.eni.IPv6Addresses) > 0 {
						ipv6s = append(ipv6s, re.eni.IPv6Addresses...)
					}
					if publicIP == "" && re.eni.PublicIP != "" {
						publicIP = re.eni.PublicIP
					}
				}
			}

			if scoped {
				if vpcID != "" {
					if _, ok := vpcFilterSet[vpcID]; !ok {
						continue
					}
				} else if len(resolvedENIs) == 0 {
					continue
				}
			}

			confidence := "none"
			if len(resolvedENIs) > 0 {
				confidence = "exact"
			}

			var pubReasons []string
			if publicIP != "" {
				pubReasons = append(pubReasons, "public_ip")
			}
			if associatePublicIP != nil && *associatePublicIP {
				pubReasons = append(pubReasons, "associate_public_ip_address")
			}
			hasPublicV6 := hasPublicIP(ipv6s)
			for _, eni := range resolvedENIs {
				if eni.PublicIP != "" {
					pubReasons = append(pubReasons, "eni_public_ip")
				}
				if hasPublicIP(eni.IPv6Addresses) {
					hasPublicV6 = true
				}
			}
			if hasPublicV6 {
				pubReasons = append(pubReasons, "ipv6_address")
			}
			pubReasons = dedupeSortStrings(pubReasons)

			clusterName := ecsShortName(firstNonEmpty(aws.ToString(svc.ClusterArn), clusterARN))
			snap.Workloads[key] = &model.Workload{
				LogicalKey:         key,
				CloudID:            key,
				Kind:               "ecs",
				VPCKey:             vpcID,
				SubnetKeys:         dedupeSortStrings(subnetKeys),
				AttachedSGKeys:     dedupeSortStrings(sgKeys),
				ResolvedENIs:       resolvedENIs,
				ENIMatchConfidence: confidence,
				AssociatePublicIP:  associatePublicIP,
				PublicIP:           publicIP,
				IPv6Addresses:      dedupeSortStrings(ipv6s),
				ClusterName:        clusterName,
				TargetGroupKeys:    tgKeys,
				ContainerPorts:     containerPorts,
				PublicAddressing: model.PublicAddressing{
					HasPublic: len(pubReasons) > 0,
					Reasons:   pubReasons,
				},
				OriginLayer: model.LayerLive,
			}
		}
	}
}

func resolveECSVPCID(subnetKeys, tgKeys []string, snap *model.LayerSnapshot) string {
	for _, sid := range subnetKeys {
		if sub, ok := snap.Subnets[sid]; ok && sub != nil && strings.TrimSpace(sub.VPCKey) != "" {
			return strings.TrimSpace(sub.VPCKey)
		}
	}
	for _, tgARN := range tgKeys {
		if tg, ok := snap.TargetGroups[tgARN]; ok && tg != nil && strings.TrimSpace(tg.VPCKey) != "" {
			return strings.TrimSpace(tg.VPCKey)
		}
	}
	return ""
}

func collectECSTaskENIs(ctx context.Context, client ECSClient, clusterARN, serviceName string, listDenied, describeDenied *bool, recordErr func(string, string, error)) []string {
	var rawTaskARNs []string
	var tToken *string
	for {
		out, err := client.ListTasks(ctx, &ecs.ListTasksInput{
			Cluster:       aws.String(clusterARN),
			ServiceName:   aws.String(serviceName),
			DesiredStatus: ecstypes.DesiredStatusRunning,
			NextToken:     tToken,
		})
		if err != nil {
			recordErr("ecs", "ecs:ListTasks", err)
			if isAccessDenied(err) {
				*listDenied = true
			}
			return nil
		}
		if out == nil {
			break
		}
		rawTaskARNs = append(rawTaskARNs, out.TaskArns...)
		next, ok := nextPageToken(tToken, out.NextToken)
		if !ok {
			if repeatedToken(tToken, out.NextToken) {
				recordErr("ecs", "ecs:ListTasks", fmt.Errorf("repeated pagination token %q", aws.ToString(out.NextToken)))
			}
			break
		}
		tToken = next
	}
	taskARNs := dedupeSortStrings(rawTaskARNs)
	if len(taskARNs) == 0 || *describeDenied {
		return nil
	}

	var eniIDs []string
	for i := 0; i < len(taskARNs); i += maxECSDescribeTasks {
		end := min(i+maxECSDescribeTasks, len(taskARNs))
		out, err := client.DescribeTasks(ctx, &ecs.DescribeTasksInput{
			Cluster: aws.String(clusterARN),
			Tasks:   taskARNs[i:end],
		})
		if err != nil {
			recordErr("ecs", "ecs:DescribeTasks", err)
			if isAccessDenied(err) {
				*describeDenied = true
				break
			}
			continue
		}
		if out == nil {
			continue
		}
		for _, task := range out.Tasks {
			for _, att := range task.Attachments {
				if !strings.EqualFold(strings.TrimSpace(aws.ToString(att.Type)), "ElasticNetworkInterface") {
					continue
				}
				for _, kv := range att.Details {
					if strings.EqualFold(strings.TrimSpace(aws.ToString(kv.Name)), "networkInterfaceId") {
						if eniID := strings.TrimSpace(aws.ToString(kv.Value)); eniID != "" {
							eniIDs = append(eniIDs, eniID)
						}
					}
				}
			}
		}
	}
	return dedupeSortStrings(eniIDs)
}

func ecsShortName(arnOrName string) string {
	trimmed := strings.TrimSpace(arnOrName)
	if idx := strings.LastIndex(trimmed, "/"); idx >= 0 && idx+1 < len(trimmed) {
		return trimmed[idx+1:]
	}
	return trimmed
}

func collectEKS(ctx context.Context, client EKSClient, scoped bool, vpcFilterSet map[string]struct{}, snap *model.LayerSnapshot, recordErr func(string, string, error)) {
	var rawNames []string
	var token *string
	for {
		out, err := client.ListClusters(ctx, &eks.ListClustersInput{
			NextToken: token,
		})
		if err != nil {
			recordErr("eks", "eks:ListClusters", err)
			return
		}
		if out == nil {
			break
		}
		rawNames = append(rawNames, out.Clusters...)
		next, ok := nextPageToken(token, out.NextToken)
		if !ok {
			if repeatedToken(token, out.NextToken) {
				recordErr("eks", "eks:ListClusters", fmt.Errorf("repeated pagination token %q", aws.ToString(out.NextToken)))
			}
			break
		}
		token = next
	}
	clusterNames := dedupeSortStrings(rawNames)
	for _, name := range clusterNames {
		out, err := client.DescribeCluster(ctx, &eks.DescribeClusterInput{
			Name: aws.String(name),
		})
		if err != nil {
			recordErr("eks", "eks:DescribeCluster", err)
			if isAccessDenied(err) {
				return
			}
			continue
		}
		if out == nil || out.Cluster == nil {
			continue
		}
		cluster := out.Cluster
		clusterName := firstNonEmpty(aws.ToString(cluster.Name), name)
		if clusterName == "" {
			continue
		}

		var vpcID string
		var subnetKeys, sgKeys, publicCIDRs []string
		var endpointPublic bool
		if vpcCfg := cluster.ResourcesVpcConfig; vpcCfg != nil {
			vpcID = strings.TrimSpace(aws.ToString(vpcCfg.VpcId))
			subnetKeys = dedupeSortStrings(vpcCfg.SubnetIds)
			sgKeys = append(sgKeys, vpcCfg.SecurityGroupIds...)
			if csg := strings.TrimSpace(aws.ToString(vpcCfg.ClusterSecurityGroupId)); csg != "" {
				sgKeys = append(sgKeys, csg)
			}
			sgKeys = dedupeSortStrings(sgKeys)
			endpointPublic = vpcCfg.EndpointPublicAccess
			for _, raw := range vpcCfg.PublicAccessCidrs {
				trimmed := strings.TrimSpace(raw)
				if trimmed == "" {
					continue
				}
				if norm, err := model.NormalizeCIDR(trimmed); err == nil {
					trimmed = norm
				}
				publicCIDRs = append(publicCIDRs, trimmed)
			}
			publicCIDRs = dedupeSortStrings(publicCIDRs)
		}

		if scoped {
			if _, ok := vpcFilterSet[vpcID]; !ok {
				continue
			}
		}

		var pubAddr model.PublicAddressing
		if endpointPublic {
			pubAddr = model.PublicAddressing{
				HasPublic: true,
				Reasons:   []string{"eks_public_endpoint"},
			}
		}

		logicalKey := "eks:" + clusterName
		snap.Workloads[logicalKey] = &model.Workload{
			LogicalKey:           logicalKey,
			CloudID:              clusterName,
			Kind:                 "eks",
			VPCKey:               vpcID,
			SubnetKeys:           subnetKeys,
			AttachedSGKeys:       sgKeys,
			ENIMatchConfidence:   "none",
			Port:                 6443,
			Endpoint:             strings.TrimSpace(aws.ToString(cluster.Endpoint)),
			ClusterName:          clusterName,
			EndpointPublicAccess: endpointPublic,
			PublicAccessCIDRs:    publicCIDRs,
			PublicAddressing:     pubAddr,
			OriginLayer:          model.LayerLive,
		}
	}
}

func dedupeSortInts(values []int) []int {
	if len(values) == 0 {
		return nil
	}
	seen := make(map[int]struct{}, len(values))
	out := make([]int, 0, len(values))
	for _, v := range values {
		if _, ok := seen[v]; ok {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	if len(out) == 0 {
		return nil
	}
	slices.Sort(out)
	return out
}

func ec2Filter(name string, values []string) []ec2types.Filter {
	if len(values) == 0 {
		return nil
	}
	return []ec2types.Filter{{
		Name:   aws.String(name),
		Values: values,
	}}
}

func nextPageToken(prev, next *string) (*string, bool) {
	trimmed := strings.TrimSpace(aws.ToString(next))
	if trimmed == "" || trimmed == strings.TrimSpace(aws.ToString(prev)) {
		return nil, false
	}
	return aws.String(trimmed), true
}

func repeatedToken(prev, next *string) bool {
	trimmed := strings.TrimSpace(aws.ToString(next))
	return trimmed != "" && trimmed == strings.TrimSpace(aws.ToString(prev))
}

func dedupeSortStrings(values []string) []string {
	if len(values) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(values))
	out := make([]string, 0, len(values))
	for _, raw := range values {
		v := strings.TrimSpace(raw)
		if v == "" {
			continue
		}
		if _, ok := seen[v]; ok {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	if len(out) == 0 {
		return nil
	}
	slices.Sort(out)
	return out
}

func makeSet(values []string) map[string]struct{} {
	out := make(map[string]struct{}, len(values))
	for _, raw := range values {
		if v := strings.TrimSpace(raw); v != "" {
			out[v] = struct{}{}
		}
	}
	return out
}

func firstNonEmpty(values ...string) string {
	for _, raw := range values {
		if v := strings.TrimSpace(raw); v != "" {
			return v
		}
	}
	return ""
}

func hasPublicIP(addrs []string) bool {
	for _, addr := range addrs {
		if model.IsPublicIP(addr) {
			return true
		}
	}
	return false
}
