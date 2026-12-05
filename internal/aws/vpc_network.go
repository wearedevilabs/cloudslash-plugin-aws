// SPDX-License-Identifier: MIT
// Copyright 2024-2026 CloudSlash Contributors

package aws

import (
	"context"
	"fmt"

	pb "github.com/DrSkyle/cloudslash-plugin-sdk/shared/proto"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/ec2/types"
)

// VPCNetworkScanner collects core VPC topology: VPCs, Subnets, Security Groups,
// Internet Gateways, Route Tables, Network ACLs, and Transit Gateways.
type VPCNetworkScanner struct {
	Client *ec2.Client
	Graph  *Collector
	Region string
}

func NewVPCNetworkScanner(cfg aws.Config, g *Collector) *VPCNetworkScanner {
	return &VPCNetworkScanner{
		Client: ec2.NewFromConfig(cfg),
		Graph:  g,
		Region: cfg.Region,
	}
}

func (s *VPCNetworkScanner) ScanVPCs(ctx context.Context) error {
	acct := s.Graph.AccountID()
	p := ec2.NewDescribeVpcsPaginator(s.Client, &ec2.DescribeVpcsInput{})
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return fmt.Errorf("describe vpcs: %w", err)
		}
		for _, v := range page.Vpcs {
			id := aws.ToString(v.VpcId)
			if id == "" {
				continue
			}
			tags := parseTags(v.Tags)
			vpcCRN := toCRN(s.Region, acct, "ec2", "vpc", id)
			s.Graph.AddNode(vpcCRN, map[string]interface{}{
				"name":      nonEmpty(tags["Name"], id),
				"CidrBlock": aws.ToString(v.CidrBlock),
				"State":     string(v.State),
				"IsDefault": aws.ToBool(v.IsDefault),
				"Tags":      tags,
				"Traits":    []string{"trait:network"},
			})
		}
	}
	return nil
}

func (s *VPCNetworkScanner) ScanSubnets(ctx context.Context) error {
	acct := s.Graph.AccountID()
	p := ec2.NewDescribeSubnetsPaginator(s.Client, &ec2.DescribeSubnetsInput{})
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return fmt.Errorf("describe subnets: %w", err)
		}
		for _, sn := range page.Subnets {
			id := aws.ToString(sn.SubnetId)
			if id == "" {
				continue
			}
			tags := parseTags(sn.Tags)
			snCRN := toCRN(s.Region, acct, "ec2", "subnet", id)
			s.Graph.AddNode(snCRN, map[string]interface{}{
				"name":                nonEmpty(tags["Name"], id),
				"CidrBlock":           aws.ToString(sn.CidrBlock),
				"AvailabilityZone":    aws.ToString(sn.AvailabilityZone),
				"AvailableIpCount":    aws.ToInt32(sn.AvailableIpAddressCount),
				"MapPublicIpOnLaunch": aws.ToBool(sn.MapPublicIpOnLaunch),
				"State":               string(sn.State),
				"Tags":                tags,
				"Traits":              []string{"trait:network"},
			})
			if vpcID := aws.ToString(sn.VpcId); vpcID != "" {
				s.Graph.AddTypedEdge(toCRN(s.Region, acct, "ec2", "vpc", vpcID), snCRN, EdgeTypeContains, 100)
			}
		}
	}
	return nil
}

func (s *VPCNetworkScanner) ScanSecurityGroups(ctx context.Context) error {
	acct := s.Graph.AccountID()
	p := ec2.NewDescribeSecurityGroupsPaginator(s.Client, &ec2.DescribeSecurityGroupsInput{})
	sensitivePorts := map[int32]string{
		22: "SSH", 3389: "RDP", 5432: "PostgreSQL", 3306: "MySQL",
		6379: "Redis", 27017: "MongoDB", 9200: "OpenSearch/ES",
	}

	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return fmt.Errorf("describe security groups: %w", err)
		}
		for _, sg := range page.SecurityGroups {
			id := aws.ToString(sg.GroupId)
			if id == "" {
				continue
			}
			tags := parseTags(sg.Tags)
			var exposedPorts []string
			for _, perm := range sg.IpPermissions {
				if !isWorldOpen(perm) {
					continue
				}
				from := aws.ToInt32(perm.FromPort)
				to := aws.ToInt32(perm.ToPort)
				proto := aws.ToString(perm.IpProtocol)
				if proto == "-1" {
					exposedPorts = append(exposedPorts, "ALL")
					continue
				}
				for port, label := range sensitivePorts {
					if from <= port && port <= to {
						exposedPorts = append(exposedPorts, fmt.Sprintf("%s(%d)", label, port))
					}
				}
			}

			sgCRN := toCRN(s.Region, acct, "ec2", "security-group", id)
			props := map[string]interface{}{
				"name":          nonEmpty(aws.ToString(sg.GroupName), id),
				"Description":   aws.ToString(sg.Description),
				"IngressRules":  len(sg.IpPermissions),
				"EgressRules":   len(sg.IpPermissionsEgress),
				"ExposedPorts":  exposedPorts,
				"PublicExposed": len(exposedPorts) > 0,
				"Tags":          tags,
				"Traits":        []string{"trait:network", "trait:security"},
			}
			s.Graph.AddNode(sgCRN, props)
			if vpcID := aws.ToString(sg.VpcId); vpcID != "" {
				s.Graph.AddTypedEdge(toCRN(s.Region, acct, "ec2", "vpc", vpcID), sgCRN, EdgeTypeContains, 100)
			}
			if len(exposedPorts) > 0 {
				s.Graph.AddFinding(&pb.Finding{
					Crn:             sgCRN,
					IsWaste:         false,
					RiskScore:       90,
					Reason:          fmt.Sprintf("Security group %s exposes sensitive ports to 0.0.0.0/0: %v", aws.ToString(sg.GroupName), exposedPorts),
					SuggestedAction: "review",
				})
			}
		}
	}
	return nil
}

func isWorldOpen(perm types.IpPermission) bool {
	for _, r := range perm.IpRanges {
		if aws.ToString(r.CidrIp) == "0.0.0.0/0" {
			return true
		}
	}
	for _, r := range perm.Ipv6Ranges {
		if aws.ToString(r.CidrIpv6) == "::/0" {
			return true
		}
	}
	return false
}

func (s *VPCNetworkScanner) ScanInternetGateways(ctx context.Context) error {
	acct := s.Graph.AccountID()
	p := ec2.NewDescribeInternetGatewaysPaginator(s.Client, &ec2.DescribeInternetGatewaysInput{})
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return fmt.Errorf("describe internet gateways: %w", err)
		}
		for _, igw := range page.InternetGateways {
			id := aws.ToString(igw.InternetGatewayId)
			if id == "" {
				continue
			}
			tags := parseTags(igw.Tags)
			igwCRN := toCRN(s.Region, acct, "ec2", "internet-gateway", id)
			s.Graph.AddNode(igwCRN, map[string]interface{}{
				"name":        nonEmpty(tags["Name"], id),
				"Attachments": len(igw.Attachments),
				"Tags":        tags,
				"Traits":      []string{"trait:network", "trait:internet-gateway"},
			})
			for _, att := range igw.Attachments {
				if vpcID := aws.ToString(att.VpcId); vpcID != "" {
					s.Graph.AddTypedEdge(igwCRN, toCRN(s.Region, acct, "ec2", "vpc", vpcID), EdgeTypeAttachedTo, 100)
				}
			}
		}
	}
	return nil
}

func (s *VPCNetworkScanner) ScanRouteTables(ctx context.Context) error {
	acct := s.Graph.AccountID()
	p := ec2.NewDescribeRouteTablesPaginator(s.Client, &ec2.DescribeRouteTablesInput{})
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return fmt.Errorf("describe route tables: %w", err)
		}
		for _, rt := range page.RouteTables {
			id := aws.ToString(rt.RouteTableId)
			if id == "" {
				continue
			}
			tags := parseTags(rt.Tags)
			rtCRN := toCRN(s.Region, acct, "ec2", "route-table", id)
			s.Graph.AddNode(rtCRN, map[string]interface{}{
				"name":         nonEmpty(tags["Name"], id),
				"RouteCount":   len(rt.Routes),
				"Associations": len(rt.Associations),
				"Tags":         tags,
				"Traits":       []string{"trait:network"},
			})
			if vpcID := aws.ToString(rt.VpcId); vpcID != "" {
				s.Graph.AddTypedEdge(toCRN(s.Region, acct, "ec2", "vpc", vpcID), rtCRN, EdgeTypeContains, 100)
			}
			for _, assoc := range rt.Associations {
				if snID := aws.ToString(assoc.SubnetId); snID != "" {
					s.Graph.AddTypedEdge(toCRN(s.Region, acct, "ec2", "subnet", snID), rtCRN, EdgeTypeUses, 100)
				}
			}
		}
	}
	return nil
}

func (s *VPCNetworkScanner) ScanTransitGateways(ctx context.Context) error {
	acct := s.Graph.AccountID()
	p := ec2.NewDescribeTransitGatewaysPaginator(s.Client, &ec2.DescribeTransitGatewaysInput{})
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return fmt.Errorf("describe transit gateways: %w", err)
		}
		for _, tgw := range page.TransitGateways {
			id := aws.ToString(tgw.TransitGatewayId)
			if id == "" {
				continue
			}
			tags := parseTags(tgw.Tags)
			tgwCRN := toCRN(s.Region, acct, "ec2", "transit-gateway", id)
			s.Graph.AddNodeWithCost(tgwCRN, 36.0, map[string]interface{}{
				"name":        nonEmpty(tags["Name"], id),
				"State":       string(tgw.State),
				"Description": aws.ToString(tgw.Description),
				"Tags":        tags,
				"Traits":      []string{"trait:network", "trait:billable"},
			})
		}
	}
	return nil
}

func nonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
