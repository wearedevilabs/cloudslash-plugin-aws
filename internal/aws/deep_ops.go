// SPDX-License-Identifier: MIT
// Copyright 2024-2026 CloudSlash Contributors

package aws

import (
	"context"
	"fmt"
	"strings"

	pb "github.com/DrSkyle/cloudslash-plugin-sdk/shared/proto"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudformation"
	cfntypes "github.com/aws/aws-sdk-go-v2/service/cloudformation/types"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2"
	"github.com/aws/aws-sdk-go-v2/service/guardduty"
	"github.com/aws/aws-sdk-go-v2/service/s3"
)

// DeepOpsScanner maps operational, posture, and infrastructure-as-code resources:
// ELBv2 Target Groups, EC2 Network Interfaces (ENIs), EC2 Launch Templates,
// CloudFormation Stacks, GuardDuty Detectors, and S3 Public Access Block posture.
type DeepOpsScanner struct {
	ELB       *elasticloadbalancingv2.Client
	EC2       *ec2.Client
	CFN       *cloudformation.Client
	GuardDuty *guardduty.Client
	S3        *s3.Client
	Graph     *Collector
	Region    string
}

func NewDeepOpsScanner(cfg aws.Config, g *Collector) *DeepOpsScanner {
	return &DeepOpsScanner{
		ELB:       elasticloadbalancingv2.NewFromConfig(cfg),
		EC2:       ec2.NewFromConfig(cfg),
		CFN:       cloudformation.NewFromConfig(cfg),
		GuardDuty: guardduty.NewFromConfig(cfg),
		S3:        s3.NewFromConfig(cfg),
		Graph:     g,
		Region:    cfg.Region,
	}
}

// ScanTargetGroups maps ALB/NLB Target Groups, wires LoadBalancer -> TargetGroup
// -> EC2 Instance edges, and flags empty/unhealthy target groups.
func (s *DeepOpsScanner) ScanTargetGroups(ctx context.Context) error {
	acct := s.Graph.AccountID()
	p := elasticloadbalancingv2.NewDescribeTargetGroupsPaginator(s.ELB, &elasticloadbalancingv2.DescribeTargetGroupsInput{})
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return fmt.Errorf("describe target groups: %w", err)
		}
		for _, tg := range page.TargetGroups {
			name := aws.ToString(tg.TargetGroupName)
			arn := aws.ToString(tg.TargetGroupArn)
			if name == "" {
				continue
			}
			tgCRN := toCRN(s.Region, acct, "elbv2", "target-group", name)

			registered := 0
			healthy := 0
			if arn != "" {
				if th, err := s.ELB.DescribeTargetHealth(ctx, &elasticloadbalancingv2.DescribeTargetHealthInput{
					TargetGroupArn: tg.TargetGroupArn,
				}); err == nil {
					registered = len(th.TargetHealthDescriptions)
					for _, d := range th.TargetHealthDescriptions {
						if d.TargetHealth != nil && string(d.TargetHealth.State) == "healthy" {
							healthy++
						}
						if d.Target != nil && strings.HasPrefix(aws.ToString(d.Target.Id), "i-") {
							s.Graph.AddTypedEdge(tgCRN, toCRN(s.Region, acct, "ec2", "instance", aws.ToString(d.Target.Id)), EdgeType("ROUTES_TO"), 1)
						}
					}
				}
			}

			props := map[string]interface{}{
				"name":              name,
				"Protocol":          string(tg.Protocol),
				"Port":              aws.ToInt32(tg.Port),
				"TargetType":        string(tg.TargetType),
				"VpcId":             aws.ToString(tg.VpcId),
				"RegisteredTargets": registered,
				"HealthyTargets":    healthy,
				"LoadBalancerCount": len(tg.LoadBalancerArns),
				"Traits":            []string{"trait:network"},
			}
			s.Graph.AddNode(tgCRN, props)

			if vpcID := aws.ToString(tg.VpcId); vpcID != "" {
				s.Graph.AddTypedEdge(tgCRN, toCRN(s.Region, acct, "ec2", "vpc", vpcID), EdgeType("LOCATED_IN"), 1)
			}
			for _, lbARN := range tg.LoadBalancerArns {
				parts := strings.Split(lbARN, "/")
				if len(parts) >= 2 {
					lbName := parts[len(parts)-2]
					s.Graph.AddTypedEdge(toCRN(s.Region, acct, "elbv2", "loadbalancer", lbName), tgCRN, EdgeType("FORWARDS_TO"), 1)
				}
			}

			if len(tg.LoadBalancerArns) == 0 {
				s.Graph.AddFinding(&pb.Finding{
					Crn:             tgCRN,
					IsWaste:         true,
					RiskScore:       45,
					Reason:          fmt.Sprintf("Target group %s is not attached to any load balancer", name),
					SuggestedAction: "delete",
				})
			} else if registered == 0 {
				s.Graph.AddFinding(&pb.Finding{
					Crn:             tgCRN,
					IsWaste:         true,
					RiskScore:       50,
					Reason:          fmt.Sprintf("Target group %s has 0 registered targets", name),
					SuggestedAction: "review",
				})
			}
		}
	}
	return nil
}

// ScanNetworkInterfaces maps ENIs, links them to VPC/Subnet/SG/Instance, and
// flags orphaned (available/unattached) ENIs.
func (s *DeepOpsScanner) ScanNetworkInterfaces(ctx context.Context) error {
	acct := s.Graph.AccountID()
	p := ec2.NewDescribeNetworkInterfacesPaginator(s.EC2, &ec2.DescribeNetworkInterfacesInput{})
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return fmt.Errorf("describe network interfaces: %w", err)
		}
		for _, eni := range page.NetworkInterfaces {
			id := aws.ToString(eni.NetworkInterfaceId)
			if id == "" {
				continue
			}
			eniCRN := toCRN(s.Region, acct, "ec2", "eni", id)
			status := string(eni.Status)
			props := map[string]interface{}{
				"name":          nonEmpty(aws.ToString(eni.Description), id),
				"Status":        status,
				"InterfaceType": string(eni.InterfaceType),
				"PrivateIp":     aws.ToString(eni.PrivateIpAddress),
				"VpcId":         aws.ToString(eni.VpcId),
				"SubnetId":      aws.ToString(eni.SubnetId),
				"Traits":        []string{"trait:network"},
			}
			if eni.Association != nil && eni.Association.PublicIp != nil {
				props["PublicIp"] = aws.ToString(eni.Association.PublicIp)
			}
			s.Graph.AddNode(eniCRN, props)

			if vpcID := aws.ToString(eni.VpcId); vpcID != "" {
				s.Graph.AddTypedEdge(eniCRN, toCRN(s.Region, acct, "ec2", "vpc", vpcID), EdgeType("LOCATED_IN"), 1)
			}
			if subID := aws.ToString(eni.SubnetId); subID != "" {
				s.Graph.AddTypedEdge(eniCRN, toCRN(s.Region, acct, "ec2", "subnet", subID), EdgeType("LOCATED_IN"), 1)
			}
			for _, g := range eni.Groups {
				if sgID := aws.ToString(g.GroupId); sgID != "" {
					s.Graph.AddTypedEdge(eniCRN, toCRN(s.Region, acct, "ec2", "security-group", sgID), EdgeType("PROTECTED_BY"), 1)
				}
			}
			if eni.Attachment != nil && aws.ToString(eni.Attachment.InstanceId) != "" {
				s.Graph.AddTypedEdge(eniCRN, toCRN(s.Region, acct, "ec2", "instance", aws.ToString(eni.Attachment.InstanceId)), EdgeType("ATTACHED_TO"), 1)
			}

			if status == "available" {
				s.Graph.AddFinding(&pb.Finding{
					Crn:             eniCRN,
					IsWaste:         true,
					RiskScore:       45,
					Reason:          fmt.Sprintf("Orphaned unattached ENI (%s) in state=available", id),
					SuggestedAction: "delete",
				})
			}
		}
	}
	return nil
}

// ScanLaunchTemplates maps EC2 Launch Templates.
func (s *DeepOpsScanner) ScanLaunchTemplates(ctx context.Context) error {
	acct := s.Graph.AccountID()
	p := ec2.NewDescribeLaunchTemplatesPaginator(s.EC2, &ec2.DescribeLaunchTemplatesInput{})
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return fmt.Errorf("describe launch templates: %w", err)
		}
		for _, lt := range page.LaunchTemplates {
			id := aws.ToString(lt.LaunchTemplateId)
			if id == "" {
				continue
			}
			ltCRN := toCRN(s.Region, acct, "ec2", "launch-template", id)
			s.Graph.AddNode(ltCRN, map[string]interface{}{
				"name":           nonEmpty(aws.ToString(lt.LaunchTemplateName), id),
				"DefaultVersion": aws.ToInt64(lt.DefaultVersionNumber),
				"LatestVersion":  aws.ToInt64(lt.LatestVersionNumber),
				"Traits":         []string{"trait:compute"},
			})
		}
	}
	return nil
}

// ScanCloudFormationStacks maps active CloudFormation stacks and flags failed/drifted stacks.
func (s *DeepOpsScanner) ScanCloudFormationStacks(ctx context.Context) error {
	acct := s.Graph.AccountID()
	p := cloudformation.NewListStacksPaginator(s.CFN, &cloudformation.ListStacksInput{
		StackStatusFilter: []cfntypes.StackStatus{
			cfntypes.StackStatusCreateComplete,
			cfntypes.StackStatusUpdateComplete,
			cfntypes.StackStatusRollbackComplete,
			cfntypes.StackStatusRollbackFailed,
			cfntypes.StackStatusUpdateRollbackComplete,
			cfntypes.StackStatusUpdateRollbackFailed,
			cfntypes.StackStatusDeleteFailed,
			cfntypes.StackStatusCreateFailed,
		},
	})
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return fmt.Errorf("list cloudformation stacks: %w", err)
		}
		for _, st := range page.StackSummaries {
			name := aws.ToString(st.StackName)
			if name == "" {
				continue
			}
			stCRN := toCRN(s.Region, acct, "cloudformation", "stack", name)
			status := string(st.StackStatus)
			drift := ""
			if st.DriftInformation != nil {
				drift = string(st.DriftInformation.StackDriftStatus)
			}
			s.Graph.AddNode(stCRN, map[string]interface{}{
				"name":        name,
				"Status":      status,
				"DriftStatus": drift,
				"Traits":      []string{"trait:iac"},
			})

			if strings.Contains(status, "FAILED") || strings.Contains(status, "ROLLBACK") {
				s.Graph.AddFinding(&pb.Finding{
					Crn:             stCRN,
					IsWaste:         false,
					RiskScore:       65,
					Reason:          fmt.Sprintf("CloudFormation stack %s is in unhealthy state %s", name, status),
					SuggestedAction: "review",
				})
			} else if drift == "DRIFTED" {
				s.Graph.AddFinding(&pb.Finding{
					Crn:             stCRN,
					IsWaste:         false,
					RiskScore:       55,
					Reason:          fmt.Sprintf("CloudFormation stack %s has drifted from its template", name),
					SuggestedAction: "review",
				})
			}
		}
	}
	return nil
}

// ScanGuardDuty maps regional GuardDuty detectors and flags disabled detectors.
func (s *DeepOpsScanner) ScanGuardDuty(ctx context.Context) error {
	acct := s.Graph.AccountID()
	out, err := s.GuardDuty.ListDetectors(ctx, &guardduty.ListDetectorsInput{})
	if err != nil {
		return fmt.Errorf("list guardduty detectors: %w", err)
	}
	for _, detID := range out.DetectorIds {
		detCRN := toCRN(s.Region, acct, "guardduty", "detector", detID)
		status := "UNKNOWN"
		if det, err := s.GuardDuty.GetDetector(ctx, &guardduty.GetDetectorInput{DetectorId: aws.String(detID)}); err == nil {
			status = string(det.Status)
		}
		s.Graph.AddNode(detCRN, map[string]interface{}{
			"name":   "guardduty-" + s.Region,
			"Status": status,
			"Traits": []string{"trait:security"},
		})
		if status != "ENABLED" {
			s.Graph.AddFinding(&pb.Finding{
				Crn:             detCRN,
				IsWaste:         false,
				RiskScore:       75,
				Reason:          fmt.Sprintf("GuardDuty detector in %s is %s (threat detection inactive)", s.Region, status),
				SuggestedAction: "review",
			})
		}
	}
	return nil
}

// ScanS3PublicAccessPosture audits Block Public Access configuration for every
// bucket in the account and emits high-risk security findings when disabled.
func (s *DeepOpsScanner) ScanS3PublicAccessPosture(ctx context.Context) error {
	acct := s.Graph.AccountID()
	listOut, err := s.S3.ListBuckets(ctx, &s3.ListBucketsInput{})
	if err != nil {
		return fmt.Errorf("list s3 buckets for public access check: %w", err)
	}
	for _, b := range listOut.Buckets {
		name := aws.ToString(b.Name)
		if name == "" {
			continue
		}
		bCRN := toCRN("global", acct, "s3", "bucket", name)
		pab, err := s.S3.GetPublicAccessBlock(ctx, &s3.GetPublicAccessBlockInput{Bucket: aws.String(name)})
		if err != nil || pab == nil || pab.PublicAccessBlockConfiguration == nil {
			s.Graph.AddNode(bCRN, map[string]interface{}{
				"name":              name,
				"PublicAccessBlock": "not_configured",
			})
			s.Graph.AddFinding(&pb.Finding{
				Crn:             bCRN,
				IsWaste:         false,
				RiskScore:       80,
				Reason:          fmt.Sprintf("S3 bucket %s has no Block Public Access configuration", name),
				SuggestedAction: "review",
			})
			continue
		}
		cfg := pab.PublicAccessBlockConfiguration
		allBlocked := aws.ToBool(cfg.BlockPublicAcls) &&
			aws.ToBool(cfg.IgnorePublicAcls) &&
			aws.ToBool(cfg.BlockPublicPolicy) &&
			aws.ToBool(cfg.RestrictPublicBuckets)
		s.Graph.AddNode(bCRN, map[string]interface{}{
			"name":                  name,
			"PublicAccessBlockFull": allBlocked,
		})
		if !allBlocked {
			s.Graph.AddFinding(&pb.Finding{
				Crn:             bCRN,
				IsWaste:         false,
				RiskScore:       85,
				Reason:          fmt.Sprintf("S3 bucket %s allows partial/full public access (Block Public Access incomplete)", name),
				SuggestedAction: "review",
			})
		}
	}
	return nil
}
