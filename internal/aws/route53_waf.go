// SPDX-License-Identifier: MIT
// Copyright 2024-2026 CloudSlash Contributors

package aws

import (
	"context"
	"fmt"
	"strings"

	pb "github.com/DrSkyle/cloudslash-plugin-sdk/shared/proto"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/route53"
	"github.com/aws/aws-sdk-go-v2/service/wafv2"
	waftypes "github.com/aws/aws-sdk-go-v2/service/wafv2/types"
)

// Route53Scanner collects global Route53 hosted zones and health checks.
type Route53Scanner struct {
	Client *route53.Client
	Graph  *Collector
}

func NewRoute53Scanner(cfg aws.Config, g *Collector) *Route53Scanner {
	return &Route53Scanner{Client: route53.NewFromConfig(cfg), Graph: g}
}

func (s *Route53Scanner) ScanHostedZones(ctx context.Context) error {
	acct := s.Graph.AccountID()
	p := route53.NewListHostedZonesPaginator(s.Client, &route53.ListHostedZonesInput{})
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return fmt.Errorf("list hosted zones: %w", err)
		}
		for _, hz := range page.HostedZones {
			id := strings.TrimPrefix(aws.ToString(hz.Id), "/hostedzone/")
			if id == "" {
				continue
			}
			zoneCRN := toCRN("global", acct, "route53", "hosted-zone", id)
			recCount := aws.ToInt64(hz.ResourceRecordSetCount)
			isPrivate := hz.Config != nil && hz.Config.PrivateZone
			s.Graph.AddNodeWithCost(zoneCRN, 0.50, map[string]interface{}{
				"name":        aws.ToString(hz.Name),
				"RecordCount": recCount,
				"PrivateZone": isPrivate,
				"Traits":      []string{"trait:network", "trait:dns", "trait:billable"},
			})
			if recCount <= 2 {
				s.Graph.AddFinding(&pb.Finding{
					Crn:                 zoneCRN,
					IsWaste:             true,
					RiskScore:           45,
					Reason:              fmt.Sprintf("Route53 hosted zone %s has only default NS/SOA records (%d)", aws.ToString(hz.Name), recCount),
					SuggestedAction:     "delete",
					ProjectedSavingsUsd: 0.50,
				})
			}
		}
	}
	return nil
}

func (s *Route53Scanner) ScanHealthChecks(ctx context.Context) error {
	acct := s.Graph.AccountID()
	p := route53.NewListHealthChecksPaginator(s.Client, &route53.ListHealthChecksInput{})
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return fmt.Errorf("list health checks: %w", err)
		}
		for _, hc := range page.HealthChecks {
			id := aws.ToString(hc.Id)
			if id == "" {
				continue
			}
			hcCRN := toCRN("global", acct, "route53", "health-check", id)
			target := ""
			if hc.HealthCheckConfig != nil {
				target = nonEmpty(aws.ToString(hc.HealthCheckConfig.FullyQualifiedDomainName), aws.ToString(hc.HealthCheckConfig.IPAddress))
			}
			s.Graph.AddNodeWithCost(hcCRN, 0.50, map[string]interface{}{
				"name":   nonEmpty(target, id),
				"Target": target,
				"Traits": []string{"trait:network", "trait:billable"},
			})
		}
	}
	return nil
}

// WAFv2Scanner collects Regional and CloudFront WAFv2 Web ACLs.
type WAFv2Scanner struct {
	Client *wafv2.Client
	Graph  *Collector
	Region string
}

func NewWAFv2Scanner(cfg aws.Config, g *Collector) *WAFv2Scanner {
	return &WAFv2Scanner{Client: wafv2.NewFromConfig(cfg), Graph: g, Region: cfg.Region}
}

func (s *WAFv2Scanner) ScanRegionalWebACLs(ctx context.Context) error {
	return s.scanScope(ctx, waftypes.ScopeRegional, s.Region)
}

func (s *WAFv2Scanner) ScanCloudFrontWebACLs(ctx context.Context) error {
	return s.scanScope(ctx, waftypes.ScopeCloudfront, "global")
}

func (s *WAFv2Scanner) scanScope(ctx context.Context, scope waftypes.Scope, regionLabel string) error {
	acct := s.Graph.AccountID()
	var marker *string
	for {
		out, err := s.Client.ListWebACLs(ctx, &wafv2.ListWebACLsInput{
			Scope:      scope,
			NextMarker: marker,
		})
		if err != nil {
			return fmt.Errorf("list wafv2 web acls (%s): %w", scope, err)
		}
		for _, acl := range out.WebACLs {
			id := aws.ToString(acl.Id)
			name := aws.ToString(acl.Name)
			if id == "" {
				continue
			}
			aclCRN := toCRN(regionLabel, acct, "wafv2", "web-acl", id)
			s.Graph.AddNodeWithCost(aclCRN, 5.0, map[string]interface{}{
				"name":        nonEmpty(name, id),
				"Scope":       string(scope),
				"ARN":         aws.ToString(acl.ARN),
				"Description": aws.ToString(acl.Description),
				"Traits":      []string{"trait:security", "trait:billable"},
			})
		}
		if out.NextMarker == nil || *out.NextMarker == "" {
			break
		}
		marker = out.NextMarker
	}
	return nil
}
