// SPDX-License-Identifier: MIT
// Copyright 2024-2026 CloudSlash Contributors

package aws

import (
	"context"
	"fmt"
	"strings"
	"time"

	pb "github.com/DrSkyle/cloudslash-plugin-sdk/shared/proto"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/acm"
	"github.com/aws/aws-sdk-go-v2/service/apigateway"
	"github.com/aws/aws-sdk-go-v2/service/apigatewayv2"
	"github.com/aws/aws-sdk-go-v2/service/cloudfront"
)

// EdgeAPIGWScanner collects ACM certificates, CloudFront distributions (global),
// and API Gateway v1 (REST) & v2 (HTTP/WebSocket) APIs.
type EdgeAPIGWScanner struct {
	ACM        *acm.Client
	CloudFront *cloudfront.Client
	APIGWv1    *apigateway.Client
	APIGWv2    *apigatewayv2.Client
	Graph      *Collector
	Region     string
}

func NewEdgeAPIGWScanner(cfg aws.Config, g *Collector) *EdgeAPIGWScanner {
	return &EdgeAPIGWScanner{
		ACM:        acm.NewFromConfig(cfg),
		CloudFront: cloudfront.NewFromConfig(cfg),
		APIGWv1:    apigateway.NewFromConfig(cfg),
		APIGWv2:    apigatewayv2.NewFromConfig(cfg),
		Graph:      g,
		Region:     cfg.Region,
	}
}

func (s *EdgeAPIGWScanner) ScanACMCertificates(ctx context.Context) error {
	acct := s.Graph.AccountID()
	p := acm.NewListCertificatesPaginator(s.ACM, &acm.ListCertificatesInput{})
	soon := time.Now().Add(30 * 24 * time.Hour)

	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return fmt.Errorf("list acm certificates: %w", err)
		}
		for _, cert := range page.CertificateSummaryList {
			arnStr := aws.ToString(cert.CertificateArn)
			if arnStr == "" {
				continue
			}
			parts := strings.Split(arnStr, "/")
			id := parts[len(parts)-1]
			certCRN := toCRN(s.Region, acct, "acm", "certificate", id)
			domain := aws.ToString(cert.DomainName)
			inUse := aws.ToBool(cert.InUse)

			s.Graph.AddNode(certCRN, map[string]interface{}{
				"name":      nonEmpty(domain, id),
				"Domain":    domain,
				"Status":    string(cert.Status),
				"InUse":     inUse,
				"NotAfter":  cert.NotAfter,
				"KeyAlgo":   string(cert.KeyAlgorithm),
				"Traits":    []string{"trait:security", "trait:tls"},
			})
			if !inUse {
				s.Graph.AddFinding(&pb.Finding{
					Crn:             certCRN,
					IsWaste:         true,
					RiskScore:       20,
					Reason:          fmt.Sprintf("ACM certificate for %s is unused (not attached to any ALB/CloudFront/API Gateway)", domain),
					SuggestedAction: "delete",
				})
			} else if cert.NotAfter != nil && cert.NotAfter.Before(soon) {
				s.Graph.AddFinding(&pb.Finding{
					Crn:             certCRN,
					IsWaste:         false,
					RiskScore:       85,
					Reason:          fmt.Sprintf("ACM certificate for %s expires within 30 days (%s)", domain, cert.NotAfter.Format("2006-01-02")),
					SuggestedAction: "review",
				})
			}
		}
	}
	return nil
}

func (s *EdgeAPIGWScanner) ScanCloudFrontDistributions(ctx context.Context) error {
	acct := s.Graph.AccountID()
	p := cloudfront.NewListDistributionsPaginator(s.CloudFront, &cloudfront.ListDistributionsInput{})
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return fmt.Errorf("list cloudfront distributions: %w", err)
		}
		if page.DistributionList == nil {
			continue
		}
		for _, dist := range page.DistributionList.Items {
			id := aws.ToString(dist.Id)
			if id == "" {
				continue
			}
			distCRN := toCRN("global", acct, "cloudfront", "distribution", id)
			var originDomains []string
			if dist.Origins != nil {
				for _, orig := range dist.Origins.Items {
					dom := aws.ToString(orig.DomainName)
					if dom == "" {
						continue
					}
					originDomains = append(originDomains, dom)
					if strings.Contains(dom, ".s3.") || strings.HasSuffix(dom, ".s3.amazonaws.com") {
						bucket := strings.SplitN(dom, ".s3", 2)[0]
						if bucket != "" {
							s.Graph.AddTypedEdge(distCRN, toCRN("global", acct, "s3", "bucket", bucket), EdgeTypeFlowsTo, 100)
						}
					}
				}
			}
			if wafID := aws.ToString(dist.WebACLId); wafID != "" {
				parts := strings.Split(wafID, "/")
				s.Graph.AddTypedEdge(distCRN, toCRN("global", acct, "wafv2", "web-acl", parts[len(parts)-1]), EdgeTypeSecuredBy, 100)
			}
			s.Graph.AddNode(distCRN, map[string]interface{}{
				"name":       nonEmpty(aws.ToString(dist.DomainName), id),
				"DomainName": aws.ToString(dist.DomainName),
				"Status":     aws.ToString(dist.Status),
				"Enabled":    aws.ToBool(dist.Enabled),
				"Origins":    originDomains,
				"WebACLId":   aws.ToString(dist.WebACLId),
				"Traits":     []string{"trait:edge", "trait:network"},
			})
		}
	}
	return nil
}

func (s *EdgeAPIGWScanner) ScanAPIGatewayREST(ctx context.Context) error {
	acct := s.Graph.AccountID()
	p := apigateway.NewGetRestApisPaginator(s.APIGWv1, &apigateway.GetRestApisInput{})
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return fmt.Errorf("list api gateway rest apis: %w", err)
		}
		for _, api := range page.Items {
			id := aws.ToString(api.Id)
			if id == "" {
				continue
			}
			apiCRN := toCRN(s.Region, acct, "apigateway", "rest-api", id)
			s.Graph.AddNode(apiCRN, map[string]interface{}{
				"name":        nonEmpty(aws.ToString(api.Name), id),
				"Description": aws.ToString(api.Description),
				"CreatedDate": api.CreatedDate,
				"Tags":        api.Tags,
				"Traits":      []string{"trait:api", "trait:network"},
			})
		}
	}
	return nil
}

func (s *EdgeAPIGWScanner) ScanAPIGatewayHTTP(ctx context.Context) error {
	acct := s.Graph.AccountID()
	var nextToken *string
	for {
		out, err := s.APIGWv2.GetApis(ctx, &apigatewayv2.GetApisInput{NextToken: nextToken})
		if err != nil {
			return fmt.Errorf("list api gateway v2 apis: %w", err)
		}
		for _, api := range out.Items {
			id := aws.ToString(api.ApiId)
			if id == "" {
				continue
			}
			apiCRN := toCRN(s.Region, acct, "apigatewayv2", "api", id)
			s.Graph.AddNode(apiCRN, map[string]interface{}{
				"name":         nonEmpty(aws.ToString(api.Name), id),
				"ProtocolType": string(api.ProtocolType),
				"ApiEndpoint":  aws.ToString(api.ApiEndpoint),
				"Tags":         api.Tags,
				"Traits":       []string{"trait:api", "trait:network"},
			})
		}
		if out.NextToken == nil || *out.NextToken == "" {
			break
		}
		nextToken = out.NextToken
	}
	return nil
}
