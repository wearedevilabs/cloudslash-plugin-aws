// SPDX-License-Identifier: MIT
// Copyright 2024-2026 CloudSlash Contributors

package aws

import (
	"context"
	"fmt"
	"time"

	pb "github.com/DrSkyle/cloudslash-plugin-sdk/shared/proto"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"
)

// IAMScanner collects global IAM users (with MFA & access key age hygiene),
// roles, and customer-managed policies.
type IAMScanner struct {
	Client *iam.Client
	Graph  *Collector
}

func NewIAMScanner(cfg aws.Config, g *Collector) *IAMScanner {
	return &IAMScanner{Client: iam.NewFromConfig(cfg), Graph: g}
}

func (s *IAMScanner) ScanUsers(ctx context.Context) error {
	acct := s.Graph.AccountID()
	p := iam.NewListUsersPaginator(s.Client, &iam.ListUsersInput{})
	staleCutoff := time.Now().Add(-90 * 24 * time.Hour)

	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return fmt.Errorf("list iam users: %w", err)
		}
		for _, u := range page.Users {
			name := aws.ToString(u.UserName)
			if name == "" {
				continue
			}
			userCRN := toCRN("global", acct, "iam", "user", name)

			mfaCount := 0
			if mfaOut, err := s.Client.ListMFADevices(ctx, &iam.ListMFADevicesInput{UserName: u.UserName}); err == nil {
				mfaCount = len(mfaOut.MFADevices)
			}

			activeKeys := 0
			staleKeys := 0
			if keyOut, err := s.Client.ListAccessKeys(ctx, &iam.ListAccessKeysInput{UserName: u.UserName}); err == nil {
				for _, k := range keyOut.AccessKeyMetadata {
					if k.Status == iamtypes.StatusTypeActive {
						activeKeys++
						if k.CreateDate != nil && k.CreateDate.Before(staleCutoff) {
							staleKeys++
						}
					}
				}
			}

			s.Graph.AddNode(userCRN, map[string]interface{}{
				"name":        name,
				"ARN":         aws.ToString(u.Arn),
				"CreatedAt":   u.CreateDate,
				"MFADevices":  mfaCount,
				"ActiveKeys":  activeKeys,
				"StaleKeys90": staleKeys,
				"Traits":      []string{"trait:identity", "trait:security"},
			})

			if mfaCount == 0 && u.PasswordLastUsed != nil {
				s.Graph.AddFinding(&pb.Finding{
					Crn:             userCRN,
					IsWaste:         false,
					RiskScore:       85,
					Reason:          fmt.Sprintf("IAM console user %s has no MFA device enabled", name),
					SuggestedAction: "review",
				})
			}
			if staleKeys > 0 {
				s.Graph.AddFinding(&pb.Finding{
					Crn:             userCRN,
					IsWaste:         false,
					RiskScore:       75,
					Reason:          fmt.Sprintf("IAM user %s has %d active access key(s) older than 90 days", name, staleKeys),
					SuggestedAction: "review",
				})
			}
		}
	}
	return nil
}

func (s *IAMScanner) ScanRoles(ctx context.Context) error {
	acct := s.Graph.AccountID()
	p := iam.NewListRolesPaginator(s.Client, &iam.ListRolesInput{})
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return fmt.Errorf("list iam roles: %w", err)
		}
		for _, r := range page.Roles {
			name := aws.ToString(r.RoleName)
			if name == "" {
				continue
			}
			roleCRN := toCRN("global", acct, "iam", "role", name)
			s.Graph.AddNode(roleCRN, map[string]interface{}{
				"name":        name,
				"ARN":         aws.ToString(r.Arn),
				"Path":        aws.ToString(r.Path),
				"Description": aws.ToString(r.Description),
				"CreatedAt":   r.CreateDate,
				"Traits":      []string{"trait:identity", "trait:security"},
			})
		}
	}
	return nil
}

func (s *IAMScanner) ScanPolicies(ctx context.Context) error {
	acct := s.Graph.AccountID()
	p := iam.NewListPoliciesPaginator(s.Client, &iam.ListPoliciesInput{
		Scope: iamtypes.PolicyScopeTypeLocal,
	})
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return fmt.Errorf("list iam policies: %w", err)
		}
		for _, pol := range page.Policies {
			name := aws.ToString(pol.PolicyName)
			if name == "" {
				continue
			}
			polCRN := toCRN("global", acct, "iam", "policy", name)
			att := aws.ToInt32(pol.AttachmentCount)
			s.Graph.AddNode(polCRN, map[string]interface{}{
				"name":            name,
				"ARN":             aws.ToString(pol.Arn),
				"AttachmentCount": att,
				"Traits":          []string{"trait:identity", "trait:security"},
			})
			if att == 0 {
				s.Graph.AddFinding(&pb.Finding{
					Crn:             polCRN,
					IsWaste:         true,
					RiskScore:       25,
					Reason:          fmt.Sprintf("Customer-managed IAM policy %s is not attached to any user, group, or role", name),
					SuggestedAction: "delete",
				})
			}
		}
	}
	return nil
}
