// SPDX-License-Identifier: MIT
// Copyright 2024-2026 CloudSlash Contributors

package aws

import (
	"context"
	"fmt"
	"time"

	pb "github.com/DrSkyle/cloudslash-plugin-sdk/shared/proto"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	kmstypes "github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
)

// SecurityCryptoScanner collects Secrets Manager secrets and KMS keys.
type SecurityCryptoScanner struct {
	Secrets *secretsmanager.Client
	KMS     *kms.Client
	Graph   *Collector
	Region  string
}

func NewSecurityCryptoScanner(cfg aws.Config, g *Collector) *SecurityCryptoScanner {
	return &SecurityCryptoScanner{
		Secrets: secretsmanager.NewFromConfig(cfg),
		KMS:     kms.NewFromConfig(cfg),
		Graph:   g,
		Region:  cfg.Region,
	}
}

func (s *SecurityCryptoScanner) ScanSecrets(ctx context.Context) error {
	acct := s.Graph.AccountID()
	p := secretsmanager.NewListSecretsPaginator(s.Secrets, &secretsmanager.ListSecretsInput{})
	staleCutoff := time.Now().Add(-180 * 24 * time.Hour)

	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return fmt.Errorf("list secrets: %w", err)
		}
		for _, sec := range page.SecretList {
			name := aws.ToString(sec.Name)
			if name == "" {
				continue
			}
			secCRN := toCRN(s.Region, acct, "secretsmanager", "secret", name)
			tags := map[string]string{}
			for _, t := range sec.Tags {
				if t.Key != nil && t.Value != nil {
					tags[*t.Key] = *t.Value
				}
			}
			s.Graph.AddNodeWithCost(secCRN, 0.40, map[string]interface{}{
				"name":             name,
				"ARN":              aws.ToString(sec.ARN),
				"RotationEnabled":  aws.ToBool(sec.RotationEnabled),
				"LastAccessedDate": sec.LastAccessedDate,
				"LastChangedDate":  sec.LastChangedDate,
				"Tags":             tags,
				"Traits":           []string{"trait:security", "trait:billable"},
			})
			if kmsID := aws.ToString(sec.KmsKeyId); kmsID != "" {
				s.Graph.AddTypedEdge(secCRN, toCRN(s.Region, acct, "kms", "key", kmsID), EdgeTypeUses, 100)
			}
			if sec.LastAccessedDate == nil || sec.LastAccessedDate.Before(staleCutoff) {
				s.Graph.AddFinding(&pb.Finding{
					Crn:                 secCRN,
					IsWaste:             true,
					RiskScore:           40,
					Reason:              fmt.Sprintf("Secrets Manager secret %s has not been accessed in >180 days", name),
					SuggestedAction:     "delete",
					ProjectedSavingsUsd: 0.40,
				})
			}
		}
	}
	return nil
}

func (s *SecurityCryptoScanner) ScanKMSKeys(ctx context.Context) error {
	acct := s.Graph.AccountID()
	p := kms.NewListKeysPaginator(s.KMS, &kms.ListKeysInput{})
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return fmt.Errorf("list kms keys: %w", err)
		}
		for _, k := range page.Keys {
			id := aws.ToString(k.KeyId)
			if id == "" {
				continue
			}
			desc, dErr := s.KMS.DescribeKey(ctx, &kms.DescribeKeyInput{KeyId: k.KeyId})
			if dErr != nil || desc.KeyMetadata == nil {
				continue
			}
			md := desc.KeyMetadata
			// Skip AWS-managed default keys to avoid noise; focus on Customer-Managed Keys ($1/mo each).
			if md.KeyManager == kmstypes.KeyManagerTypeAws {
				continue
			}
			keyCRN := toCRN(s.Region, acct, "kms", "key", id)
			state := string(md.KeyState)
			rotEnabled := false
			if rotOut, rErr := s.KMS.GetKeyRotationStatus(ctx, &kms.GetKeyRotationStatusInput{KeyId: k.KeyId}); rErr == nil {
				rotEnabled = rotOut.KeyRotationEnabled
			}
			s.Graph.AddNodeWithCost(keyCRN, 1.0, map[string]interface{}{
				"name":            nonEmpty(aws.ToString(md.Description), id),
				"ARN":             aws.ToString(md.Arn),
				"State":           state,
				"KeyManager":      string(md.KeyManager),
				"KeyUsage":        string(md.KeyUsage),
				"RotationEnabled": rotEnabled,
				"Traits":          []string{"trait:security", "trait:crypto", "trait:billable"},
			})
			if md.KeyState == kmstypes.KeyStateDisabled {
				s.Graph.AddFinding(&pb.Finding{
					Crn:                 keyCRN,
					IsWaste:             true,
					RiskScore:           35,
					Reason:              fmt.Sprintf("Customer-managed KMS key %s is Disabled (still billed $1/mo)", id),
					SuggestedAction:     "delete",
					ProjectedSavingsUsd: 1.0,
				})
			} else if md.KeyState == kmstypes.KeyStateEnabled && !rotEnabled {
				s.Graph.AddFinding(&pb.Finding{
					Crn:             keyCRN,
					IsWaste:         false,
					RiskScore:       55,
					Reason:          fmt.Sprintf("Customer-managed KMS key %s does not have automatic rotation enabled", id),
					SuggestedAction: "review",
				})
			}
		}
	}
	return nil
}
