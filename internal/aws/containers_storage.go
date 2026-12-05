// SPDX-License-Identifier: MIT
// Copyright 2024-2026 CloudSlash Contributors

package aws

import (
	"context"
	"fmt"

	pb "github.com/DrSkyle/cloudslash-plugin-sdk/shared/proto"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ecr"
	"github.com/aws/aws-sdk-go-v2/service/efs"
)

// ContainersStorageScanner collects ECR repositories and EFS file systems.
type ContainersStorageScanner struct {
	ECR    *ecr.Client
	EFS    *efs.Client
	Graph  *Collector
	Region string
}

func NewContainersStorageScanner(cfg aws.Config, g *Collector) *ContainersStorageScanner {
	return &ContainersStorageScanner{
		ECR:    ecr.NewFromConfig(cfg),
		EFS:    efs.NewFromConfig(cfg),
		Graph:  g,
		Region: cfg.Region,
	}
}

func (s *ContainersStorageScanner) ScanECRRepositories(ctx context.Context) error {
	acct := s.Graph.AccountID()
	p := ecr.NewDescribeRepositoriesPaginator(s.ECR, &ecr.DescribeRepositoriesInput{})
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return fmt.Errorf("describe ecr repositories: %w", err)
		}
		for _, repo := range page.Repositories {
			name := aws.ToString(repo.RepositoryName)
			if name == "" {
				continue
			}
			repoCRN := toCRN(s.Region, acct, "ecr", "repository", name)
			hasLifecycle := true
			if _, lcErr := s.ECR.GetLifecyclePolicy(ctx, &ecr.GetLifecyclePolicyInput{RepositoryName: repo.RepositoryName}); lcErr != nil {
				hasLifecycle = false
			}
			s.Graph.AddNode(repoCRN, map[string]interface{}{
				"name":               name,
				"URI":                aws.ToString(repo.RepositoryUri),
				"ImageTagMutability": string(repo.ImageTagMutability),
				"HasLifecyclePolicy": hasLifecycle,
				"Traits":             []string{"trait:container", "trait:storage"},
			})
			if !hasLifecycle {
				s.Graph.AddFinding(&pb.Finding{
					Crn:             repoCRN,
					IsWaste:         true,
					RiskScore:       35,
					Reason:          fmt.Sprintf("ECR repository %s has no lifecycle policy to prune untagged/stale images", name),
					SuggestedAction: "review",
				})
			}
		}
	}
	return nil
}

func (s *ContainersStorageScanner) ScanEFSFileSystems(ctx context.Context) error {
	acct := s.Graph.AccountID()
	p := efs.NewDescribeFileSystemsPaginator(s.EFS, &efs.DescribeFileSystemsInput{})
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return fmt.Errorf("describe efs file systems: %w", err)
		}
		for _, fs := range page.FileSystems {
			id := aws.ToString(fs.FileSystemId)
			if id == "" {
				continue
			}
			var sizeBytes int64
			if fs.SizeInBytes != nil {
				sizeBytes = fs.SizeInBytes.Value
			}
			sizeGB := float64(sizeBytes) / (1024 * 1024 * 1024)
			cost := sizeGB * 0.30
			fsCRN := toCRN(s.Region, acct, "efs", "file-system", id)
			tags := map[string]string{}
			for _, t := range fs.Tags {
				if t.Key != nil && t.Value != nil {
					tags[*t.Key] = *t.Value
				}
			}
			s.Graph.AddNodeWithCost(fsCRN, cost, map[string]interface{}{
				"name":            nonEmpty(aws.ToString(fs.Name), id),
				"State":           string(fs.LifeCycleState),
				"MountTargets":    fs.NumberOfMountTargets,
				"SizeGB":          sizeGB,
				"Encrypted":       aws.ToBool(fs.Encrypted),
				"PerformanceMode": string(fs.PerformanceMode),
				"Tags":            tags,
				"Traits":          []string{"trait:storage", "trait:billable"},
			})
			if kmsID := aws.ToString(fs.KmsKeyId); kmsID != "" {
				s.Graph.AddTypedEdge(fsCRN, toCRN(s.Region, acct, "kms", "key", kmsID), EdgeTypeUses, 100)
			}
			if fs.NumberOfMountTargets == 0 {
				s.Graph.AddFinding(&pb.Finding{
					Crn:                 fsCRN,
					IsWaste:             true,
					RiskScore:           60,
					Reason:              fmt.Sprintf("EFS file system %s has 0 mount targets (%.2f GB stored)", id, sizeGB),
					SuggestedAction:     "delete",
					ProjectedSavingsUsd: cost,
				})
			}
		}
	}
	return nil
}
