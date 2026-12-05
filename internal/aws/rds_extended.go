// SPDX-License-Identifier: MIT
// Copyright 2024-2026 CloudSlash Contributors

package aws

import (
	"context"
	"fmt"
	"time"

	pb "github.com/DrSkyle/cloudslash-plugin-sdk/shared/proto"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/rds"
)

// RDSExtendedScanner collects Aurora DB clusters and manual RDS/cluster snapshots.
type RDSExtendedScanner struct {
	Client *rds.Client
	Graph  *Collector
	Region string
}

func NewRDSExtendedScanner(cfg aws.Config, g *Collector) *RDSExtendedScanner {
	return &RDSExtendedScanner{
		Client: rds.NewFromConfig(cfg),
		Graph:  g,
		Region: cfg.Region,
	}
}

func (s *RDSExtendedScanner) ScanClusters(ctx context.Context) error {
	acct := s.Graph.AccountID()
	p := rds.NewDescribeDBClustersPaginator(s.Client, &rds.DescribeDBClustersInput{})
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return fmt.Errorf("describe db clusters: %w", err)
		}
		for _, cl := range page.DBClusters {
			id := aws.ToString(cl.DBClusterIdentifier)
			if id == "" {
				continue
			}
			clusterCRN := toCRN(s.Region, acct, "rds", "cluster", id)
			est := float64(aws.ToInt32(cl.AllocatedStorage)) * 0.10
			if est == 0 {
				est = 45.0
			}
			s.Graph.AddNodeWithCost(clusterCRN, est, map[string]interface{}{
				"name":             id,
				"Engine":           aws.ToString(cl.Engine),
				"EngineVersion":    aws.ToString(cl.EngineVersion),
				"Status":           aws.ToString(cl.Status),
				"StorageEncrypted": aws.ToBool(cl.StorageEncrypted),
				"MultiAZ":          aws.ToBool(cl.MultiAZ),
				"MemberCount":      len(cl.DBClusterMembers),
				"Traits":           []string{"trait:database", "trait:billable"},
			})
			for _, m := range cl.DBClusterMembers {
				if instID := aws.ToString(m.DBInstanceIdentifier); instID != "" {
					s.Graph.AddTypedEdge(clusterCRN, toCRN(s.Region, acct, "rds", "instance", instID), EdgeTypeContains, 100)
				}
			}
			for _, sg := range cl.VpcSecurityGroups {
				if sgID := aws.ToString(sg.VpcSecurityGroupId); sgID != "" {
					s.Graph.AddTypedEdge(clusterCRN, toCRN(s.Region, acct, "ec2", "security-group", sgID), EdgeTypeSecuredBy, 100)
				}
			}
			if !aws.ToBool(cl.StorageEncrypted) {
				s.Graph.AddFinding(&pb.Finding{
					Crn:             clusterCRN,
					IsWaste:         false,
					RiskScore:       80,
					Reason:          fmt.Sprintf("RDS cluster %s does not have storage encryption enabled", id),
					SuggestedAction: "review",
				})
			}
		}
	}
	return nil
}

func (s *RDSExtendedScanner) ScanManualSnapshots(ctx context.Context) error {
	acct := s.Graph.AccountID()
	p := rds.NewDescribeDBSnapshotsPaginator(s.Client, &rds.DescribeDBSnapshotsInput{
		SnapshotType: aws.String("manual"),
	})
	cutoff := time.Now().Add(-90 * 24 * time.Hour)
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return fmt.Errorf("describe db snapshots: %w", err)
		}
		for _, snap := range page.DBSnapshots {
			id := aws.ToString(snap.DBSnapshotIdentifier)
			if id == "" {
				continue
			}
			sizeGB := int64(aws.ToInt32(snap.AllocatedStorage))
			cost := float64(sizeGB) * 0.095
			snapCRN := toCRN(s.Region, acct, "rds", "snapshot", id)
			s.Graph.AddNodeWithCost(snapCRN, cost, map[string]interface{}{
				"name":             id,
				"DBInstance":       aws.ToString(snap.DBInstanceIdentifier),
				"Engine":           aws.ToString(snap.Engine),
				"AllocatedStorage": sizeGB,
				"Status":           aws.ToString(snap.Status),
				"CreatedAt":        snap.SnapshotCreateTime,
				"Traits":           []string{"trait:storage", "trait:billable"},
			})
			if dbID := aws.ToString(snap.DBInstanceIdentifier); dbID != "" {
				s.Graph.AddTypedEdge(snapCRN, toCRN(s.Region, acct, "rds", "instance", dbID), EdgeTypeUses, 100)
			}
			if snap.SnapshotCreateTime != nil && snap.SnapshotCreateTime.Before(cutoff) {
				s.Graph.AddFinding(&pb.Finding{
					Crn:                 snapCRN,
					IsWaste:             true,
					RiskScore:           55,
					Reason:              fmt.Sprintf("Manual RDS snapshot %s is >90 days old (%d GiB)", id, sizeGB),
					SuggestedAction:     "delete",
					ProjectedSavingsUsd: cost,
				})
			}
		}
	}
	return nil
}
