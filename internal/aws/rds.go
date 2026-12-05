// SPDX-License-Identifier: MIT
// Copyright 2024-2026 CloudSlash Contributors

package aws

import (
	"context"
	"fmt"

	pb "github.com/DrSkyle/cloudslash-plugin-sdk/shared/proto"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/rds"
)

// RDSScanner scans RDS DB instances with full security, encryption, network,
// and cluster topology edges.
type RDSScanner struct {
	Client *rds.Client
	Graph  *Collector
	Region string
}

// NewRDSScanner initializes a scanner for RDS resources.
func NewRDSScanner(cfg aws.Config, g *Collector) *RDSScanner {
	return &RDSScanner{
		Client: rds.NewFromConfig(cfg),
		Graph:  g,
		Region: cfg.Region,
	}
}

// ScanInstances maps RDS DB instances, network/cluster/KMS edges, and security findings.
func (s *RDSScanner) ScanInstances(ctx context.Context) error {
	acct := s.Graph.AccountID()
	paginator := rds.NewDescribeDBInstancesPaginator(s.Client, &rds.DescribeDBInstancesInput{})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(ctx)
		if err != nil {
			return fmt.Errorf("failed to describe rds instances: %w", err)
		}

		for _, inst := range page.DBInstances {
			id := aws.ToString(inst.DBInstanceIdentifier)
			if id == "" {
				continue
			}
			rdsCRN := toCRN(s.Region, acct, "rds", "db-instance", id)
			pub := aws.ToBool(inst.PubliclyAccessible)
			encrypted := aws.ToBool(inst.StorageEncrypted)
			multiAZ := aws.ToBool(inst.MultiAZ)

			props := map[string]interface{}{
				"name":               id,
				"Status":             aws.ToString(inst.DBInstanceStatus),
				"InstanceClass":      aws.ToString(inst.DBInstanceClass),
				"Engine":             aws.ToString(inst.Engine),
				"EngineVersion":      aws.ToString(inst.EngineVersion),
				"MultiAZ":            multiAZ,
				"PubliclyAccessible": pub,
				"StorageEncrypted":   encrypted,
				"AllocatedStorage":   aws.ToInt32(inst.AllocatedStorage),
				"StorageType":        aws.ToString(inst.StorageType),
				"DeletionProtection": aws.ToBool(inst.DeletionProtection),
				"AvailabilityZone":   aws.ToString(inst.AvailabilityZone),
				"Traits":             []string{"trait:database"},
			}
			if inst.DBSubnetGroup != nil && inst.DBSubnetGroup.VpcId != nil {
				vpcID := aws.ToString(inst.DBSubnetGroup.VpcId)
				props["VpcId"] = vpcID
				s.Graph.AddTypedEdge(rdsCRN, toCRN(s.Region, acct, "ec2", "vpc", vpcID), EdgeType("LOCATED_IN"), 1)
			}
			for _, sg := range inst.VpcSecurityGroups {
				if sgID := aws.ToString(sg.VpcSecurityGroupId); sgID != "" {
					s.Graph.AddTypedEdge(rdsCRN, toCRN(s.Region, acct, "ec2", "security-group", sgID), EdgeType("PROTECTED_BY"), 1)
				}
			}
			if clusterID := aws.ToString(inst.DBClusterIdentifier); clusterID != "" {
				props["DBClusterIdentifier"] = clusterID
				s.Graph.AddTypedEdge(rdsCRN, toCRN(s.Region, acct, "rds", "cluster", clusterID), EdgeType("MEMBER_OF"), 1)
			}
			if kmsID := aws.ToString(inst.KmsKeyId); kmsID != "" {
				s.Graph.AddTypedEdge(rdsCRN, toCRN(s.Region, acct, "kms", "key", kmsID), EdgeType("ENCRYPTED_BY"), 1)
			}

			s.Graph.AddNode(rdsCRN, props)

			if !encrypted {
				s.Graph.AddFinding(&pb.Finding{
					Crn:             rdsCRN,
					IsWaste:         false,
					RiskScore:       70,
					Reason:          fmt.Sprintf("RDS instance %s has storage encryption disabled", id),
					SuggestedAction: "review",
				})
			}
		}
	}
	return nil
}
