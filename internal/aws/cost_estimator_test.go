// SPDX-License-Identifier: MIT
// Copyright 2024-2026 CloudSlash Contributors

package aws

import (
	"strings"
	"testing"

	pb "github.com/DrSkyle/cloudslash-plugin-sdk/shared/proto"
)

func TestEstimateCollectedCostsAndFindings(t *testing.T) {
	c := NewCollector()
	c.SetAccountID("123456789012")

	// Idle running EC2 instance
	ec2CRN := toCRN("us-east-1", "123456789012", "ec2", "instance", "i-idle123")
	c.AddNode(ec2CRN, map[string]interface{}{
		"Type":               "m6i.xlarge",
		"State":              "running",
		"metrics_cpu_max_7d": 0.4,
	})

	// Unattached gp2 EBS volume
	ebsCRN := toCRN("us-east-1", "123456789012", "ec2", "volume", "vol-unattached")
	c.AddNode(ebsCRN, map[string]interface{}{
		"VolumeType": "gp2",
		"State":      "available",
		"Size":       int32(500),
	})

	// Unassociated EIP
	eipCRN := toCRN("us-east-1", "123456789012", "ec2", "eip", "eipalloc-1")
	c.AddNode(eipCRN, map[string]interface{}{
		"AssociationId": "",
	})

	// Public Multi-AZ RDS instance
	rdsCRN := toCRN("us-east-1", "123456789012", "rds", "instance", "prod-db")
	c.AddNode(rdsCRN, map[string]interface{}{
		"InstanceClass":      "db.r6g.large",
		"MultiAZ":            true,
		"PubliclyAccessible": true,
	})

	EstimateCollectedCostsAndFindings(c)

	// Verify costs were populated
	nodeByCRN := make(map[string]*pb.Node)
	for _, n := range c.Nodes() {
		nodeByCRN[n.Crn] = n
	}

	if got := nodeByCRN[ec2CRN].Cost; got <= 0 {
		t.Fatalf("expected positive cost for EC2 m6i.xlarge, got %v", got)
	}
	if got := nodeByCRN[ebsCRN].Cost; got != 50.0 {
		t.Fatalf("expected $50.00/mo for 500 GiB gp2, got %v", got)
	}
	if got := nodeByCRN[eipCRN].Cost; got != 3.60 {
		t.Fatalf("expected $3.60/mo for unassociated EIP, got %v", got)
	}
	if got := nodeByCRN[rdsCRN].Cost; got <= 100 {
		t.Fatalf("expected >$100/mo for Multi-AZ db.r6g.large, got %v", got)
	}

	// Verify findings were emitted for all 4 resources
	findings := c.Findings()
	if len(findings) != 4 {
		t.Fatalf("expected 4 findings, got %d", len(findings))
	}

	seen := make(map[string]string)
	for _, f := range findings {
		seen[f.Crn] = f.Reason
	}
	if !strings.Contains(seen[ec2CRN], "Idle EC2") {
		t.Errorf("expected idle EC2 finding, got %q", seen[ec2CRN])
	}
	if !strings.Contains(seen[ebsCRN], "Unattached") {
		t.Errorf("expected unattached EBS finding, got %q", seen[ebsCRN])
	}
	if !strings.Contains(seen[eipCRN], "Unassociated Elastic IP") {
		t.Errorf("expected unassociated EIP finding, got %q", seen[eipCRN])
	}
	if !strings.Contains(seen[rdsCRN], "PubliclyAccessible=true") {
		t.Errorf("expected public RDS finding, got %q", seen[rdsCRN])
	}
}
