// SPDX-License-Identifier: MIT
// Copyright 2024-2026 CloudSlash Contributors

package aws

import (
	"fmt"
	"strings"

	pb "github.com/DrSkyle/cloudslash-plugin-sdk/shared/proto"
)

// EstimateInstanceMonthlyCost returns a conservative on-demand monthly USD
// estimate (730 hrs/mo, us-east-1 baseline) for common EC2 / RDS / ElastiCache /
// OpenSearch / SageMaker / Redshift instance types.
func EstimateInstanceMonthlyCost(instanceType string) float64 {
	t := strings.ToLower(strings.TrimSpace(instanceType))
	t = strings.TrimPrefix(t, "db.")
	t = strings.TrimPrefix(t, "cache.")
	t = strings.TrimPrefix(t, "ml.")
	t = strings.TrimSuffix(t, ".search")

	sizeMul := map[string]float64{
		"nano": 0.25, "micro": 0.5, "small": 1.0, "medium": 2.0, "large": 4.0,
		"xlarge": 8.0, "2xlarge": 16.0, "3xlarge": 24.0, "4xlarge": 32.0,
		"6xlarge": 48.0, "8xlarge": 64.0, "9xlarge": 72.0, "12xlarge": 96.0,
		"16xlarge": 128.0, "24xlarge": 192.0, "32xlarge": 256.0, "metal": 192.0,
	}
	parts := strings.Split(t, ".")
	if len(parts) < 2 {
		return 0
	}
	family, size := parts[0], parts[1]
	mul, ok := sizeMul[size]
	if !ok {
		mul = 4.0
	}
	// Base cost per "small" unit (~1 vCPU / 2 GB) per month.
	base := 15.0
	switch {
	case strings.HasPrefix(family, "p4"), strings.HasPrefix(family, "p5"), strings.HasPrefix(family, "g5"), strings.HasPrefix(family, "g4"):
		base = 220.0 // GPU families
	case strings.HasPrefix(family, "r"), strings.HasPrefix(family, "x"), strings.HasPrefix(family, "z"):
		base = 24.0 // Memory-optimized
	case strings.HasPrefix(family, "i"), strings.HasPrefix(family, "d"):
		base = 28.0 // Storage-optimized
	case strings.HasPrefix(family, "c"):
		base = 17.0 // Compute-optimized
	case strings.HasPrefix(family, "m"):
		base = 18.0 // General purpose
	case strings.HasPrefix(family, "t"):
		base = 11.0 // Burstable
	case strings.HasPrefix(family, "ra3"), strings.HasPrefix(family, "dc2"):
		base = 65.0 // Redshift
	}
	return base * mul
}

// EstimateEBSMonthlyCost returns monthly USD for an EBS volume by type and GiB.
func EstimateEBSMonthlyCost(volType string, sizeGiB int64) float64 {
	if sizeGiB <= 0 {
		return 0
	}
	perGB := 0.08
	switch strings.ToLower(volType) {
	case "gp2":
		perGB = 0.10
	case "gp3":
		perGB = 0.08
	case "io1", "io2":
		perGB = 0.125
	case "st1":
		perGB = 0.045
	case "sc1":
		perGB = 0.015
	case "standard":
		perGB = 0.05
	}
	return float64(sizeGiB) * perGB
}

// EstimateCollectedCostsAndFindings runs a lightweight post-pass over all
// collected nodes to populate missing monthly USD cost estimates and emit
// high-signal, provider-side waste/hygiene findings (unattached EBS, legacy gp2,
// unassociated EIPs, stopped EC2 instances, idle CPU, public RDS).
func EstimateCollectedCostsAndFindings(c *Collector) {
	c.mu.Lock()
	nodes := make([]*Node, len(c.nodes))
	copy(nodes, c.nodes)
	c.mu.Unlock()

	for _, n := range nodes {
		_, service, typ, _, _ := parseCRN(n.CRN)
		props := n.Properties
		if props == nil {
			continue
		}

		switch {
		case service == "ec2" && typ == "instance":
			instType, _ := props["Type"].(string)
			state, _ := props["State"].(string)
			est := EstimateInstanceMonthlyCost(instType)
			if state == "running" && est > 0 && n.Cost == 0 {
				c.SetNodeCost(n.CRN, est)
			}
			if cpu, ok := props["metrics_cpu_max_7d"].(float64); ok && state == "running" && cpu < 2.0 && est > 20 {
				c.AddFinding(&pb.Finding{
					Crn:                 n.CRN,
					IsWaste:             true,
					RiskScore:           65,
					Reason:              fmt.Sprintf("Idle EC2 instance (%s) — 7-day max CPU %.1f%%", instType, cpu),
					SuggestedAction:     "stop",
					ProjectedSavingsUsd: est,
				})
			}

		case service == "ec2" && typ == "volume":
			volType, _ := props["VolumeType"].(string)
			state, _ := props["State"].(string)
			size := int64FromProp(props["Size"])
			est := EstimateEBSMonthlyCost(volType, size)
			if est > 0 && n.Cost == 0 {
				c.SetNodeCost(n.CRN, est)
			}
			if state == "available" {
				c.AddFinding(&pb.Finding{
					Crn:                 n.CRN,
					IsWaste:             true,
					RiskScore:           80,
					Reason:              fmt.Sprintf("Unattached %s EBS volume (%d GiB)", volType, size),
					SuggestedAction:     "delete",
					ProjectedSavingsUsd: est,
				})
			} else if strings.EqualFold(volType, "gp2") && size >= 50 {
				savings := float64(size) * 0.02
				c.AddFinding(&pb.Finding{
					Crn:                 n.CRN,
					IsWaste:             true,
					RiskScore:           35,
					Reason:              fmt.Sprintf("Legacy gp2 volume (%d GiB) — migrate to gp3 to save ~20%%", size),
					SuggestedAction:     "shrink",
					ProjectedSavingsUsd: savings,
				})
			}

		case service == "ec2" && typ == "snapshot":
			size := int64FromProp(props["VolumeSize"])
			est := float64(size) * 0.05
			if est > 0 && n.Cost == 0 {
				c.SetNodeCost(n.CRN, est)
			}

		case service == "ec2" && typ == "nat-gateway":
			if n.Cost == 0 {
				c.SetNodeCost(n.CRN, 32.40)
			}

		case service == "ec2" && typ == "eip":
			assoc, _ := props["AssociationId"].(string)
			if assoc == "" {
				if n.Cost == 0 {
					c.SetNodeCost(n.CRN, 3.60)
				}
				c.AddFinding(&pb.Finding{
					Crn:                 n.CRN,
					IsWaste:             true,
					RiskScore:           75,
					Reason:              "Unassociated Elastic IP incurring hourly idle charges",
					SuggestedAction:     "delete",
					ProjectedSavingsUsd: 3.60,
				})
			}

		case service == "elbv2" && typ == "loadbalancer":
			if n.Cost == 0 {
				c.SetNodeCost(n.CRN, 16.20)
			}

		case service == "ec2" && typ == "vpc-endpoint":
			epType, _ := props["VpcEndpointType"].(string)
			if strings.EqualFold(epType, "Interface") && n.Cost == 0 {
				c.SetNodeCost(n.CRN, 7.30)
			}

		case service == "eks" && typ == "cluster":
			if n.Cost == 0 {
				c.SetNodeCost(n.CRN, 73.0)
			}

		case service == "rds" && (typ == "instance" || typ == "db-instance"):
			cls, _ := props["InstanceClass"].(string)
			if cls == "" {
				cls, _ = props["Class"].(string)
			}
			est := EstimateInstanceMonthlyCost(cls) * 1.35 // RDS premium over EC2
			if multiAZ, _ := props["MultiAZ"].(bool); multiAZ {
				est *= 2
			}
			if est > 0 && n.Cost == 0 {
				c.SetNodeCost(n.CRN, est)
			}
			if pub, _ := props["PubliclyAccessible"].(bool); pub {
				c.AddFinding(&pb.Finding{
					Crn:             n.CRN,
					IsWaste:         false,
					RiskScore:       90,
					Reason:          "RDS database is marked PubliclyAccessible=true",
					SuggestedAction: "review",
				})
			}

		case service == "elasticache":
			cls, _ := props["NodeType"].(string)
			est := EstimateInstanceMonthlyCost(cls) * 1.2
			if est > 0 && n.Cost == 0 {
				c.SetNodeCost(n.CRN, est)
			}

		case service == "redshift":
			cls, _ := props["NodeType"].(string)
			cnt := int64FromProp(props["NumberOfNodes"])
			if cnt <= 0 {
				cnt = 1
			}
			est := EstimateInstanceMonthlyCost(cls) * float64(cnt)
			if est > 0 && n.Cost == 0 {
				c.SetNodeCost(n.CRN, est)
			}
		}
	}
}

func int64FromProp(v interface{}) int64 {
	switch x := v.(type) {
	case int:
		return int64(x)
	case int32:
		return int64(x)
	case int64:
		return x
	case float64:
		return int64(x)
	default:
		return 0
	}
}
