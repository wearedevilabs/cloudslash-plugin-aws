// SPDX-License-Identifier: MIT
// Copyright 2024-2026 CloudSlash Contributors

// Package scan orchestrates the AWS provider scan: it connects to AWS, collects
// resources into normalized nodes/edges, attaches provider metrics, and streams
// the result back to the engine. It deliberately performs no heuristic or policy
// evaluation — the engine owns that.
package scan

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"

	aws "github.com/DrSkyle/cloudslash-plugin-aws/internal/aws"
	pb "github.com/DrSkyle/cloudslash-plugin-sdk/shared/proto"
	sdkaws "github.com/aws/aws-sdk-go-v2/aws"
)

// Run executes a full scan for the given config and streams nodes and edges to
// the engine. Config keys: region ("" = ambient default, "all" = every enabled
// region), profile (AWS shared profile). It returns the first non-nil scanner
// error; partial results are still streamed.
func Run(ctx context.Context, config map[string]string, stream pb.Provider_ScanServer) error {
	region := config["region"]
	profile := config["profile"]

	logger := slog.Default().With("component", "aws-plugin")

	client, err := aws.NewClient(ctx, region, profile, false, logger)
	if err != nil {
		return fmt.Errorf("aws plugin: client init: %w", err)
	}

	// Fail fast with one actionable message instead of one error per service.
	// sts:GetCallerIdentity requires no extra permission and works everywhere.
	if _, err := client.VerifyIdentity(ctx); err != nil {
		return fmt.Errorf("aws credentials are not usable: %v — reauthenticate (e.g. `aws sso login`) and retry", err)
	}

	c := aws.NewCollector()

	regions, err := resolveRegions(ctx, client, region)
	if err != nil {
		return err
	}

	var scanErrors []error
	if len(regions) == 0 {
		scanErrors = append(scanErrors, scanRegion(ctx, client.Config, c, logger)...)
	} else {
		for _, r := range regions {
			logger.Info("Scanning AWS region", "region", r)
			scanErrors = append(scanErrors, scanRegion(ctx, client.GetConfigForRegion(r), c, logger)...)
		}
	}

	// Stream nodes in batches of 50.
	const batchSize = 50
	nodeBatch := c.Nodes()
	for i := 0; i < len(nodeBatch); i += batchSize {
		end := i + batchSize
		if end > len(nodeBatch) {
			end = len(nodeBatch)
		}
		if err := stream.Send(&pb.ScanResponse{Nodes: nodeBatch[i:end]}); err != nil {
			return err
		}
	}

	// Stream edges in batches of 50.
	edgeBatch := c.Edges()
	for i := 0; i < len(edgeBatch); i += batchSize {
		end := i + batchSize
		if end > len(edgeBatch) {
			end = len(edgeBatch)
		}
		if err := stream.Send(&pb.ScanResponse{Edges: edgeBatch[i:end]}); err != nil {
			return err
		}
	}

	return errors.Join(scanErrors...)
}

// resolveRegions maps the configured region to an explicit scan list.
//   - "" or "default": ambient SDK default (single scan, no region override)
//   - "all": every region enabled for the account
//   - "us-east-1,eu-west-1": exactly the listed regions
func resolveRegions(ctx context.Context, client *aws.Client, region string) ([]string, error) {
	region = strings.TrimSpace(region)
	if region == "" || region == "default" {
		return nil, nil
	}

	parts := strings.Split(region, ",")
	var explicit []string
	all := false
	for _, p := range parts {
		p = strings.TrimSpace(p)
		switch p {
		case "":
			continue
		case "all", "*":
			all = true
		default:
			explicit = append(explicit, p)
		}
	}

	if all {
		regions, err := client.ListRegions(ctx)
		if err != nil {
			return nil, fmt.Errorf("aws plugin: list regions: %w", err)
		}
		if len(regions) == 0 {
			return nil, fmt.Errorf("aws plugin: no enabled regions returned")
		}
		return regions, nil
	}
	if len(explicit) == 0 {
		return nil, nil
	}
	return explicit, nil
}

// scanRegion runs every service scanner against one regional config and
// attaches provider metrics for the nodes discovered there.
func scanRegion(ctx context.Context, cfg sdkaws.Config, c *aws.Collector, logger *slog.Logger) []error {
	ec2Scanner := aws.NewEC2Scanner(cfg, c)
	s3Scanner := aws.NewS3Scanner(cfg, c, logger)
	rdsScanner := aws.NewRDSScanner(cfg, c)
	eksScanner := aws.NewEKSScanner(cfg, c, logger)
	natScanner := aws.NewNATScanner(cfg, c)
	eipScanner := aws.NewEIPScanner(cfg, c)
	albScanner := aws.NewALBScanner(cfg, c)
	vpcepScanner := aws.NewVpcEndpointScanner(cfg, c)
	ecsScanner := aws.NewECSScanner(cfg, c, logger)
	elasticacheScanner := aws.NewElasticacheScanner(cfg, c, logger)
	redshiftScanner := aws.NewRedshiftScanner(cfg, c, logger)
	dynamoScanner := aws.NewDynamoDBScanner(cfg, c)
	lambdaScanner := aws.NewLambdaScanner(cfg, c)

	scanners := []struct {
		name string
		fn   func(context.Context) error
	}{
		{"EC2Instances", ec2Scanner.ScanInstances},
		{"EC2Volumes", ec2Scanner.ScanVolumes},
		{"EC2Snapshots", func(ctx context.Context) error { return ec2Scanner.ScanSnapshots(ctx, "self") }},
		{"EC2Images", ec2Scanner.ScanImages},
		{"NATGateways", natScanner.ScanNATGateways},
		{"ElasticIPs", eipScanner.ScanAddresses},
		{"ALBs", albScanner.ScanALBs},
		{"VpcEndpoints", vpcepScanner.ScanEndpoints},
		{"S3Buckets", s3Scanner.ScanBuckets},
		{"RDSInstances", rdsScanner.ScanInstances},
		{"EKSClusters", eksScanner.ScanClusters},
		{"ECSClusters", ecsScanner.ScanClusters},
		{"ElasticacheClusters", elasticacheScanner.ScanClusters},
		{"RedshiftClusters", redshiftScanner.ScanClusters},
		{"DynamoDBTables", dynamoScanner.ScanTables},
		{"LambdaFunctions", lambdaScanner.ScanFunctions},
	}

	var scanErrors []error
	for _, sc := range scanners {
		if err := sc.fn(ctx); err != nil {
			logger.Warn("Scanner warning", "scanner", sc.name, "error", err)
			scanErrors = append(scanErrors, fmt.Errorf("%s: %w", sc.name, err))
		}
	}

	// Attach provider-specific metrics as generic node properties so the core's
	// CEL rules can evaluate them.
	aws.Enrich(ctx, cfg, c)
	nodes, edges := c.Stats()
	logger.Info("AWS region complete", "region", cfg.Region, "nodes", nodes, "edges", edges, "warnings", len(scanErrors))

	return scanErrors
}
