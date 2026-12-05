// SPDX-License-Identifier: MIT
// Copyright 2024-2026 CloudSlash Contributors

// Package scan orchestrates the deep, fault-isolated AWS provider scan: it
// verifies STS identity, runs global services once and regional services
// concurrently with per-collector panic/timeout/error isolation, computes cost
// estimates & provider findings, and streams nodes, edges, and findings to Core.
package scan

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"time"

	aws "github.com/DrSkyle/cloudslash-plugin-aws/internal/aws"
	"github.com/DrSkyle/cloudslash-plugin-sdk/shared/crn"
	pb "github.com/DrSkyle/cloudslash-plugin-sdk/shared/proto"
	sdkaws "github.com/aws/aws-sdk-go-v2/aws"
)

// Run executes a full fault-isolated scan across 36+ AWS services and streams
// normalized nodes, edges, and findings back to CloudSlash Core.
func Run(ctx context.Context, config map[string]string, stream pb.Provider_ScanServer) error {
	region := config["region"]
	profile := config["profile"]

	logger := slog.Default().With("component", "aws-plugin")

	client, err := aws.NewClient(ctx, region, profile, false, logger)
	if err != nil {
		return fmt.Errorf("aws plugin: client init: %w", err)
	}

	// Fail fast with one actionable message if credentials are invalid/expired.
	accountID, err := client.VerifyIdentity(ctx)
	if err != nil {
		return fmt.Errorf("aws credentials are not usable: %v — reauthenticate (e.g. `aws sso login`) and retry", err)
	}

	c := aws.NewCollector()
	c.SetAccountID(accountID)

	regions, err := resolveRegions(ctx, client, region)
	if err != nil {
		return err
	}

	// 1. Run global AWS services ONCE per account (never duplicated per region).
	globalTasks := buildGlobalTasks(client, c, logger)
	totalOK, totalFail := runIsolated(ctx, globalTasks, c, logger, 6)

	// 2. Run all regional AWS services across each target region.
	if len(regions) == 0 {
		ok, fail := scanRegion(ctx, client.Config, c, logger)
		totalOK += ok
		totalFail += fail
	} else {
		for _, r := range regions {
			logger.Info("Scanning AWS region", "region", r)
			ok, fail := scanRegion(ctx, client.GetConfigForRegion(r), c, logger)
			totalOK += ok
			totalFail += fail
		}
	}

	// 3. Populate cost estimates & provider-side waste/security findings across all nodes.
	aws.EstimateCollectedCostsAndFindings(c)

	// Record an account anchor node carrying scoped collector diagnostics so Core's
	// TUI Inspector & MCP can display per-service scan coverage & fault-isolation health.
	diagSummary := make([]string, 0)
	for _, d := range c.Diagnostics() {
		if d.Status != "ok" {
			diagSummary = append(diagSummary, fmt.Sprintf("%s(%s:%s)", d.Name, d.Region, d.Status))
		}
	}
	acctProps := map[string]interface{}{
		"name":            "aws-account-" + accountID,
		"AccountId":       accountID,
		"CollectorsOK":    totalOK,
		"CollectorsWarn":  totalFail,
		"RegionsScanned":  strings.Join(regions, ","),
		"FaultIsolated":   true,
		"PluginVersion":   "2.3.2",
		"Traits":          []string{"trait:account"},
	}
	if len(diagSummary) > 0 {
		acctProps["ScopedWarnings"] = strings.Join(diagSummary, ", ")
	}
	c.AddNode(crn.New("aws", "global", "account", "aws-account", accountID, accountID).String(), acctProps)

	nodesCount, edgesCount := c.Stats()
	findingsBatch := c.Findings()
	logger.Info("AWS scan complete",
		"account", accountID,
		"nodes", nodesCount,
		"edges", edgesCount,
		"findings", len(findingsBatch),
		"collectors_ok", totalOK,
		"collectors_warn", totalFail,
	)

	// 4. Stream nodes, edges, and findings in batches of 50.
	const batchSize = 50
	nodeBatch := c.Nodes()
	for i := 0; i < len(nodeBatch); i += batchSize {
		end := min(i+batchSize, len(nodeBatch))
		if err := stream.Send(&pb.ScanResponse{Nodes: nodeBatch[i:end]}); err != nil {
			return err
		}
	}

	edgeBatch := c.Edges()
	for i := 0; i < len(edgeBatch); i += batchSize {
		end := min(i+batchSize, len(edgeBatch))
		if err := stream.Send(&pb.ScanResponse{Edges: edgeBatch[i:end]}); err != nil {
			return err
		}
	}

	for i := 0; i < len(findingsBatch); i += batchSize {
		end := min(i+batchSize, len(findingsBatch))
		if err := stream.Send(&pb.ScanResponse{Findings: findingsBatch[i:end]}); err != nil {
			return err
		}
	}

	// Fault-isolation guarantee: if at least one collector succeeded, return nil so
	// an IAM denial or AWS API change on a single service never breaks the whole scan.
	if totalOK == 0 && totalFail > 0 {
		return fmt.Errorf("aws plugin: all %d service collectors failed (check IAM permissions or connectivity)", totalFail)
	}
	return nil
}

func buildGlobalTasks(client *aws.Client, c *aws.Collector, logger *slog.Logger) []CollectorTask {
	// CloudFront & WAFv2 CloudFront control planes live in us-east-1.
	usEastCfg := client.GetConfigForRegion("us-east-1")

	s3Scanner := aws.NewS3Scanner(client.Config, c, logger)
	deepGlobal := aws.NewDeepOpsScanner(usEastCfg, c)
	iamScanner := aws.NewIAMScanner(usEastCfg, c)
	r53Scanner := aws.NewRoute53Scanner(usEastCfg, c)
	edgeScanner := aws.NewEdgeAPIGWScanner(usEastCfg, c)
	wafGlobal := aws.NewWAFv2Scanner(usEastCfg, c)

	return []CollectorTask{
		{Name: "S3Buckets", Service: "s3", Region: "global", Timeout: 60 * time.Second, Fn: s3Scanner.ScanBuckets},
		{Name: "S3PublicAccessPosture", Service: "s3", Region: "global", Timeout: 60 * time.Second, Fn: deepGlobal.ScanS3PublicAccessPosture},
		{Name: "IAMUsers", Service: "iam", Region: "global", Timeout: 60 * time.Second, Fn: iamScanner.ScanUsers},
		{Name: "IAMRoles", Service: "iam", Region: "global", Timeout: 45 * time.Second, Fn: iamScanner.ScanRoles},
		{Name: "IAMPolicies", Service: "iam", Region: "global", Timeout: 45 * time.Second, Fn: iamScanner.ScanPolicies},
		{Name: "Route53HostedZones", Service: "route53", Region: "global", Timeout: 45 * time.Second, Fn: r53Scanner.ScanHostedZones},
		{Name: "Route53HealthChecks", Service: "route53", Region: "global", Timeout: 45 * time.Second, Fn: r53Scanner.ScanHealthChecks},
		{Name: "CloudFrontDistributions", Service: "cloudfront", Region: "global", Timeout: 45 * time.Second, Fn: edgeScanner.ScanCloudFrontDistributions},
		{Name: "WAFv2CloudFrontWebACLs", Service: "wafv2", Region: "global", Timeout: 45 * time.Second, Fn: wafGlobal.ScanCloudFrontWebACLs},
	}
}

// scanRegion runs all regional AWS collectors concurrently with full per-service
// fault isolation, followed by fail-open CloudWatch metric enrichment.
func scanRegion(ctx context.Context, cfg sdkaws.Config, c *aws.Collector, logger *slog.Logger) (int, int) {
	r := cfg.Region
	if r == "" {
		r = "default"
	}

	ec2Scanner := aws.NewEC2Scanner(cfg, c)
	vpcScanner := aws.NewVPCNetworkScanner(cfg, c)
	rdsScanner := aws.NewRDSScanner(cfg, c)
	rdsExt := aws.NewRDSExtendedScanner(cfg, c)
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
	wafScanner := aws.NewWAFv2Scanner(cfg, c)
	cwLogsScanner := aws.NewCloudWatchLogsScanner(cfg, c)
	msgScanner := aws.NewMessagingScanner(cfg, c)
	secScanner := aws.NewSecurityCryptoScanner(cfg, c)
	csScanner := aws.NewContainersStorageScanner(cfg, c)
	edgeScanner := aws.NewEdgeAPIGWScanner(cfg, c)
	platScanner := aws.NewPlatformExtendedScanner(cfg, c)
	deepScanner := aws.NewDeepOpsScanner(cfg, c)

	tasks := []CollectorTask{
		// Core Compute & Storage (EC2/EBS)
		{Name: "EC2Instances", Service: "ec2", Region: r, Fn: ec2Scanner.ScanInstances},
		{Name: "EC2Volumes", Service: "ec2", Region: r, Fn: ec2Scanner.ScanVolumes},
		{Name: "EC2Snapshots", Service: "ec2", Region: r, Fn: func(ctx context.Context) error { return ec2Scanner.ScanSnapshots(ctx, "self") }},
		{Name: "EC2Images", Service: "ec2", Region: r, Fn: ec2Scanner.ScanImages},
		{Name: "EC2LaunchTemplates", Service: "ec2", Region: r, Fn: deepScanner.ScanLaunchTemplates},
		{Name: "EC2NetworkInterfaces", Service: "ec2", Region: r, Fn: deepScanner.ScanNetworkInterfaces},
		{Name: "AutoScalingGroups", Service: "autoscaling", Region: r, Fn: platScanner.ScanAutoScalingGroups},

		// Deep VPC & Networking
		{Name: "VPCs", Service: "ec2", Region: r, Fn: vpcScanner.ScanVPCs},
		{Name: "Subnets", Service: "ec2", Region: r, Fn: vpcScanner.ScanSubnets},
		{Name: "SecurityGroups", Service: "ec2", Region: r, Fn: vpcScanner.ScanSecurityGroups},
		{Name: "InternetGateways", Service: "ec2", Region: r, Fn: vpcScanner.ScanInternetGateways},
		{Name: "RouteTables", Service: "ec2", Region: r, Fn: vpcScanner.ScanRouteTables},
		{Name: "TransitGateways", Service: "ec2", Region: r, Fn: vpcScanner.ScanTransitGateways},
		{Name: "NATGateways", Service: "ec2", Region: r, Fn: natScanner.ScanNATGateways},
		{Name: "ElasticIPs", Service: "ec2", Region: r, Fn: eipScanner.ScanAddresses},
		{Name: "ALBs", Service: "elbv2", Region: r, Fn: albScanner.ScanALBs},
		{Name: "ELBv2TargetGroups", Service: "elbv2", Region: r, Fn: deepScanner.ScanTargetGroups},
		{Name: "VpcEndpoints", Service: "ec2", Region: r, Fn: vpcepScanner.ScanEndpoints},

		// Databases & Analytics
		{Name: "RDSInstances", Service: "rds", Region: r, Fn: rdsScanner.ScanInstances},
		{Name: "RDSClusters", Service: "rds", Region: r, Fn: rdsExt.ScanClusters},
		{Name: "RDSManualSnapshots", Service: "rds", Region: r, Fn: rdsExt.ScanManualSnapshots},
		{Name: "DynamoDBTables", Service: "dynamodb", Region: r, Fn: dynamoScanner.ScanTables},
		{Name: "ElasticacheClusters", Service: "elasticache", Region: r, Fn: elasticacheScanner.ScanClusters},
		{Name: "RedshiftClusters", Service: "redshift", Region: r, Fn: redshiftScanner.ScanClusters},
		{Name: "OpenSearchDomains", Service: "opensearch", Region: r, Fn: platScanner.ScanOpenSearchDomains},
		{Name: "GlueJobs", Service: "glue", Region: r, Fn: platScanner.ScanGlue},

		// Containers & Serverless
		{Name: "EKSClusters", Service: "eks", Region: r, Fn: eksScanner.ScanClusters},
		{Name: "ECSClusters", Service: "ecs", Region: r, Fn: ecsScanner.ScanClusters},
		{Name: "ECRRepositories", Service: "ecr", Region: r, Fn: csScanner.ScanECRRepositories},
		{Name: "EFSFileSystems", Service: "efs", Region: r, Fn: csScanner.ScanEFSFileSystems},
		{Name: "LambdaFunctions", Service: "lambda", Region: r, Fn: lambdaScanner.ScanFunctions},
		{Name: "APIGatewayREST", Service: "apigateway", Region: r, Fn: edgeScanner.ScanAPIGatewayREST},
		{Name: "APIGatewayHTTP", Service: "apigatewayv2", Region: r, Fn: edgeScanner.ScanAPIGatewayHTTP},
		{Name: "StepFunctions", Service: "states", Region: r, Fn: platScanner.ScanStepFunctions},
		{Name: "EventBridge", Service: "events", Region: r, Fn: platScanner.ScanEventBridge},

		// Messaging & Streaming
		{Name: "SQSQueues", Service: "sqs", Region: r, Fn: msgScanner.ScanSQSQueues},
		{Name: "SNSTopics", Service: "sns", Region: r, Fn: msgScanner.ScanSNSTopics},
		{Name: "KinesisStreams", Service: "kinesis", Region: r, Fn: platScanner.ScanKinesisStreams},

		// Security, Crypto, Audit & Identity
		{Name: "WAFv2RegionalWebACLs", Service: "wafv2", Region: r, Fn: wafScanner.ScanRegionalWebACLs},
		{Name: "GuardDutyDetectors", Service: "guardduty", Region: r, Fn: deepScanner.ScanGuardDuty},
		{Name: "SecretsManager", Service: "secretsmanager", Region: r, Fn: secScanner.ScanSecrets},
		{Name: "KMSKeys", Service: "kms", Region: r, Fn: secScanner.ScanKMSKeys},
		{Name: "ACMCertificates", Service: "acm", Region: r, Fn: edgeScanner.ScanACMCertificates},
		{Name: "CloudTrail", Service: "cloudtrail", Region: r, Fn: platScanner.ScanCloudTrail},
		{Name: "CognitoUserPools", Service: "cognito", Region: r, Fn: platScanner.ScanCognitoUserPools},

		// Observability, IaC, AI/ML, Backup & Config
		{Name: "CloudFormationStacks", Service: "cloudformation", Region: r, Fn: deepScanner.ScanCloudFormationStacks},
		{Name: "CloudWatchLogGroups", Service: "logs", Region: r, Fn: cwLogsScanner.ScanLogGroups},
		{Name: "CloudWatchAlarms", Service: "cloudwatch", Region: r, Fn: cwLogsScanner.ScanAlarms},
		{Name: "SageMaker", Service: "sagemaker", Region: r, Fn: platScanner.ScanSageMaker},
		{Name: "BackupVaults", Service: "backup", Region: r, Fn: platScanner.ScanBackupVaults},
		{Name: "SSMParameters", Service: "ssm", Region: r, Fn: platScanner.ScanSSMParameters},
	}

	okCount, failCount := runIsolated(ctx, tasks, c, logger, 8)

	// Fail-open metric enrichment (also panic-safe).
	func() {
		defer func() {
			if rec := recover(); rec != nil {
				logger.Warn("Recovered panic in metric enricher", "region", r, "panic", rec)
			}
		}()
		aws.Enrich(ctx, cfg, c)
	}()

	nodes, edges := c.Stats()
	logger.Info("AWS region complete", "region", r, "nodes", nodes, "edges", edges, "ok", okCount, "warnings", failCount)
	return okCount, failCount
}

// resolveRegions maps the configured region to an explicit scan list.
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
