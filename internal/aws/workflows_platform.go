// SPDX-License-Identifier: MIT
// Copyright 2024-2026 CloudSlash Contributors

package aws

import (
	"context"
	"fmt"
	"strings"

	pb "github.com/DrSkyle/cloudslash-plugin-sdk/shared/proto"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/autoscaling"
	"github.com/aws/aws-sdk-go-v2/service/backup"
	"github.com/aws/aws-sdk-go-v2/service/cloudtrail"
	cognito "github.com/aws/aws-sdk-go-v2/service/cognitoidentityprovider"
	"github.com/aws/aws-sdk-go-v2/service/eventbridge"
	"github.com/aws/aws-sdk-go-v2/service/glue"
	"github.com/aws/aws-sdk-go-v2/service/kinesis"
	"github.com/aws/aws-sdk-go-v2/service/opensearch"
	"github.com/aws/aws-sdk-go-v2/service/sagemaker"
	smtypes "github.com/aws/aws-sdk-go-v2/service/sagemaker/types"
	"github.com/aws/aws-sdk-go-v2/service/sfn"
	"github.com/aws/aws-sdk-go-v2/service/ssm"
)

// PlatformExtendedScanner collects Step Functions, EventBridge, Kinesis,
// Auto Scaling Groups, OpenSearch, SageMaker, CloudTrail, Glue, Backup, SSM,
// and Cognito.
type PlatformExtendedScanner struct {
	SFN        *sfn.Client
	EB         *eventbridge.Client
	Kinesis    *kinesis.Client
	ASG        *autoscaling.Client
	OpenSearch *opensearch.Client
	SageMaker  *sagemaker.Client
	CloudTrail *cloudtrail.Client
	Glue       *glue.Client
	Backup     *backup.Client
	SSM        *ssm.Client
	Cognito    *cognito.Client
	Graph      *Collector
	Region     string
}

func NewPlatformExtendedScanner(cfg aws.Config, g *Collector) *PlatformExtendedScanner {
	return &PlatformExtendedScanner{
		SFN:        sfn.NewFromConfig(cfg),
		EB:         eventbridge.NewFromConfig(cfg),
		Kinesis:    kinesis.NewFromConfig(cfg),
		ASG:        autoscaling.NewFromConfig(cfg),
		OpenSearch: opensearch.NewFromConfig(cfg),
		SageMaker:  sagemaker.NewFromConfig(cfg),
		CloudTrail: cloudtrail.NewFromConfig(cfg),
		Glue:       glue.NewFromConfig(cfg),
		Backup:     backup.NewFromConfig(cfg),
		SSM:        ssm.NewFromConfig(cfg),
		Cognito:    cognito.NewFromConfig(cfg),
		Graph:      g,
		Region:     cfg.Region,
	}
}

func (s *PlatformExtendedScanner) ScanStepFunctions(ctx context.Context) error {
	acct := s.Graph.AccountID()
	p := sfn.NewListStateMachinesPaginator(s.SFN, &sfn.ListStateMachinesInput{})
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return fmt.Errorf("list step functions: %w", err)
		}
		for _, sm := range page.StateMachines {
			name := aws.ToString(sm.Name)
			if name == "" {
				continue
			}
			smCRN := toCRN(s.Region, acct, "states", "state-machine", name)
			s.Graph.AddNode(smCRN, map[string]interface{}{
				"name":   name,
				"ARN":    aws.ToString(sm.StateMachineArn),
				"Type":   string(sm.Type),
				"Traits": []string{"trait:workflow"},
			})
		}
	}
	return nil
}

func (s *PlatformExtendedScanner) ScanEventBridge(ctx context.Context) error {
	acct := s.Graph.AccountID()
	out, err := s.EB.ListEventBuses(ctx, &eventbridge.ListEventBusesInput{})
	if err != nil {
		return fmt.Errorf("list eventbridge buses: %w", err)
	}
	for _, bus := range out.EventBuses {
		name := aws.ToString(bus.Name)
		if name == "" {
			continue
		}
		busCRN := toCRN(s.Region, acct, "events", "event-bus", name)
		s.Graph.AddNode(busCRN, map[string]interface{}{
			"name":   name,
			"ARN":    aws.ToString(bus.Arn),
			"Traits": []string{"trait:messaging", "trait:workflow"},
		})
	}
	return nil
}

func (s *PlatformExtendedScanner) ScanKinesisStreams(ctx context.Context) error {
	acct := s.Graph.AccountID()
	p := kinesis.NewListStreamsPaginator(s.Kinesis, &kinesis.ListStreamsInput{})
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return fmt.Errorf("list kinesis streams: %w", err)
		}
		for _, name := range page.StreamNames {
			if name == "" {
				continue
			}
			stCRN := toCRN(s.Region, acct, "kinesis", "stream", name)
			cost := 11.0
			props := map[string]interface{}{
				"name":   name,
				"Traits": []string{"trait:streaming", "trait:billable"},
			}
			if sum, sErr := s.Kinesis.DescribeStreamSummary(ctx, &kinesis.DescribeStreamSummaryInput{StreamName: aws.String(name)}); sErr == nil && sum.StreamDescriptionSummary != nil {
				sd := sum.StreamDescriptionSummary
				shards := aws.ToInt32(sd.OpenShardCount)
				if shards > 0 {
					cost = float64(shards) * 11.0
				}
				props["Status"] = string(sd.StreamStatus)
				props["OpenShardCount"] = shards
				props["RetentionHours"] = aws.ToInt32(sd.RetentionPeriodHours)
			}
			s.Graph.AddNodeWithCost(stCRN, cost, props)
		}
	}
	return nil
}

func (s *PlatformExtendedScanner) ScanAutoScalingGroups(ctx context.Context) error {
	acct := s.Graph.AccountID()
	p := autoscaling.NewDescribeAutoScalingGroupsPaginator(s.ASG, &autoscaling.DescribeAutoScalingGroupsInput{})
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return fmt.Errorf("describe auto scaling groups: %w", err)
		}
		for _, g := range page.AutoScalingGroups {
			name := aws.ToString(g.AutoScalingGroupName)
			if name == "" {
				continue
			}
			asgCRN := toCRN(s.Region, acct, "autoscaling", "auto-scaling-group", name)
			desired := aws.ToInt32(g.DesiredCapacity)
			s.Graph.AddNode(asgCRN, map[string]interface{}{
				"name":            name,
				"MinSize":         aws.ToInt32(g.MinSize),
				"MaxSize":         aws.ToInt32(g.MaxSize),
				"DesiredCapacity": desired,
				"InstanceCount":   len(g.Instances),
				"Traits":          []string{"trait:compute"},
			})
			for _, inst := range g.Instances {
				if iid := aws.ToString(inst.InstanceId); iid != "" {
					s.Graph.AddTypedEdge(asgCRN, toCRN(s.Region, acct, "ec2", "instance", iid), EdgeTypeContains, 100)
				}
			}
			if desired == 0 && len(g.Instances) == 0 {
				s.Graph.AddFinding(&pb.Finding{
					Crn:             asgCRN,
					IsWaste:         true,
					RiskScore:       25,
					Reason:          fmt.Sprintf("Auto Scaling Group %s has DesiredCapacity=0 and 0 running instances", name),
					SuggestedAction: "review",
				})
			}
		}
	}
	return nil
}

func (s *PlatformExtendedScanner) ScanOpenSearchDomains(ctx context.Context) error {
	acct := s.Graph.AccountID()
	out, err := s.OpenSearch.ListDomainNames(ctx, &opensearch.ListDomainNamesInput{})
	if err != nil {
		return fmt.Errorf("list opensearch domains: %w", err)
	}
	for _, d := range out.DomainNames {
		name := aws.ToString(d.DomainName)
		if name == "" {
			continue
		}
		domCRN := toCRN(s.Region, acct, "opensearch", "domain", name)
		var cost float64
		props := map[string]interface{}{
			"name":       name,
			"EngineType": string(d.EngineType),
			"Traits":     []string{"trait:search", "trait:database", "trait:billable"},
		}
		if desc, dErr := s.OpenSearch.DescribeDomain(ctx, &opensearch.DescribeDomainInput{DomainName: d.DomainName}); dErr == nil && desc.DomainStatus != nil {
			ds := desc.DomainStatus
			props["EngineVersion"] = aws.ToString(ds.EngineVersion)
			if ds.ClusterConfig != nil {
				it := string(ds.ClusterConfig.InstanceType)
				cnt := aws.ToInt32(ds.ClusterConfig.InstanceCount)
				if cnt <= 0 {
					cnt = 1
				}
				cost = EstimateInstanceMonthlyCost(it) * float64(cnt) * 1.4
				props["InstanceType"] = it
				props["InstanceCount"] = cnt
			}
			if ds.VPCOptions != nil {
				if vpcID := aws.ToString(ds.VPCOptions.VPCId); vpcID != "" {
					s.Graph.AddTypedEdge(toCRN(s.Region, acct, "ec2", "vpc", vpcID), domCRN, EdgeTypeContains, 100)
				}
			}
		}
		s.Graph.AddNodeWithCost(domCRN, cost, props)
	}
	return nil
}

func (s *PlatformExtendedScanner) ScanSageMaker(ctx context.Context) error {
	acct := s.Graph.AccountID()
	// 1. Notebook instances (frequent silent GPU cost leak!)
	nbPag := sagemaker.NewListNotebookInstancesPaginator(s.SageMaker, &sagemaker.ListNotebookInstancesInput{})
	for nbPag.HasMorePages() {
		page, err := nbPag.NextPage(ctx)
		if err != nil {
			return fmt.Errorf("list sagemaker notebooks: %w", err)
		}
		for _, nb := range page.NotebookInstances {
			name := aws.ToString(nb.NotebookInstanceName)
			if name == "" {
				continue
			}
			it := string(nb.InstanceType)
			cost := EstimateInstanceMonthlyCost(it) * 1.25
			nbCRN := toCRN(s.Region, acct, "sagemaker", "notebook-instance", name)
			s.Graph.AddNodeWithCost(nbCRN, cost, map[string]interface{}{
				"name":         name,
				"InstanceType": it,
				"Status":       string(nb.NotebookInstanceStatus),
				"Traits":       []string{"trait:ai", "trait:compute", "trait:billable"},
			})
			if nb.NotebookInstanceStatus == smtypes.NotebookInstanceStatusInService {
				s.Graph.AddFinding(&pb.Finding{
					Crn:                 nbCRN,
					IsWaste:             true,
					RiskScore:           60,
					Reason:              fmt.Sprintf("SageMaker notebook %s (%s) is InService — verify it isn't left running idle", name, it),
					SuggestedAction:     "stop",
					ProjectedSavingsUsd: cost,
				})
			}
		}
	}

	// 2. Live SageMaker inference endpoints
	epPag := sagemaker.NewListEndpointsPaginator(s.SageMaker, &sagemaker.ListEndpointsInput{})
	for epPag.HasMorePages() {
		page, err := epPag.NextPage(ctx)
		if err != nil {
			return fmt.Errorf("list sagemaker endpoints: %w", err)
		}
		for _, ep := range page.Endpoints {
			name := aws.ToString(ep.EndpointName)
			if name == "" {
				continue
			}
			epCRN := toCRN(s.Region, acct, "sagemaker", "endpoint", name)
			s.Graph.AddNodeWithCost(epCRN, 150.0, map[string]interface{}{
				"name":   name,
				"Status": string(ep.EndpointStatus),
				"Traits": []string{"trait:ai", "trait:compute", "trait:billable"},
			})
		}
	}
	return nil
}

func (s *PlatformExtendedScanner) ScanCloudTrail(ctx context.Context) error {
	acct := s.Graph.AccountID()
	out, err := s.CloudTrail.DescribeTrails(ctx, &cloudtrail.DescribeTrailsInput{IncludeShadowTrails: aws.Bool(false)})
	if err != nil {
		return fmt.Errorf("describe cloudtrail trails: %w", err)
	}
	for _, tr := range out.TrailList {
		name := aws.ToString(tr.Name)
		if name == "" {
			continue
		}
		trCRN := toCRN(s.Region, acct, "cloudtrail", "trail", name)
		logging := true
		if st, sErr := s.CloudTrail.GetTrailStatus(ctx, &cloudtrail.GetTrailStatusInput{Name: tr.TrailARN}); sErr == nil {
			logging = aws.ToBool(st.IsLogging)
		}
		s.Graph.AddNode(trCRN, map[string]interface{}{
			"name":               name,
			"IsMultiRegionTrail": aws.ToBool(tr.IsMultiRegionTrail),
			"LogFileValidation":  aws.ToBool(tr.LogFileValidationEnabled),
			"IsLogging":          logging,
			"S3BucketName":       aws.ToString(tr.S3BucketName),
			"Traits":             []string{"trait:security", "trait:audit"},
		})
		if bucket := aws.ToString(tr.S3BucketName); bucket != "" {
			s.Graph.AddTypedEdge(trCRN, toCRN("global", acct, "s3", "bucket", bucket), EdgeTypeFlowsTo, 100)
		}
		if !logging {
			s.Graph.AddFinding(&pb.Finding{
				Crn:             trCRN,
				IsWaste:         false,
				RiskScore:       90,
				Reason:          fmt.Sprintf("CloudTrail trail %s is NOT logging", name),
				SuggestedAction: "review",
			})
		}
	}
	return nil
}

func (s *PlatformExtendedScanner) ScanGlue(ctx context.Context) error {
	acct := s.Graph.AccountID()
	p := glue.NewGetJobsPaginator(s.Glue, &glue.GetJobsInput{})
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return fmt.Errorf("list glue jobs: %w", err)
		}
		for _, job := range page.Jobs {
			name := aws.ToString(job.Name)
			if name == "" {
				continue
			}
			jobCRN := toCRN(s.Region, acct, "glue", "job", name)
			s.Graph.AddNode(jobCRN, map[string]interface{}{
				"name":        name,
				"GlueVersion": aws.ToString(job.GlueVersion),
				"WorkerType":  string(job.WorkerType),
				"Workers":     aws.ToInt32(job.NumberOfWorkers),
				"Traits":      []string{"trait:data", "trait:etl"},
			})
			if role := aws.ToString(job.Role); role != "" {
				parts := strings.Split(role, "/")
				s.Graph.AddTypedEdge(jobCRN, toCRN("global", acct, "iam", "role", parts[len(parts)-1]), EdgeTypeGrants, 100)
			}
		}
	}
	return nil
}

func (s *PlatformExtendedScanner) ScanBackupVaults(ctx context.Context) error {
	acct := s.Graph.AccountID()
	p := backup.NewListBackupVaultsPaginator(s.Backup, &backup.ListBackupVaultsInput{})
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return fmt.Errorf("list backup vaults: %w", err)
		}
		for _, v := range page.BackupVaultList {
			name := aws.ToString(v.BackupVaultName)
			if name == "" {
				continue
			}
			vCRN := toCRN(s.Region, acct, "backup", "vault", name)
			s.Graph.AddNode(vCRN, map[string]interface{}{
				"name":           name,
				"RecoveryPoints": v.NumberOfRecoveryPoints,
				"Locked":         aws.ToBool(v.Locked),
				"Traits":         []string{"trait:backup", "trait:storage"},
			})
		}
	}
	return nil
}

func (s *PlatformExtendedScanner) ScanSSMParameters(ctx context.Context) error {
	acct := s.Graph.AccountID()
	p := ssm.NewDescribeParametersPaginator(s.SSM, &ssm.DescribeParametersInput{})
	count := 0
	for p.HasMorePages() && count < 500 {
		page, err := p.NextPage(ctx)
		if err != nil {
			return fmt.Errorf("describe ssm parameters: %w", err)
		}
		for _, param := range page.Parameters {
			name := aws.ToString(param.Name)
			if name == "" {
				continue
			}
			count++
			pCRN := toCRN(s.Region, acct, "ssm", "parameter", strings.TrimPrefix(name, "/"))
			cost := 0.0
			if string(param.Tier) == "Advanced" {
				cost = 0.05
			}
			s.Graph.AddNodeWithCost(pCRN, cost, map[string]interface{}{
				"name":   name,
				"Type":   string(param.Type),
				"Tier":   string(param.Tier),
				"Traits": []string{"trait:config"},
			})
		}
	}
	return nil
}

func (s *PlatformExtendedScanner) ScanCognitoUserPools(ctx context.Context) error {
	acct := s.Graph.AccountID()
	p := cognito.NewListUserPoolsPaginator(s.Cognito, &cognito.ListUserPoolsInput{MaxResults: aws.Int32(60)})
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return fmt.Errorf("list cognito user pools: %w", err)
		}
		for _, up := range page.UserPools {
			id := aws.ToString(up.Id)
			if id == "" {
				continue
			}
			upCRN := toCRN(s.Region, acct, "cognito", "user-pool", id)
			s.Graph.AddNode(upCRN, map[string]interface{}{
				"name":   nonEmpty(aws.ToString(up.Name), id),
				"Status": string(up.Status),
				"Traits": []string{"trait:identity"},
			})
		}
	}
	return nil
}
