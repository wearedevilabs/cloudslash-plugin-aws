// SPDX-License-Identifier: MIT
// Copyright 2024-2026 CloudSlash Contributors

package aws

import (
	"context"
	"fmt"

	pb "github.com/DrSkyle/cloudslash-plugin-sdk/shared/proto"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatch"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs"
)

// CloudWatchLogsScanner collects CloudWatch Log Groups and Alarms.
type CloudWatchLogsScanner struct {
	LogsClient *cloudwatchlogs.Client
	CWClient   *cloudwatch.Client
	Graph      *Collector
	Region     string
}

func NewCloudWatchLogsScanner(cfg aws.Config, g *Collector) *CloudWatchLogsScanner {
	return &CloudWatchLogsScanner{
		LogsClient: cloudwatchlogs.NewFromConfig(cfg),
		CWClient:   cloudwatch.NewFromConfig(cfg),
		Graph:      g,
		Region:     cfg.Region,
	}
}

func (s *CloudWatchLogsScanner) ScanLogGroups(ctx context.Context) error {
	acct := s.Graph.AccountID()
	p := cloudwatchlogs.NewDescribeLogGroupsPaginator(s.LogsClient, &cloudwatchlogs.DescribeLogGroupsInput{})
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return fmt.Errorf("describe log groups: %w", err)
		}
		for _, lg := range page.LogGroups {
			name := aws.ToString(lg.LogGroupName)
			if name == "" {
				continue
			}
			storedBytes := aws.ToInt64(lg.StoredBytes)
			storedGB := float64(storedBytes) / (1024 * 1024 * 1024)
			cost := storedGB * 0.03
			retention := aws.ToInt32(lg.RetentionInDays)

			lgCRN := toCRN(s.Region, acct, "logs", "log-group", name)
			s.Graph.AddNodeWithCost(lgCRN, cost, map[string]interface{}{
				"name":            name,
				"StoredBytes":     storedBytes,
				"StoredGB":        storedGB,
				"RetentionInDays": retention,
				"NeverExpire":     lg.RetentionInDays == nil,
				"KmsKeyId":        aws.ToString(lg.KmsKeyId),
				"Traits":          []string{"trait:observability", "trait:storage", "trait:billable"},
			})
			if lg.RetentionInDays == nil {
				s.Graph.AddFinding(&pb.Finding{
					Crn:                 lgCRN,
					IsWaste:             true,
					RiskScore:           45,
					Reason:              fmt.Sprintf("CloudWatch Log Group %s has no retention policy (Never Expire, %.2f GB stored)", name, storedGB),
					SuggestedAction:     "shrink",
					ProjectedSavingsUsd: cost * 0.7,
				})
			}
		}
	}
	return nil
}

func (s *CloudWatchLogsScanner) ScanAlarms(ctx context.Context) error {
	acct := s.Graph.AccountID()
	p := cloudwatch.NewDescribeAlarmsPaginator(s.CWClient, &cloudwatch.DescribeAlarmsInput{})
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return fmt.Errorf("describe cloudwatch alarms: %w", err)
		}
		for _, al := range page.MetricAlarms {
			name := aws.ToString(al.AlarmName)
			if name == "" {
				continue
			}
			alCRN := toCRN(s.Region, acct, "cloudwatch", "alarm", name)
			state := string(al.StateValue)
			s.Graph.AddNodeWithCost(alCRN, 0.10, map[string]interface{}{
				"name":       name,
				"State":      state,
				"Namespace":  aws.ToString(al.Namespace),
				"MetricName": aws.ToString(al.MetricName),
				"Traits":     []string{"trait:observability", "trait:billable"},
			})
			if state == "INSUFFICIENT_DATA" {
				s.Graph.AddFinding(&pb.Finding{
					Crn:                 alCRN,
					IsWaste:             true,
					RiskScore:           20,
					Reason:              fmt.Sprintf("CloudWatch alarm %s is in INSUFFICIENT_DATA state (possible orphaned alarm)", name),
					SuggestedAction:     "delete",
					ProjectedSavingsUsd: 0.10,
				})
			}
		}
	}
	return nil
}
