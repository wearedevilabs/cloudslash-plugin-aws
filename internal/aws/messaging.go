// SPDX-License-Identifier: MIT
// Copyright 2024-2026 CloudSlash Contributors

package aws

import (
	"context"
	"fmt"
	"strings"

	pb "github.com/DrSkyle/cloudslash-plugin-sdk/shared/proto"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sns"
	"github.com/aws/aws-sdk-go-v2/service/sqs"
	sqstypes "github.com/aws/aws-sdk-go-v2/service/sqs/types"
)

// MessagingScanner collects SQS queues and SNS topics with encryption & DLQ edges.
type MessagingScanner struct {
	SQS    *sqs.Client
	SNS    *sns.Client
	Graph  *Collector
	Region string
}

func NewMessagingScanner(cfg aws.Config, g *Collector) *MessagingScanner {
	return &MessagingScanner{
		SQS:    sqs.NewFromConfig(cfg),
		SNS:    sns.NewFromConfig(cfg),
		Graph:  g,
		Region: cfg.Region,
	}
}

func (s *MessagingScanner) ScanSQSQueues(ctx context.Context) error {
	acct := s.Graph.AccountID()
	p := sqs.NewListQueuesPaginator(s.SQS, &sqs.ListQueuesInput{})
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return fmt.Errorf("list sqs queues: %w", err)
		}
		for _, qURL := range page.QueueUrls {
			parts := strings.Split(qURL, "/")
			qName := parts[len(parts)-1]
			if qName == "" {
				continue
			}
			qCRN := toCRN(s.Region, acct, "sqs", "queue", qName)
			props := map[string]interface{}{
				"name":   qName,
				"URL":    qURL,
				"FIFO":   strings.HasSuffix(qName, ".fifo"),
				"Traits": []string{"trait:messaging"},
			}
			if attrOut, aErr := s.SQS.GetQueueAttributes(ctx, &sqs.GetQueueAttributesInput{
				QueueUrl: aws.String(qURL),
				AttributeNames: []sqstypes.QueueAttributeName{
					sqstypes.QueueAttributeNameApproximateNumberOfMessages,
					sqstypes.QueueAttributeNameKmsMasterKeyId,
					sqstypes.QueueAttributeNameSqsManagedSseEnabled,
					sqstypes.QueueAttributeNameRedrivePolicy,
				},
			}); aErr == nil && attrOut.Attributes != nil {
				for k, v := range attrOut.Attributes {
					props[k] = v
				}
				kmsID := attrOut.Attributes[string(sqstypes.QueueAttributeNameKmsMasterKeyId)]
				sse := attrOut.Attributes[string(sqstypes.QueueAttributeNameSqsManagedSseEnabled)]
				if kmsID != "" {
					s.Graph.AddTypedEdge(qCRN, toCRN(s.Region, acct, "kms", "key", kmsID), EdgeTypeUses, 100)
				} else if sse != "true" {
					s.Graph.AddFinding(&pb.Finding{
						Crn:             qCRN,
						IsWaste:         false,
						RiskScore:       50,
						Reason:          fmt.Sprintf("SQS queue %s has neither KMS nor SQS-managed SSE encryption enabled", qName),
						SuggestedAction: "review",
					})
				}
			}
			s.Graph.AddNode(qCRN, props)
		}
	}
	return nil
}

func (s *MessagingScanner) ScanSNSTopics(ctx context.Context) error {
	acct := s.Graph.AccountID()
	p := sns.NewListTopicsPaginator(s.SNS, &sns.ListTopicsInput{})
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return fmt.Errorf("list sns topics: %w", err)
		}
		for _, t := range page.Topics {
			arnStr := aws.ToString(t.TopicArn)
			if arnStr == "" {
				continue
			}
			parts := strings.Split(arnStr, ":")
			name := parts[len(parts)-1]
			topicCRN := toCRN(s.Region, acct, "sns", "topic", name)
			props := map[string]interface{}{
				"name":   name,
				"ARN":    arnStr,
				"Traits": []string{"trait:messaging"},
			}
			if attrOut, aErr := s.SNS.GetTopicAttributes(ctx, &sns.GetTopicAttributesInput{TopicArn: t.TopicArn}); aErr == nil && attrOut.Attributes != nil {
				props["SubscriptionsConfirmed"] = attrOut.Attributes["SubscriptionsConfirmed"]
				if kmsID := attrOut.Attributes["KmsMasterKeyId"]; kmsID != "" {
					props["KmsMasterKeyId"] = kmsID
					s.Graph.AddTypedEdge(topicCRN, toCRN(s.Region, acct, "kms", "key", kmsID), EdgeTypeUses, 100)
				}
			}
			s.Graph.AddNode(topicCRN, props)
		}
	}
	return nil
}
