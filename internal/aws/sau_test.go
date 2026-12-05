// SPDX-License-Identifier: MIT
// Copyright 2024-2026 CloudSlash Contributors

package aws

import (
	"context"
	"testing"

	pb "github.com/DrSkyle/cloudslash-plugin-sdk/shared/proto"
	sdkaws "github.com/aws/aws-sdk-go-v2/aws"
)

func TestCheckReversibilityHonestVerification(t *testing.T) {
	reversible := []string{
		toCRN("us-east-1", "123456789012", "ec2", "instance", "i-123"),
		toCRN("us-east-1", "123456789012", "ec2", "volume", "vol-123"),
		toCRN("us-east-1", "123456789012", "ec2", "eip", "eipalloc-123"),
		toCRN("us-east-1", "123456789012", "rds", "db-instance", "prod-db"),
		toCRN("us-east-1", "123456789012", "logs", "log-group", "/aws/lambda/app"),
	}
	for _, c := range reversible {
		proof, err := CheckReversibility(context.Background(), &pb.ReversibilityRequest{Crn: c})
		if err != nil || proof == nil || !proof.Safe {
			t.Fatalf("expected Safe=true for %s, got proof=%+v err=%v", c, proof, err)
		}
	}

	// Unsupported resource type MUST honestly report Safe=false (never fake Safe=true!)
	proof, err := CheckReversibility(context.Background(), &pb.ReversibilityRequest{
		Crn: toCRN("us-east-1", "123456789012", "s3", "bucket", "my-bucket"),
	})
	if err != nil || proof == nil || proof.Safe {
		t.Fatalf("expected Safe=false for unsupported rollback target s3/bucket, got %+v err=%v", proof, err)
	}
}

func TestRollbackVerbsAndDryRunValidation(t *testing.T) {
	for _, tc := range []struct {
		service string
		typ     string
		verb    string
	}{
		{"ec2", "instance", "restore"},
		{"ec2", "instance", "rollback"},
		{"ec2", "instance", "unquarantine"},
		{"ec2", "volume", "rollback"},
		{"ec2", "eip", "rollback"},
		{"rds", "db-instance", "restore"},
		{"logs", "log-group", "rollback"},
	} {
		if err := validateRemediationAction(tc.service, tc.typ, tc.verb); err != nil {
			t.Fatalf("expected %s/%s to accept %q: %v", tc.service, tc.typ, tc.verb, err)
		}
	}

	// EBS rollback without snapshot_id or previous_type MUST refuse cleanly without touching AWS
	resp, err := remediateEBSVolume(context.Background(), sdkaws.Config{}, "vol-missing", "rollback", map[string]string{}, false)
	if err != nil || resp.Success || resp.Error == "" {
		t.Fatalf("expected EBS rollback without capsule to fail cleanly, got %+v err=%v", resp, err)
	}
}
