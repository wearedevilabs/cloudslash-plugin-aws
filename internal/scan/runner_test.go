// SPDX-License-Identifier: MIT
// Copyright 2024-2026 CloudSlash Contributors

package scan

import (
	"context"
	"errors"
	"log/slog"
	"testing"
	"time"

	aws "github.com/DrSkyle/cloudslash-plugin-aws/internal/aws"
)

func TestRunIsolatedContainmentOfPanicsErrorsDenialsAndTimeouts(t *testing.T) {
	c := aws.NewCollector()
	tasks := []CollectorTask{
		{
			Name: "HealthyEC2", Service: "ec2", Region: "us-east-1",
			Fn: func(ctx context.Context) error {
				c.AddNodeWithCost("crn:devi:aws:us-east-1:ec2:instance:123:i-ok", 42.0, map[string]any{"name": "ok-box"})
				return nil
			},
		},
		{
			Name: "PanickingChangedAPI", Service: "sagemaker", Region: "us-east-1",
			Fn: func(ctx context.Context) error {
				panic("simulated AWS API schema change nil deref")
			},
		},
		{
			Name: "DeniedIAM", Service: "iam", Region: "global",
			Fn: func(ctx context.Context) error {
				return errors.New("api error AccessDenied: User is not authorized to perform iam:ListUsers")
			},
		},
		{
			Name: "SlowEndpoint", Service: "redshift", Region: "us-east-1",
			Timeout: 30 * time.Millisecond,
			Fn: func(ctx context.Context) error {
				<-ctx.Done()
				return ctx.Err()
			},
		},
		{
			Name: "BrokenService", Service: "glue", Region: "us-east-1",
			Fn: func(ctx context.Context) error {
				return errors.New("unexpected 500 from glue")
			},
		},
		{
			Name: "HealthyS3", Service: "s3", Region: "global",
			Fn: func(ctx context.Context) error {
				c.AddNode("crn:devi:aws:global:s3:bucket:123:prod-data", map[string]any{"name": "prod-data"})
				return nil
			},
		},
	}

	okCount, failCount := runIsolated(context.Background(), tasks, c, slog.Default(), 4)
	if okCount != 2 || failCount != 4 {
		t.Fatalf("expected 2 ok and 4 isolated failures, got ok=%d fail=%d", okCount, failCount)
	}
	if got := c.NodeCount(); got != 2 {
		t.Fatalf("expected 2 healthy nodes preserved despite 4 failures/panics, got %d", got)
	}

	diags := map[string]string{}
	for _, d := range c.Diagnostics() {
		diags[d.Name] = d.Status
	}
	if diags["HealthyEC2"] != "ok" || diags["HealthyS3"] != "ok" {
		t.Fatalf("healthy collectors wrong status: %+v", diags)
	}
	if diags["PanickingChangedAPI"] != "panicked" {
		t.Fatalf("expected panicked status, got %q", diags["PanickingChangedAPI"])
	}
	if diags["DeniedIAM"] != "denied" {
		t.Fatalf("expected denied status, got %q", diags["DeniedIAM"])
	}
	if diags["SlowEndpoint"] != "timeout" {
		t.Fatalf("expected timeout status, got %q", diags["SlowEndpoint"])
	}
	if diags["BrokenService"] != "error" {
		t.Fatalf("expected error status, got %q", diags["BrokenService"])
	}
}
