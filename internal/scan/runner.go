// SPDX-License-Identifier: MIT
// Copyright 2024-2026 CloudSlash Contributors

package scan

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	aws "github.com/DrSkyle/cloudslash-plugin-aws/internal/aws"
	"github.com/aws/smithy-go"
)

// CollectorTask represents one isolated AWS service discovery unit.
type CollectorTask struct {
	Name    string
	Service string
	Region  string
	Timeout time.Duration
	Fn      func(context.Context) error
}

// runIsolated executes every CollectorTask concurrently (bounded by maxWorkers).
// Each task has its own timeout and panic recovery: if AWS changes an API, an
// endpoint times out, IAM denies a service, or a single scanner panics, ONLY
// that collector records a diagnostic warning — every other service continues
// uninterrupted.
func runIsolated(ctx context.Context, tasks []CollectorTask, c *aws.Collector, logger *slog.Logger, maxWorkers int) (succeeded int, failed int) {
	if maxWorkers <= 0 {
		maxWorkers = 8
	}
	sem := make(chan struct{}, maxWorkers)
	var wg sync.WaitGroup
	var mu sync.Mutex

	for _, task := range tasks {
		t := task
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				c.RecordCollectorStatus(aws.CollectorStatus{
					Name:    t.Name,
					Service: t.Service,
					Region:  t.Region,
					Status:  "timeout",
					Error:   ctx.Err().Error(),
				})
				mu.Lock()
				failed++
				mu.Unlock()
				return
			}

			timeout := t.Timeout
			if timeout <= 0 {
				timeout = 45 * time.Second
			}
			taskCtx, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()

			start := time.Now()
			beforeNodes := c.NodeCount()

			status, errMsg := executeOneSafely(taskCtx, t)
			elapsed := time.Since(start)
			added := c.NodeCount() - beforeNodes
			if added < 0 {
				added = 0
			}

			c.RecordCollectorStatus(aws.CollectorStatus{
				Name:       t.Name,
				Service:    t.Service,
				Region:     t.Region,
				Status:     status,
				Error:      errMsg,
				NodesAdded: added,
				Duration:   elapsed,
			})

			mu.Lock()
			if status == "ok" {
				succeeded++
			} else {
				failed++
			}
			mu.Unlock()

			if status != "ok" && logger != nil {
				logger.Warn("Isolated AWS collector did not complete",
					"collector", t.Name,
					"service", t.Service,
					"region", t.Region,
					"status", status,
					"error", errMsg,
					"duration_ms", elapsed.Milliseconds(),
				)
			}
		}()
	}

	wg.Wait()
	return succeeded, failed
}

func executeOneSafely(ctx context.Context, t CollectorTask) (status string, errMsg string) {
	defer func() {
		if r := recover(); r != nil {
			status = "panicked"
			errMsg = fmt.Sprintf("recovered panic in %s: %v", t.Name, r)
		}
	}()

	err := t.Fn(ctx)
	if err == nil {
		return "ok", ""
	}
	return classifyAWSError(err), err.Error()
}

func classifyAWSError(err error) string {
	if err == nil {
		return "ok"
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return "timeout"
	}
	var apiErr smithy.APIError
	if errors.As(err, &apiErr) {
		code := strings.ToLower(apiErr.ErrorCode())
		switch {
		case strings.Contains(code, "accessdenied"),
			strings.Contains(code, "unauthorized"),
			strings.Contains(code, "authfailure"),
			strings.Contains(code, "forbidden"):
			return "denied"
		case strings.Contains(code, "optinrequired"),
			strings.Contains(code, "subscriptionrequired"),
			strings.Contains(code, "invalidaction"),
			strings.Contains(code, "unrecognizedclient"),
			strings.Contains(code, "unsupported"):
			return "unsupported"
		}
	}
	low := strings.ToLower(err.Error())
	switch {
	case strings.Contains(low, "accessdenied"), strings.Contains(low, "unauthorizedoperation"), strings.Contains(low, "not authorized"):
		return "denied"
	case strings.Contains(low, "optinrequired"), strings.Contains(low, "subscriptionrequired"):
		return "unsupported"
	case strings.Contains(low, "deadline exceeded"):
		return "timeout"
	default:
		return "error"
	}
}
