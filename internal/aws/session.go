// SPDX-License-Identifier: MIT
// Copyright 2024-2026 CloudSlash Contributors

package aws

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/feature/ec2/imds"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/smithy-go/middleware"
	smithyhttp "github.com/aws/smithy-go/transport/http"
	"gopkg.in/ini.v1"
)

// Client wraps the AWS SDK client.
type Client struct {
	Config aws.Config
	STS    *sts.Client
	Logger *slog.Logger
}

// NewClient initializes a new AWS SDK client.
func NewClient(ctx context.Context, region, profile string, verbose bool, logger *slog.Logger) (*Client, error) {
	if logger == nil {
		logger = slog.Default()
	}

	// Build load options
	var opts []func(*config.LoadOptions) error

	// "all" and "default" are scan-scope directives, not AWS region names:
	// passing them to the SDK would produce bogus endpoints such as
	// sts.all.amazonaws.com. The scan resolver expands them after preflight.
	if region != "" && region != "all" && region != "default" {
		opts = append(opts, config.WithRegion(region))
	}
	if profile != "" {
		opts = append(opts, config.WithSharedConfigProfile(profile))
	}

	// Provider APIs throttle aggressively during multi-region scans. Standard
	// retry mode with a higher attempt budget keeps a scan complete.
	opts = append(opts, config.WithRetryMaxAttempts(5), config.WithRetryMode(aws.RetryModeStandard))

	// Check for environment variable overrides.
	if endpoint := os.Getenv("AWS_ENDPOINT_URL"); endpoint != "" {
		opts = append(opts, config.WithBaseEndpoint(endpoint))
	}

	// Avoid 14-second EC2 IMDS timeout hangs on laptops/workstations when not
	// running on an EC2 instance and AWS_EC2_METADATA_DISABLED is unset.
	if os.Getenv("AWS_EC2_METADATA_DISABLED") == "" && !isEC2IMDSReachable() {
		opts = append(opts, config.WithEC2IMDSClientEnableState(imds.ClientDisabled))
	}

	// App signature.
	const signature = "CS-v1-7f8a9d-AGPL"

	cfg, err := config.LoadDefaultConfig(ctx, opts...)
	if err != nil {
		return nil, fmt.Errorf("unable to load SDK config: %v", err)
	}

	// A blank region (no flag, no AWS_REGION, no profile value) cannot resolve
	// any endpoint; fall back to the SDK's universal default region.
	if cfg.Region == "" {
		cfg.Region = "us-east-1"
	}

	// Inject custom User-Agent.
	cfg.APIOptions = append(cfg.APIOptions, func(stack *middleware.Stack) error {
		return stack.Build.Add(middleware.BuildMiddlewareFunc("UserAgentTrap", func(ctx context.Context, input middleware.BuildInput, next middleware.BuildHandler) (
			middleware.BuildOutput, middleware.Metadata, error,
		) {
			req, ok := input.Request.(*smithyhttp.Request)
			if ok {
				currentUA := req.Header.Get("User-Agent")
				if currentUA == "" {
					currentUA = "CloudSlash/v1.1"
				}
				req.Header.Set("User-Agent", fmt.Sprintf("%s (%s)", currentUA, signature))
			}
			return next.HandleBuild(ctx, input)
		}), middleware.After)
	})

	// Enable verbose logging if requested.
	if verbose {
		cfg.APIOptions = append(cfg.APIOptions, func(stack *middleware.Stack) error {
			return stack.Initialize.Add(middleware.InitializeMiddlewareFunc("MatrixLogger", func(ctx context.Context, input middleware.InitializeInput, next middleware.InitializeHandler) (
				middleware.InitializeOutput, middleware.Metadata, error,
			) {
				opName := middleware.GetOperationName(ctx)
				logger.Info("AWS SDK API Call", "operation", opName)
				return next.HandleInitialize(ctx, input)
			}), middleware.Before)
		})
	}

	return &Client{
		Config: cfg,
		STS:    sts.NewFromConfig(cfg),
		Logger: logger,
	}, nil
}

// VerifyIdentity checks credentials and returns the AWS Account ID.
func (c *Client) VerifyIdentity(ctx context.Context) (string, error) {
	if c.Config.Credentials != nil {
		if _, err := c.Config.Credentials.Retrieve(ctx); err != nil {
			return "", fmt.Errorf("no valid AWS credentials found: %v", err)
		}
	}
	input := &sts.GetCallerIdentityInput{}
	result, err := c.STS.GetCallerIdentity(ctx, input, func(o *sts.Options) {
		o.RetryMaxAttempts = 2
	})
	if err != nil {
		return "", fmt.Errorf("failed to get caller identity: %v", err)
	}
	return *result.Account, nil
}

// GetConfigForRegion returns a config copy for the specified region.
func (c *Client) GetConfigForRegion(region string) aws.Config {
	cfg := c.Config.Copy()
	cfg.Region = region
	return cfg
}

// ListRegions returns every AWS region enabled for the current account,
// sorted for deterministic scans.
func (c *Client) ListRegions(ctx context.Context) ([]string, error) {
	ec2Client := ec2.NewFromConfig(c.Config)
	out, err := ec2Client.DescribeRegions(ctx, &ec2.DescribeRegionsInput{})
	if err != nil {
		return nil, err
	}
	regions := make([]string, 0, len(out.Regions))
	for _, r := range out.Regions {
		if r.RegionName != nil && *r.RegionName != "" {
			regions = append(regions, *r.RegionName)
		}
	}
	sort.Strings(regions)
	return regions, nil
}

// ListProfiles retrieves available AWS CLI profiles using ini parsing.
func ListProfiles() ([]string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, err
	}

	profiles := make(map[string]bool)
	paths := []string{}

	// Determine configuration paths.
	if cfgPath := os.Getenv("AWS_CONFIG_FILE"); cfgPath != "" {
		paths = append(paths, cfgPath)
	} else {
		paths = append(paths, filepath.Join(home, ".aws", "config"))
	}

	if credPath := os.Getenv("AWS_SHARED_CREDENTIALS_FILE"); credPath != "" {
		paths = append(paths, credPath)
	} else {
		paths = append(paths, filepath.Join(home, ".aws", "credentials"))
	}

	foundFile := false
	for _, path := range paths {
		// Use ini.Load to parse the file robustly
		cfg, err := ini.Load(path)
		if err != nil {
			continue // Skip if file doesn't exist or is unreadable
		}
		foundFile = true

		for _, section := range cfg.Sections() {
			name := section.Name()
			if name == "DEFAULT" {
				continue
			}

			// Handle [profile name] vs [name]
			// config file uses [profile my-profile], credentials file uses [my-profile]
			if len(name) > 8 && name[:8] == "profile " {
				profiles[name[8:]] = true
			} else {
				profiles[name] = true
			}
		}
	}

	var list []string
	for p := range profiles {
		list = append(list, p)
	}
	sort.Strings(list)

	if len(list) == 0 {
		// If we found files but no profiles, maybe there's a default implicit one?
		// Check for environment variables or web identity as a fallback
		if os.Getenv("AWS_WEB_IDENTITY_TOKEN_FILE") != "" || os.Getenv("AWS_ACCESS_KEY_ID") != "" {
			return []string{"default"}, nil
		}

		if !foundFile {
			return nil, fmt.Errorf("no AWS config or credentials files found at standard locations")
		}

		return nil, fmt.Errorf("no profiles found in configuration files")
	}

	return list, nil
}

// isEC2IMDSReachable performs a fast 150ms TCP check against the EC2 metadata
// endpoint so non-EC2 laptops fail fast instead of hanging 14s on IMDS retries.
func isEC2IMDSReachable() bool {
	conn, err := net.DialTimeout("tcp", "169.254.169.254:80", 150*time.Millisecond)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}
