// SPDX-License-Identifier: MIT
// Copyright 2024-2026 CloudSlash Contributors

package aws

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

func TestVerifyIdentityFailsFastWithoutCredentials(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("AWS_ACCESS_KEY_ID", "")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "")
	t.Setenv("AWS_SESSION_TOKEN", "")
	t.Setenv("AWS_PROFILE", "")
	t.Setenv("AWS_WEB_IDENTITY_TOKEN_FILE", "")
	t.Setenv("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", "")
	t.Setenv("AWS_CONTAINER_CREDENTIALS_FULL_URI", "")
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", filepath.Join(tmp, "missing-creds"))
	t.Setenv("AWS_CONFIG_FILE", filepath.Join(tmp, "missing-config"))
	t.Setenv("AWS_EC2_METADATA_DISABLED", "")

	start := time.Now()
	client, err := NewClient(context.Background(), "us-east-1", "", false, nil)
	if err != nil {
		t.Fatalf("NewClient unexpected error: %v", err)
	}
	_, err = client.VerifyIdentity(context.Background())
	elapsed := time.Since(start)
	if err == nil {
		t.Fatalf("expected error when no AWS credentials are configured")
	}
	if elapsed > 2*time.Second {
		t.Fatalf("expected fail-fast (<2s) without credentials, took %v (err: %v)", elapsed, err)
	}
}
