package chefauth

import (
	"context"
	"errors"
	"net"
	"strings"
	"time"

	"github.com/hashicorp/vault/api"
	"github.com/hashicorp/vault/sdk/framework"
	"github.com/hashicorp/vault/sdk/logical"
)

func abs(x int64) int64 {
	if x < 0 {
		return -x
	}
	return x
}

// Factory creates a new instance of the Chef auth backend
func Factory(ctx context.Context, conf *logical.BackendConfig) (logical.Backend, error) {
	b := &backend{}

	b.Backend = &framework.Backend{
		Help: "Chef auth backend allows authentication using Chef client signatures.",

		Paths: []*framework.Path{
			pathConfig(b),         // Manage Chef API URL, Org, and Private Key
			pathChallenge(b),      // Get a one-time nonce/challenge
			pathLogin(b),          // Submit signature and get Vault token
			pathLastLogin(b),      // Retrieve last login information for a specific client
			pathLastLoginsList(b), // List all clients with login history
		},
		PathsSpecial: &logical.Paths{
			Unauthenticated: []string{"login*", "challenge"},
		},
		// TypeCredential identifies this as an Auth Method
		BackendType: logical.TypeCredential,

		// This ensures that whenever the backend is initialized (e.g. Vault unseal),
		// we attempt to load the Chef config from storage immediately.
		Clean: b.cleanup,
	}

	if err := b.Setup(ctx, conf); err != nil {
		return nil, err
	}

	return b, nil
}

// cleanup is a helper for any resources that need closing on shutdown
func (b *backend) cleanup(_ context.Context) {
	// No persistent connections to close
}

// newVaultClient creates a new Vault API client with fresh configuration
// newVaultClient creates a new Vault API client with fresh configuration
// This ensures no stale TLS or transport state is reused
func (b *backend) newVaultClient(ctx context.Context) (*api.Client, error) {
	config := api.DefaultConfig()

	// Note: Address is not set as the plugin runs within Vault's context
	// If needed, it can be configured via environment or config

	// Create client with fresh transport
	client, err := api.NewClient(config)
	if err != nil {
		b.Logger().Error("failed to create Vault API client", "error", err)
		return nil, err
	}

	return client, nil
}

// isRetryableError checks if an error should trigger a retry
func isRetryableError(err error) bool {
	if err == nil {
		return false
	}

	errStr := err.Error()

	// Check for common connection/TLS errors that indicate stale transport
	return strings.Contains(errStr, "EOF") ||
		strings.Contains(errStr, "connection reset") ||
		strings.Contains(errStr, "TLS handshake") ||
		strings.Contains(errStr, "internal error") ||
		strings.Contains(errStr, "connection refused") ||
		strings.Contains(errStr, "timeout") ||
		isNetworkError(err)
}

// isNetworkError checks for network-related errors
func isNetworkError(err error) bool {
	var netErr net.Error
	return errors.As(err, &netErr)
}

// retryWithBackoff executes a function with exponential backoff retry
func (b *backend) retryWithBackoff(ctx context.Context, operation string, maxRetries int, fn func() error) error {
	var lastErr error

	for attempt := 0; attempt <= maxRetries; attempt++ {
		if attempt > 0 {
			// Exponential backoff: 100ms, 200ms, 400ms, etc.
			backoff := time.Duration(100*(1<<uint(attempt-1))) * time.Millisecond
			if backoff > time.Second {
				backoff = time.Second
			}

			b.Logger().Warn("retrying operation due to error",
				"operation", operation,
				"attempt", attempt,
				"maxRetries", maxRetries,
				"backoff", backoff,
				"error", lastErr)

			select {
			case <-time.After(backoff):
			case <-ctx.Done():
				return ctx.Err()
			}
		}

		err := fn()
		if err == nil {
			return nil
		}

		lastErr = err

		if !isRetryableError(err) {
			// Non-retryable error, fail immediately
			break
		}
	}

	return lastErr
}

// callVaultAPI executes a Vault API operation with retry logic
// The provided function should perform the API call using the fresh client
func (b *backend) callVaultAPI(ctx context.Context, operation string, fn func(*api.Client) error) error {
	return b.retryWithBackoff(ctx, operation, 3, func() error {
		client, err := b.newVaultClient(ctx)
		if err != nil {
			return err
		}
		return fn(client)
	})
}

func pathChallenge(b *backend) *framework.Path {
	return &framework.Path{
		Pattern: "challenge",

		Fields: map[string]*framework.FieldSchema{
			"client_name": {
				Type:     framework.TypeString,
				Required: true,
			},
		},

		Callbacks: map[logical.Operation]framework.OperationFunc{
			logical.UpdateOperation: b.handleChallenge,
		},
	}
}

func pathConfig(b *backend) *framework.Path {
	return &framework.Path{
		Pattern: "config",
		Fields: map[string]*framework.FieldSchema{
			"chef_url":      {Type: framework.TypeString},
			"chef_org":      {Type: framework.TypeString},
			"client_name":   {Type: framework.TypeString},
			"key_path":      {Type: framework.TypeString},
			"token_ttl":     {Type: framework.TypeString},
			"token_max_ttl": {Type: framework.TypeString},
		},
		Callbacks: map[logical.Operation]framework.OperationFunc{
			logical.UpdateOperation: b.handleConfigWrite,
			logical.ReadOperation:   b.handleConfigRead,
		},
	}
}

func pathLogin(b *backend) *framework.Path {
	return &framework.Path{
		Pattern: "login",

		Fields: map[string]*framework.FieldSchema{
			"client_name": {
				Type:     framework.TypeString,
				Required: true,
			},
			"challenge_id": {
				Type:     framework.TypeString,
				Required: true,
			},
			"signature": {
				Type:     framework.TypeString,
				Required: true,
			},
		},

		Callbacks: map[logical.Operation]framework.OperationFunc{
			logical.UpdateOperation: b.handleLogin,
		},
	}
}

func pathLastLogin(b *backend) *framework.Path {
	return &framework.Path{
		Pattern: "lastlogin/(?P<client_name>[^/]+)",

		Fields: map[string]*framework.FieldSchema{
			"client_name": {
				Type:        framework.TypeString,
				Description: "The Chef client name to retrieve last login info for",
			},
		},

		Callbacks: map[logical.Operation]framework.OperationFunc{
			logical.ReadOperation: b.handleLastLogin,
		},
	}
}

func pathLastLoginsList(b *backend) *framework.Path {
	return &framework.Path{
		Pattern: "lastlogins/?$",

		Callbacks: map[logical.Operation]framework.OperationFunc{
			logical.ListOperation: b.handleLastLoginsList,
		},
	}
}
