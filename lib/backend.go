package chefauth

import (
	"context"
	"net/http"
	"time"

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

	// Initialize the HTTP client with a reasonable timeout
	b.httpClient = &http.Client{
		Timeout: 10 * time.Second,
	}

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
	// If you use a persistent connection pool, close it here.
	b.httpClient.CloseIdleConnections()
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
			"chef_url":    {Type: framework.TypeString},
			"chef_org":    {Type: framework.TypeString},
			"client_name": {Type: framework.TypeString},
			"key_path":    {Type: framework.TypeString},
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
