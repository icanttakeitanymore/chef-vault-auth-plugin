package chefauth

import (
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"time"

	"github.com/hashicorp/vault/sdk/framework"
	"github.com/hashicorp/vault/sdk/logical"
)

func (b *backend) handleConfigWrite(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
	cfg := &config{
		ChefURL:     data.Get("chef_url").(string),
		ChefOrg:     data.Get("chef_org").(string),
		ClientName:  data.Get("client_name").(string),
		KeyPath:     data.Get("key_path").(string),
		TokenTTL:    data.Get("token_ttl").(string),
		TokenMaxTTL: data.Get("token_max_ttl").(string),
	}

	// Parse TTLs
	tokenTTL := time.Hour // default 1 hour
	if cfg.TokenTTL != "" {
		var err error
		tokenTTL, err = time.ParseDuration(cfg.TokenTTL)
		if err != nil {
			return logical.ErrorResponse("invalid token_ttl: %s", err), nil
		}
	}

	tokenMaxTTL := 24 * time.Hour // default 24 hours
	if cfg.TokenMaxTTL != "" {
		var err error
		tokenMaxTTL, err = time.ParseDuration(cfg.TokenMaxTTL)
		if err != nil {
			return logical.ErrorResponse("invalid token_max_ttl: %s", err), nil
		}
	}

	// Verify that we can read the key from file
	privKey, err := loadKeyFromFile(cfg.KeyPath)
	if err != nil {
		return logical.ErrorResponse("failed to load key from key_path: %s", err), nil
	}

	// Store config in Storage
	entry, err := logical.StorageEntryJSON("config", cfg)
	if err != nil {
		return nil, err
	}
	if err := req.Storage.Put(ctx, entry); err != nil {
		return nil, err
	}

	// Update in-memory state
	b.chefURL = cfg.ChefURL
	b.chefOrg = cfg.ChefOrg
	b.client = cfg.ClientName
	b.privKey = privKey
	b.tokenTTL = tokenTTL
	b.tokenMaxTTL = tokenMaxTTL

	return nil, nil
}

func (b *backend) handleConfigRead(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
	entry, err := req.Storage.Get(ctx, "config")
	if err != nil || entry == nil {
		return nil, err
	}

	var cfg config
	if err := entry.DecodeJSON(&cfg); err != nil {
		return nil, err
	}

	return &logical.Response{
		Data: map[string]interface{}{
			"chef_url":      cfg.ChefURL,
			"chef_org":      cfg.ChefOrg,
			"client_name":   cfg.ClientName,
			"key_path":      cfg.KeyPath,
			"token_ttl":     cfg.TokenTTL,
			"token_max_ttl": cfg.TokenMaxTTL,
		},
	}, nil
}

func loadKeyFromFile(path string) (*rsa.PrivateKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, fmt.Errorf("no PEM data found")
	}

	// Try different formats (PKCS1 / PKCS8)
	if key, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return key, nil
	}

	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse key as PKCS1 or PKCS8: %s", err)
	}

	rsaKey, ok := key.(*rsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("not an RSA private key")
	}

	return rsaKey, nil
}

func (b *backend) ensureConfig(ctx context.Context, s logical.Storage) error {
	entry, err := s.Get(ctx, "config")
	if err != nil || entry == nil {
		return fmt.Errorf("backend not configured")
	}

	var cfg config
	if err := entry.DecodeJSON(&cfg); err != nil {
		return err
	}

	privKey, err := loadKeyFromFile(cfg.KeyPath)
	if err != nil {
		return err
	}

	// Parse TTLs with defaults
	tokenTTL := time.Hour // default 1 hour
	if cfg.TokenTTL != "" {
		tokenTTL, err = time.ParseDuration(cfg.TokenTTL)
		if err != nil {
			return fmt.Errorf("invalid token_ttl in config: %s", err)
		}
	}

	tokenMaxTTL := 24 * time.Hour // default 24 hours
	if cfg.TokenMaxTTL != "" {
		tokenMaxTTL, err = time.ParseDuration(cfg.TokenMaxTTL)
		if err != nil {
			return fmt.Errorf("invalid token_max_ttl in config: %s", err)
		}
	}

	b.chefURL = cfg.ChefURL
	b.chefOrg = cfg.ChefOrg
	b.client = cfg.ClientName
	b.privKey = privKey
	b.tokenTTL = tokenTTL
	b.tokenMaxTTL = tokenMaxTTL
	b.Logger().Info("config ensured")
	return nil
}
