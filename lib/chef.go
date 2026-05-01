package chefauth

import (
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"strings"

	"github.com/go-chef/chef"
	"github.com/hashicorp/vault/sdk/logical"
)

func (b *backend) chefRequest(ctx context.Context, s logical.Storage) (*chef.Client, error) {
	if err := b.ensureConfig(ctx, s); err != nil {
		b.Logger().Error("failed to ensure config", "error", err)
		return nil, err
	}

	keyPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(b.privKey),
	})

	client, err := chef.NewClient(&chef.Config{
		Name:    b.client,
		Key:     string(keyPEM),
		BaseURL: b.chefURL,
	})
	if err != nil {
		b.Logger().Error("failed to initialize chef client", "error", err)
		return nil, err
	}

	return client, nil
}

func (b *backend) fetchChefPublicKey(ctx context.Context, s logical.Storage, clientName string) (*rsa.PublicKey, error) {
	var pubKey *rsa.PublicKey
	err := b.retryWithBackoff(ctx, "fetchChefPublicKey", 3, func() error {
		client, err := b.chefRequest(ctx, s)
		if err != nil {
			return err
		}

		path := fmt.Sprintf("organizations/%s/clients/%s/keys/default", b.chefOrg, clientName)
		b.Logger().Info("fetching public key via NewRequest", "path", path)

		// Create signed request
		req, err := client.NewRequest("GET", path, nil)
		if err != nil {
			b.Logger().Error("failed to create chef request", "error", err)
			return err
		}

		// Execute request
		resp, err := client.Do(req, nil)
		if err != nil {
			b.Logger().Error("chef request execution failed", "error", err)
			return err
		}
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			b.Logger().Error("chef returned non-200", "status", resp.StatusCode)
			return fmt.Errorf("chef error: status %d", resp.StatusCode)
		}

		var keyData struct {
			PublicKey string `json:"public_key"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&keyData); err != nil {
			b.Logger().Error("failed to decode chef key response", "error", err)
			return err
		}

		block, _ := pem.Decode([]byte(keyData.PublicKey))
		if block == nil {
			return fmt.Errorf("invalid PEM in chef response")
		}

		pub, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			pub, err = x509.ParsePKCS1PublicKey(block.Bytes)
			if err != nil {
				return fmt.Errorf("failed to parse public key: %w", err)
			}
		}

		rsaPub, ok := pub.(*rsa.PublicKey)
		if !ok {
			return fmt.Errorf("not an RSA public key")
		}

		pubKey = rsaPub
		return nil
	})

	return pubKey, err
}

func (b *backend) fetchChefRoles(ctx context.Context, s logical.Storage, clientName string) ([]string, error) {
	var roles []string
	err := b.retryWithBackoff(ctx, "fetchChefRoles", 3, func() error {
		client, err := b.chefRequest(ctx, s)
		if err != nil {
			return err
		}

		path := fmt.Sprintf("organizations/%s/nodes/%s", b.chefOrg, clientName)
		b.Logger().Info("fetching node data via NewRequest", "path", path)

		req, err := client.NewRequest("GET", path, nil)
		if err != nil {
			b.Logger().Error("failed to create node request", "error", err)
			return err
		}

		resp, err := client.Do(req, nil)
		if err != nil {
			b.Logger().Error("chef node request failed", "error", err)
			return err
		}
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			b.Logger().Error("chef node request returned non-200", "status", resp.StatusCode)
			return fmt.Errorf("chef error: status %d", resp.StatusCode)
		}

		var result struct {
			RunList []string `json:"run_list"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
			b.Logger().Error("failed to decode node response", "error", err)
			return err
		}

		roles = []string{}
		for _, item := range result.RunList {
			if strings.HasPrefix(item, "role[") && strings.HasSuffix(item, "]") {
				roles = append(roles, item[5:len(item)-1])
			}
		}

		b.Logger().Info("roles fetched", "count", len(roles))
		return nil
	})

	return roles, err
}
