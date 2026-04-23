package chefauth

import (
	"crypto/rsa"
	"net/http"

	"github.com/hashicorp/vault/sdk/framework"
)

// config holds the Chef auth backend configuration
type config struct {
	ChefURL    string `json:"chef_url"`
	ChefOrg    string `json:"chef_org"`
	ClientName string `json:"client_name"`
	KeyPath    string `json:"key_path"`
}

// backend implements the Chef auth method for Vault
type backend struct {
	*framework.Backend
	chefURL    string
	chefOrg    string
	client     string
	privKey    *rsa.PrivateKey
	httpClient *http.Client
}

// Challenge represents a one-time authentication challenge
type Challenge struct {
	ClientName string
	Nonce      string
	Timestamp  int64
	Method     string
	Path       string
	ExpiresAt  int64
}
