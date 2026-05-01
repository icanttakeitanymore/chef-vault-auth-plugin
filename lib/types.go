package chefauth

import (
	"crypto/rsa"
	"time"

	"github.com/hashicorp/vault/sdk/framework"
)

// config holds the Chef auth backend configuration
type config struct {
	ChefURL     string `json:"chef_url"`
	ChefOrg     string `json:"chef_org"`
	ClientName  string `json:"client_name"`
	KeyPath     string `json:"key_path"`
	TokenTTL    string `json:"token_ttl,omitempty"`
	TokenMaxTTL string `json:"token_max_ttl,omitempty"`
}

// backend implements the Chef auth method for Vault
type backend struct {
	*framework.Backend
	chefURL     string
	chefOrg     string
	client      string
	privKey     *rsa.PrivateKey
	tokenTTL    time.Duration
	tokenMaxTTL time.Duration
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

// LoginRecord represents a single login attempt
type LoginRecord struct {
	LoginAt     int64  `json:"login_at"`
	ChallengeID string `json:"challenge_id"`
	Success     bool   `json:"success"`
	ErrorType   string `json:"error_type,omitempty"`
	ErrorMsg    string `json:"error_msg,omitempty"`
}

// LastLogins represents the last 10 login attempts for a client
type LastLogins struct {
	ClientName string        `json:"client_name"`
	Logins     []LoginRecord `json:"logins"`
}
