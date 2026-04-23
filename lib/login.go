package chefauth

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"strconv"
	"strings"
	"time"

	"github.com/hashicorp/vault/sdk/framework"
	"github.com/hashicorp/vault/sdk/logical"
)

func (b *backend) handleLogin(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
	b.Logger().Info("login requested")

	clientName := data.Get("client_name").(string)
	challengeID := data.Get("challenge_id").(string)
	sigB64 := data.Get("signature").(string)

	//
	// 1. load challenge
	//
	entry, err := req.Storage.Get(ctx, "challenges/"+challengeID)
	if err != nil || entry == nil {
		b.Logger().Error("Challenge not found", "challenge_id", challengeID)
		return nil, logical.ErrPermissionDenied
	}

	var ch Challenge
	if err := entry.DecodeJSON(&ch); err != nil {
		b.Logger().Error("Failed to decode challenge", "challenge_id", challengeID)
		return nil, logical.ErrPermissionDenied
	}
	b.Logger().Info("Challenge loaded", "challenge", ch)

	//
	// 2. TTL check
	//
	now := time.Now().Unix()
	if now > ch.ExpiresAt {
		_ = req.Storage.Delete(ctx, "challenges/"+challengeID)
		b.Logger().Error("Challenge expired", "challenge_id", challengeID)
		return nil, logical.ErrPermissionDenied
	}

	//
	// 3. clock skew (±120s)
	//
	if abs(now-ch.Timestamp) > 120 {
		_ = req.Storage.Delete(ctx, "challenges/"+challengeID)
		b.Logger().Error("Clock skew detected", "challenge_id", challengeID)
		return nil, logical.ErrPermissionDenied
	}

	//
	// 4. one-time use
	//
	_ = req.Storage.Delete(ctx, "challenges/"+challengeID)

	//
	// 5. client binding
	//
	if ch.ClientName != clientName {
		b.Logger().Error("Client name mismatch", "challenge_id", challengeID)
		return nil, logical.ErrPermissionDenied
	}

	//
	// 6. path + method binding
	//
	if ch.Method != "POST" || ch.Path != req.MountPoint+"login" {
		b.Logger().Error("Path or method mismatch", "challenge_id", challengeID)
		return nil, logical.ErrPermissionDenied
	}

	//
	// 7. string_to_sign
	//
	stringToSign := strings.Join([]string{
		clientName,
		challengeID,
		ch.Nonce,
		strconv.FormatInt(ch.Timestamp, 10),
		ch.Method,
		ch.Path,
	}, "\n")

	//
	// 8. decode signature
	//
	sig, err := base64.StdEncoding.DecodeString(sigB64)
	if err != nil {
		b.Logger().Error("Failed to decode signature", "challenge_id", challengeID)
		return nil, logical.ErrPermissionDenied
	}

	//
	// 9. fetch pubkey
	//
	pubKey, err := b.fetchChefPublicKey(ctx, req.Storage, clientName)
	if err != nil {
		b.Logger().Error("Failed to fetch Chef public key", "client_name", clientName)
		return nil, logical.ErrPermissionDenied
	}

	//
	// 10. verify signature
	//
	hash := sha256.Sum256([]byte(stringToSign))
	if err := rsa.VerifyPKCS1v15(pubKey, crypto.SHA256, hash[:], sig); err != nil {
		b.Logger().Error("Signature verification failed", "challenge_id", challengeID)
		return nil, logical.ErrPermissionDenied
	}

	//
	// 11. fetch roles
	//
	roles, err := b.fetchChefRoles(ctx, req.Storage, clientName)
	if err != nil {
		b.Logger().Error("Failed to fetch Chef roles", "client_name", clientName)
		return nil, logical.ErrPermissionDenied
	}

	//
	// 12. map roles → policies
	//
	policies := mapRolesToPolicies(ctx, req.Storage, roles)
	if len(policies) == 0 {
		b.Logger().Error("No valid policies found", "client_name", clientName)
		return nil, logical.ErrPermissionDenied
	}

	//
	// 13. success
	//
	return &logical.Response{
		Auth: &logical.Auth{
			Policies: policies,
			Metadata: map[string]string{
				"client_name": clientName,
			},
			DisplayName:    "chef-" + clientName,
			ExplicitMaxTTL: time.Hour,
		},
	}, nil
}
