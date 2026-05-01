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
		b.storeLoginError(ctx, req.Storage, clientName, "challenge_not_found", "Challenge not found or storage error")
		return nil, logical.ErrPermissionDenied
	}

	var ch Challenge
	if err := entry.DecodeJSON(&ch); err != nil {
		b.Logger().Error("Failed to decode challenge", "challenge_id", challengeID)
		b.storeLoginError(ctx, req.Storage, clientName, "challenge_decode_failed", "Failed to decode challenge data")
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
		b.storeLoginError(ctx, req.Storage, clientName, "challenge_expired", "Challenge has expired")
		return nil, logical.ErrPermissionDenied
	}

	//
	// 3. clock skew (±120s)
	//
	if abs(now-ch.Timestamp) > 120 {
		_ = req.Storage.Delete(ctx, "challenges/"+challengeID)
		b.Logger().Error("Clock skew detected", "challenge_id", challengeID)
		b.storeLoginError(ctx, req.Storage, clientName, "clock_skew", "Clock skew detected")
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
		b.storeLoginError(ctx, req.Storage, clientName, "client_mismatch", "Client name does not match challenge")
		return nil, logical.ErrPermissionDenied
	}

	//
	// 6. path + method binding
	//
	if ch.Method != "POST" || ch.Path != req.MountPoint+"login" {
		b.Logger().Error("Path or method mismatch", "challenge_id", challengeID)
		b.storeLoginError(ctx, req.Storage, clientName, "path_method_mismatch", "Request path or method does not match challenge")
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
		b.storeLoginError(ctx, req.Storage, clientName, "signature_decode_failed", "Failed to decode base64 signature")
		return nil, logical.ErrPermissionDenied
	}

	//
	// 9. fetch pubkey
	//
	pubKey, err := b.fetchChefPublicKey(ctx, req.Storage, clientName)
	if err != nil {
		b.Logger().Error("Failed to fetch Chef public key", "client_name", clientName)
		b.storeLoginError(ctx, req.Storage, clientName, "chef_key_fetch_failed", "Failed to fetch Chef public key")
		return nil, logical.ErrPermissionDenied
	}

	//
	// 10. verify signature
	//
	hash := sha256.Sum256([]byte(stringToSign))
	if err := rsa.VerifyPKCS1v15(pubKey, crypto.SHA256, hash[:], sig); err != nil {
		b.Logger().Error("Signature verification failed", "challenge_id", challengeID)
		b.storeLoginError(ctx, req.Storage, clientName, "signature_verification_failed", "Signature verification failed")
		return nil, logical.ErrPermissionDenied
	}

	//
	// 11. fetch roles
	//
	roles, err := b.fetchChefRoles(ctx, req.Storage, clientName)
	if err != nil {
		b.Logger().Error("Failed to fetch Chef roles", "client_name", clientName)
		b.storeLoginError(ctx, req.Storage, clientName, "chef_roles_fetch_failed", "Failed to fetch Chef roles")
		return nil, logical.ErrPermissionDenied
	}

	//
	// 12. map roles → policies
	//
	policies := mapRolesToPolicies(ctx, req.Storage, roles)
	if len(policies) == 0 {
		b.Logger().Error("No valid policies found", "client_name", clientName)
		b.storeLoginError(ctx, req.Storage, clientName, "no_valid_policies", "No valid policies found for client roles")
		return nil, logical.ErrPermissionDenied
	}

	//
	// 13. store last login info
	//
	entry, err = req.Storage.Get(ctx, "lastlogins/"+clientName)
	var lastLogins LastLogins

	if err == nil && entry != nil {
		// Load existing data
		if decodeErr := entry.DecodeJSON(&lastLogins); decodeErr != nil {
			b.Logger().Error("Failed to decode existing last logins", "client_name", clientName, "error", decodeErr)
			lastLogins = LastLogins{ClientName: clientName, Logins: []LoginRecord{}}
		}
	} else {
		// No existing data
		lastLogins = LastLogins{ClientName: clientName, Logins: []LoginRecord{}}
	}

	// Add new successful login record
	newRecord := LoginRecord{
		LoginAt:     time.Now().Unix(),
		ChallengeID: challengeID,
		Success:     true,
	}
	lastLogins.Logins = append(lastLogins.Logins, newRecord)

	// Keep only last 10 logins
	if len(lastLogins.Logins) > 10 {
		lastLogins.Logins = lastLogins.Logins[len(lastLogins.Logins)-10:]
	}

	entry, err = logical.StorageEntryJSON("lastlogins/"+clientName, lastLogins)
	if err != nil {
		b.Logger().Error("Failed to encode last logins", "client_name", clientName, "error", err)
		// Don't fail the login for this
	} else {
		if err := req.Storage.Put(ctx, entry); err != nil {
			b.Logger().Error("Failed to store last logins", "client_name", clientName, "error", err)
			// Don't fail the login for this
		}
	}

	//
	// 14. success
	//
	return &logical.Response{
		Auth: &logical.Auth{
			Policies: policies,
			Metadata: map[string]string{
				"client_name": clientName,
			},
			DisplayName: "chef-" + clientName,
			LeaseOptions: logical.LeaseOptions{
				TTL:       b.tokenTTL,
				MaxTTL:    b.tokenMaxTTL,
				Renewable: true,
			},
		},
	}, nil
}

func (b *backend) handleLastLogin(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
	clientName := data.Get("client_name").(string)

	entry, err := req.Storage.Get(ctx, "lastlogins/"+clientName)
	if err != nil {
		b.Logger().Error("Failed to retrieve last logins", "client_name", clientName, "error", err)
		return nil, err
	}

	if entry == nil {
		return &logical.Response{
			Data: map[string]interface{}{
				"message": "No login history found for client",
			},
		}, nil
	}

	var lastLogins LastLogins
	if err := entry.DecodeJSON(&lastLogins); err != nil {
		b.Logger().Error("Failed to decode last logins", "client_name", clientName, "error", err)
		return nil, err
	}

	return &logical.Response{
		Data: map[string]interface{}{
			"client_name": lastLogins.ClientName,
			"logins":      lastLogins.Logins,
		},
	}, nil
}

func (b *backend) handleLastLoginsList(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
	// List all keys under the "lastlogins/" prefix
	keys, err := req.Storage.List(ctx, "lastlogins/")
	if err != nil {
		b.Logger().Error("Failed to list last logins", "error", err)
		return nil, err
	}

	return logical.ListResponse(keys), nil
}

// storeLoginError adds a failed login record to the last logins list
func (b *backend) storeLoginError(ctx context.Context, storage logical.Storage, clientName, errorType, errorMsg string) {
	entry, err := storage.Get(ctx, "lastlogins/"+clientName)
	var lastLogins LastLogins

	if err == nil && entry != nil {
		// Load existing data
		if decodeErr := entry.DecodeJSON(&lastLogins); decodeErr != nil {
			b.Logger().Error("Failed to decode existing last logins for error update", "client_name", clientName, "error", decodeErr)
			lastLogins = LastLogins{ClientName: clientName, Logins: []LoginRecord{}}
		}
	} else {
		// No existing data
		lastLogins = LastLogins{ClientName: clientName, Logins: []LoginRecord{}}
	}

	// Add new error record
	newRecord := LoginRecord{
		LoginAt:   time.Now().Unix(),
		Success:   false,
		ErrorType: errorType,
		ErrorMsg:  errorMsg,
	}
	lastLogins.Logins = append(lastLogins.Logins, newRecord)

	// Keep only last 10 logins
	if len(lastLogins.Logins) > 10 {
		lastLogins.Logins = lastLogins.Logins[len(lastLogins.Logins)-10:]
	}

	// Store updated data
	entry, err = logical.StorageEntryJSON("lastlogins/"+clientName, lastLogins)
	if err != nil {
		b.Logger().Error("Failed to encode last logins error", "client_name", clientName, "error", err)
		return
	}

	if err := storage.Put(ctx, entry); err != nil {
		b.Logger().Error("Failed to store last logins error", "client_name", clientName, "error", err)
	}
}
