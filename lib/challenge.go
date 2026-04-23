package chefauth

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/hashicorp/vault/sdk/framework"
	"github.com/hashicorp/vault/sdk/logical"
)

func (b *backend) handleChallenge(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
	clientName := data.Get("client_name").(string)

	challengeID := uuid.NewString()
	nonce := uuid.NewString()

	now := time.Now().Unix()

	ch := Challenge{
		ClientName: clientName,
		Nonce:      nonce,
		Timestamp:  now,
		Method:     "POST",
		Path:       req.MountPoint + "login", // bind to real mount path
		ExpiresAt:  now + 60,
	}

	entry, err := logical.StorageEntryJSON("challenges/"+challengeID, ch)
	if err != nil {
		return nil, err
	}

	if err := req.Storage.Put(ctx, entry); err != nil {
		return nil, err
	}

	return &logical.Response{
		Data: map[string]interface{}{
			"challenge_id": challengeID,
			"nonce":        nonce,
			"timestamp":    now,
			"method":       ch.Method,
			"path":         ch.Path,
		},
	}, nil
}
