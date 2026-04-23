package chefauth

import (
	"context"

	"github.com/hashicorp/vault/sdk/logical"
)

// denyRoles contains roles that should never be mapped to Vault policies
var denyRoles = map[string]struct{}{
	"root":    {},
	"admin":   {},
	"default": {},
}

// mapRolesToPolicies converts Chef roles to Vault policies,
// filtering out denied roles
func mapRolesToPolicies(ctx context.Context, s logical.Storage, roles []string) []string {
	var out []string

	for _, r := range roles {
		if _, denied := denyRoles[r]; denied {
			continue
		}
		out = append(out, r)
	}

	return out
}
