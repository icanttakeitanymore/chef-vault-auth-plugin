# Chef Vault Auth Plugin

A Vault/OpenBao authentication plugin that enables authentication using Chef client's rsa key.

## Usage

### Authentication Workflow

The Chef Vault Auth Plugin uses a **challenge-response authentication** mechanism based on RSA signatures.

### Policy Mapping

The Chef Vault Auth Plugin derives Vault policies directly from the node's roles in Chef.

### How it works

- During authentication, the plugin queries the Chef Server for the node's metadata
- The node's **run list / roles** are extracted
- Each Chef role is mapped to a Vault policy with the same name

### Mapping Rule

Chef Role → Vault Policy

### Example

If a node has the following run list in Chef:

```json
{
  "run_list": [
    "role[web]",
    "role[monitoring]"
  ]
}
````

Then the resulting Vault token will include:

```json
"policies": ["default", "web", "monitoring"]
```

### Important Notes

* Only `role[...]` entries are used for mapping (recipes are ignored)
* Policy names in Vault must match Chef role names
* Missing policies in Vault may result in limited or no access
* Chef roles act as the **source of truth** for Vault authorization

## Token TTL Configuration

The plugin supports configurable token lifetimes for issued authentication tokens:

### Configuration Parameters

- `token_ttl` - Default TTL for issued tokens (default: "1h")
- `token_max_ttl` - Maximum allowed TTL for tokens (default: "24h")

### Examples

Set default token TTL to 30 minutes:
```bash
vault write auth/chef/config token_ttl=30m
```

Set maximum token TTL to 8 hours:
```bash
vault write auth/chef/config token_max_ttl=8h
```

Configure both:
```bash
vault write auth/chef/config token_ttl=1h token_max_ttl=12h
```

### Supported Duration Formats

TTL values support Go duration format:
- `30s` - 30 seconds
- `5m` - 5 minutes  
- `1h` - 1 hour
- `24h` - 24 hours
- `168h` - 1 week

### Token Renewal

Tokens issued by this plugin are renewable within their maximum TTL limits.

## Resilience and Connection Handling

This plugin has been refactored to handle intermittent connection failures and TLS state changes that can occur in Vault/OpenBao clusters:

### Client Factory Pattern
- Vault API clients are created fresh on-demand, never cached as persistent singletons
- Chef API clients are recreated for each request to avoid stale connections
- No long-lived HTTP clients or transports are stored in backend state

### Retry Logic
- Automatic retry with exponential backoff for connection errors
- Retries on: EOF, connection reset, TLS handshake failures, "internal error"
- Up to 3 retry attempts with 100ms to 1s backoff intervals

### Error Detection
- Intelligent detection of retryable vs non-retryable errors
- Network and TLS-related errors trigger retries
- Non-retryable errors (auth failures, invalid data) fail immediately

### Stateless Backend
- Backend remains stateless regarding external connections
- No persistent client state that could become stale after cluster changes
- Compatible with Vault plugin multiplexing and TLS provider patterns

## Step-by-Step Process

**1. Request a Challenge**

Your client initiates authentication by requesting a challenge from Vault/OpenBao:

```http
POST /v1/auth/chef/challenge
{
  "client_name": "01.vault.east.local"
}
```

The server responds with:

```json
{
  "data": {
    "challenge_id": "abc123...",
    "nonce": "xyz789...",
    "timestamp": 1234567890,
    "method": "POST",
    "path": "/v1/auth/chef/login"
  }
}
```

**2. Construct the Signing String**

Build a string to sign by joining these components with newlines:

```
CLIENT_NAME\n
CHALLENGE_ID\n
NONCE\n
TIMESTAMP\n
METHOD\n
PATH
```

Example:
```
01.vault.east.local
abc123xyz
nonce789
1234567890
POST
/v1/auth/chef/login
```

**3. Sign the String**

Using your Chef client's private key, sign the string with RSA-SHA256 (PKCS#1 v1.5 padding) and encode the result in base64:

```python
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
import base64

private_key = serialization.load_pem_private_key(open("client.pem", "rb").read(), password=None)

signature = private_key.sign(
    string_to_sign.encode(),
    padding.PKCS1v15(),
    hashes.SHA256(),
)

signature_b64 = base64.b64encode(signature).decode()
```

**4. Submit Login Request**

Send the signed response back to Vault/OpenBao:

```http
POST /v1/auth/chef/login
{
  "client_name": "01.vault.east.local",
  "challenge_id": "abc123xyz",
  "signature": "base64-encoded-signature..."
}
```

**5. Receive Auth Token**

Upon successful verification, Vault returns an auth token with detailed information:

```python
{
    'auth': {
        'accessor': 'mKqIvyJUlmPmrrt82NgnxxC5',
        'client_token': 's.H8D5869YWc4qL0HJdiPziEx3',
        'entity_id': '',
        'lease_duration': 3600,
        'metadata': {'client_name': '01.vault.east.local'},
        'mfa_requirement': None,
        'num_uses': 0,
        'orphan': True,
        'policies': ['default', 'vault'],
        'renewable': False,
        'token_policies': ['default', 'vault'],
        'token_type': 'service'
    },
    'data': None,
    'lease_duration': 0,
    'lease_id': '',
    'renewable': False,
    'request_id': 'e2db2f96-5c72-a8d1-7a1c-210129a1f108',
    'warnings': ['TTL of "768h" exceeded the effective max_ttl of "1h"; TTL value is capped accordingly'],
    'wrap_info': None
}
```

**Key Response Fields:**

- `client_token`: The auth token to use for subsequent Vault API calls
- `policies`: List of policies attached to this token (`default`, `vault`, or custom policies)
- `lease_duration`: Token TTL in seconds (3600 = 1 hour)
- `metadata`: Contains the authenticated `client_name`
- `accessor`: Token accessor for use in audit logs
- `token_type`: Always `service` for this auth method
- `orphan`: Token is not tied to a parent token
- `renewable`: Indicates if token can be renewed (false by default)

### Python Example

Here's a complete Python client implementation:

```python
import requests
import base64
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

VAULT_ADDR = "https://127.0.0.1:8200"
MOUNT = "auth/chef"
CLIENT_NAME = "01.vault.east.local"
PRIVATE_KEY_PATH = "/etc/cinc/client.pem"

def load_private_key(path):
    """Load Chef client private key"""
    with open(path, "rb") as f:
        return serialization.load_pem_private_key(f.read(), password=None)

def get_challenge():
    """Step 1: Request challenge from Vault"""
    r = requests.post(
        f"{VAULT_ADDR}/v1/{MOUNT}/challenge",
        json={"client_name": CLIENT_NAME},
        verify=False  # For testing only
    )
    r.raise_for_status()
    return r.json()["data"]

def sign_string(private_key, message: str) -> str:
    """Step 3: Sign the challenge string"""
    sig = private_key.sign(
        message.encode(),
        padding.PKCS1v15(),
        hashes.SHA256(),
    )
    return base64.b64encode(sig).decode()

def login(challenge, signature):
    """Step 4: Submit signed challenge for login"""
    payload = {
        "client_name": CLIENT_NAME,
        "challenge_id": challenge["challenge_id"],
        "signature": signature,
    }
    
    r = requests.post(
        f"{VAULT_ADDR}/v1/{MOUNT}/login",
        json=payload,
        verify=False  # For testing only
    )
    r.raise_for_status()
    return r.json()

if __name__ == "__main__":
    # Load the private key
    key = load_private_key(PRIVATE_KEY_PATH)
    
    # Step 1: Get challenge
    challenge = get_challenge()
    
    # Step 2: Build string to sign
    string_to_sign = "\n".join([
        CLIENT_NAME,
        challenge["challenge_id"],
        challenge["nonce"],
        str(challenge["timestamp"]),
        challenge["method"],
        challenge["path"],
    ])
    
    # Step 3: Sign the string
    signature = sign_string(key, string_to_sign)
    
    # Step 4: Submit login
    auth_response = login(challenge, signature)
    
    # Extract auth details
    auth = auth_response['auth']
    print(f"✓ Authentication successful!")
    print(f"  Token: {auth['client_token']}")
    print(f"  Policies: {', '.join(auth['token_policies'])}")
    print(f"  TTL: {auth['lease_duration']}s ({auth['lease_duration'] // 3600}h)")
    print(f"  Accessor: {auth['accessor']}")
    print(f"  Client: {auth['metadata']['client_name']}")
    
    # Use the token for subsequent API calls
    vault_token = auth['client_token']
    # requests.get(f"{VAULT_ADDR}/v1/secret/data/my-secret", headers={"X-Vault-Token": vault_token})
```


### Security Notes

- The challenge is **time-limited** (typically 5 minutes)
- Each challenge can only be used **once**
- The signature proves you possess the private key without ever sending it
- The timestamp in the signature string prevents replay attacks
- Always use HTTPS/TLS for Vault communication

## Installation

### Prerequisites

- Vault or OpenBao instance (v1.12+)
- Chef/Cinc Server with API access
- A Chef client identity for OpenBao/Vault to use

### Build the Plugin

```bash
go build -o chef-auth-plugin
```

### Expected configs in Vault/OpenBao
1. You should define `plugin_directory` in config.

### Enable the Plugin in Vault/OpenBao

1. Copy the binary to your Vault plugins directory:

```bash
cp chef-auth-plugin /vault/plugins/
chmod +x /vault/plugins/chef-auth-plugin
```

2. Register the plugin with Vault:

```bash
vault plugin register \
  -sha256="$(sha256sum /vault/plugins/chef-auth-plugin | cut -d' ' -f1)" \
  auth chef-auth-plugin
```

3. Enable the auth method:

```bash
vault auth enable -path=chef chef-auth-plugin
```

Or with OpenBao:

```bash
bao auth enable -path=chef chef-auth-plugin
```

## Last Login Storage

The Chef Vault Auth Plugin automatically stores the last 10 login attempts for each client, including timestamps, challenge IDs, success/failure status, and error details. This feature helps with auditing, monitoring user access patterns, and troubleshooting authentication issues.

### Retrieving Last Login Information

To check the recent login history for a client:

```http
GET /v1/auth/chef/lastlogin/{client_name}
```

**Example Response:**

```json
{
  "data": {
    "client_name": "01.vault.east.local",
    "logins": [
      {
        "login_at": 1640995200,
        "challenge_id": "abc123xyz...",
        "success": true
      },
      {
        "login_at": 1640995100,
        "success": false,
        "error_type": "signature_verification_failed",
        "error_msg": "Signature verification failed"
      },
      {
        "login_at": 1640995000,
        "success": false,
        "error_type": "challenge_expired",
        "error_msg": "Challenge has expired"
      }
    ]
  }
}
```

**Response Fields:**

- `client_name`: The Chef client name
- `logins`: Array of login records (maximum 10, most recent first)

**Login Record Fields:**

- `login_at`: Unix timestamp of the login attempt
- `challenge_id`: The challenge ID used (only present for successful logins)
- `success`: Boolean indicating if the login was successful
- `error_type`: Error category (only present for failed logins)
- `error_msg`: Detailed error message (only present for failed logins)

**Error Types:**

- `challenge_not_found`: Challenge ID not found or storage error
- `challenge_decode_failed`: Failed to decode stored challenge data
- `challenge_expired`: Challenge has expired
- `clock_skew`: Clock skew detected between client and server
- `client_mismatch`: Client name does not match challenge
- `path_method_mismatch`: Request path or method does not match challenge
- `signature_decode_failed`: Failed to decode base64 signature
- `chef_key_fetch_failed`: Failed to fetch Chef public key
- `signature_verification_failed`: Signature verification failed
- `chef_roles_fetch_failed`: Failed to fetch Chef roles
- `no_valid_policies`: No valid policies found for client roles

If no login history has been recorded for the client, the response will be:

```json
{
  "data": {
    "message": "No login history found for client"
  }
}
```

### Listing All Clients with Login History

To get a list of all clients that have login history:

```http
LIST /v1/auth/chef/lastlogins
```

**Example Response:**

```json
{
  "data": {
    "keys": [
      "01.vault.east.local",
      "web-server-01.example.com",
      "db-server-02.example.com"
    ]
  }
}
```

**Response Fields:**

- `keys`: Array of client names that have login history stored

This endpoint is useful for administrators to see which clients have attempted authentication and may need monitoring or troubleshooting.

## Configuration

### Configure Chef Server Connection

```bash
vault write auth/chef/config \
    chef_url="https://cinc.east.local" \
    chef_org="chef" \
    client_name="openbao" \
    key_path="/etc/openbao/openbao.key" \
    token_ttl="1h" \
    token_max_ttl="24h"
```

**Parameters:**

- `chef_url`: URL to your Chef/Cinc Server (e.g., `https://chef.example.com`)
- `chef_org`: Organization name on the Chef Server
- `client_name`: The Chef client identity that OpenBao/Vault will use to authenticate
- `key_path`: Path to the private key file for the Chef client (must be readable by the Vault/OpenBao process)
- `token_ttl`: Default TTL for issued tokens (default: "1h")
- `token_max_ttl`: Maximum allowed TTL for tokens (default: "24h")

### Set Up Chef ACLs

The Chef client used by Vault/OpenBao needs appropriate permissions. Grant it access to read clients and containers:

```bash
knife acl grant containers read openbao
knife acl grant clients read openbao
```


### Chef Helper example

Somewhere here: https://github.com/icanttakeitanymore/openbao/blob/master/libraries/helper.rb, look for 
`
    def chef_vault_auth(key_path)
`