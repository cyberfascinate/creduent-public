# CREDUENT-016: RFC 8693 OAuth 2.0 Token Exchange Bridge & CIMD

| Field | Value |
| :--- | :--- |
| **Number** | CREDUENT-016 |
| **Title** | RFC 8693 OAuth 2.0 Token Exchange Bridge & CIMD |
| **Status** | Active |
| **Version** | 1.0 |
| **Author** | Kashish Kanojia (`kashish@idevsec.com`) |
| **Steward** | IDevSec |
| **Requires** | CREDUENT-001, CREDUENT-004, CREDUENT-007 |

---

## 1. Abstract

This specification defines the **Creduent OAuth 2.0 Token Exchange Bridge (RFC 8693)** and **OAuth Client ID Metadata Document (CIMD)** projection. It converts verified `creduent://` agent identities and `CREDUENT-007` delegation chains into enterprise `EdDSA` JWTs carrying nested `act` delegation claims for Okta, Microsoft Entra ID, and Auth0, and projects agent manifests into zero-registration MCP OAuth CIMD documents with `OKP` (`Ed25519`) JWKS keys.

---

## 2. RFC 8693 Token Exchange Profile

### 2.1 Grant & Token Type Identifiers

* **`grant_type`**: `urn:ietf:params:oauth:grant-type:token-exchange`
* **`subject_token_type`**: `urn:creduent:params:oauth:token-type:cdt` (when presenting a `CREDUENT-007` CDT chain) or `urn:creduent:params:oauth:token-type:consent-grant` (when presenting a Tier 1 `ConsentGrant`).
* **`requested_token_type`**: `urn:ietf:params:oauth:token-type:access_token` or `urn:ietf:params:oauth:token-type:jwt`.

### 2.2 Enterprise JWT & Nested `act` Claim (RFC 8693 Section 4.1)

When an authorization server or token-exchange bridge issues an enterprise JWT (`alg: "EdDSA"`), it MUST map the verified delegation chain into nested `act` claims:

```json
{
  "iss": "https://creduent.idevsec.com",
  "sub": "mailto:alice@acme.com",
  "aud": "https://api.enterprise.internal",
  "scope": "invoice.read",
  "iat": 1765840000,
  "exp": 1765840300,
  "jti": "urn:uuid:...",
  "act": {
    "sub": "creduent://acme.com/orchestrator",
    "act": {
      "sub": "creduent://acme.com/subagent"
    }
  }
}
```

---

## 3. OAuth Client ID Metadata Document (CIMD) Projection

For zero-registration MCP OAuth flows (`draft-ietf-oauth-client-id-metadata-document`), `export_cimd_metadata()` projects a `creduent://` agent identity into an HTTPS metadata document:

* **`client_id`**: HTTPS URL (e.g., `https://<domain>/.well-known/creduent-oauth.json`).
* **`creduent_uri`**: Canonical `creduent://<domain>/<agent>` URI.
* **`grant_types`**: `["authorization_code", "urn:ietf:params:oauth:grant-type:token-exchange"]`.
* **`token_endpoint_auth_method`**: `"private_key_jwt"`.
* **`jwks`**: Standard JWK Set containing the agent's Ed25519 public key (`kty: "OKP"`, `crv: "Ed25519"`, `alg: "EdDSA"`, `use: "sig"`).
