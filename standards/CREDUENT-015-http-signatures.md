# CREDUENT-015: Wire-Level HTTP Message Signatures Profile (RFC 9421)

| Field | Value |
| :--- | :--- |
| **Number** | CREDUENT-015 |
| **Title** | Wire-Level HTTP Message Signatures Profile (RFC 9421) |
| **Status** | Active |
| **Version** | 1.0 |
| **Author** | Kashish Kanojia (`kashish@idevsec.com`) |
| **Steward** | IDevSec |
| **Requires** | CREDUENT-001, CREDUENT-004, CREDUENT-007 |

---

## 1. Abstract

This specification defines the Creduent profile for **RFC 9421 HTTP Message Signatures** and **RFC 9530 HTTP Digest Fields**. It binds HTTP requests and responses directly to an agent's `creduent://` URI (`keyid`) and Ed25519 signing key, providing wire-level integrity, non-repudiation, body digest verification, and anti-replay protection across untrusted networks, MCP gateways, and LLM proxies.

---

## 2. Motivation

Bearer tokens and static API keys can be intercepted, logged, or replayed from unauthorized hosts. While `CREDUENT-007` defines Proof-of-Possession (`PoP`) headers specifically for delegation token presentation, gateways and agent-to-agent endpoints also require a standard, interoperable HTTP wire-signing profile that:

1. Covers HTTP method, target URI, `Content-Digest`, and arbitrary headers (such as `Authorization` or `X-Creduent-CDT`).
2. Identifies the signer directly by its `creduent://` URI in the RFC 9421 `keyid` parameter.
3. Works seamlessly with Envoy, Kong, Cloudflare Workers, Bifrost, and standard HTTP libraries.
4. Produces SHA-256 `Content-Digest` values that feed into signed execution receipts (`CREDUENT` Milestone 5.3).

---

## 3. Normative Profile Parameters

### 3.1 Signature Algorithm and Key Identifier

* **`alg`**: MUST be `"ed25519"` (RFC 9421 Section 3.3.6).
* **`keyid`**: MUST be the agent's canonical `creduent://` URI (for example, `"creduent://acme.com/orchestrator"` or `"creduent://acme.com/orchestrator#key-1"`). Verifiers MAY also accept `did:creduent:` or `did:web:` identifiers when mapped to a verified public key.
* **`created`**: REQUIRED integer Unix timestamp (seconds since 1970-01-01T00:00:00Z).
* **`expires`**: OPTIONAL integer Unix timestamp. If present, verifiers MUST reject the message when `now > expires`.
* **`nonce`**: REQUIRED for anti-replay protection in gateway enforcement. A unique random string (minimum 128 bits of entropy, such as UUIDv4 or base64url).
* **`tag`**: OPTIONAL string. Defaults to `"creduent-agent-http"`.
* **Signature Label**: Defaults to `sig1`.

### 3.2 Covered Components

1. **Bodyless Requests (`GET`, `DELETE`, `HEAD`, or empty body)**:
   * Default covered components: `("@method" "@target-uri")`.
2. **Requests with Body (`POST`, `PUT`, `PATCH`, or non-empty body)**:
   * Senders MUST compute the SHA-256 digest of the raw request body bytes and emit `Content-Digest: sha-256=:<base64>:` per RFC 9530.
   * Default covered components: `("@method" "@target-uri" "content-digest")`.
3. **Additional Headers**:
   * Senders MAY append additional lowercase header names (for example, `"authorization"`, `"x-creduent-cdt"`) to the covered components list.

---

## 4. Signature Base Construction (RFC 9421 Section 2.5)

The signature base is an ASCII string constructed from the covered components in exact list order, one line per component, followed by the `"@signature-params"` line with **no trailing newline** (for example, over raw request body `{"invoice_id":"inv-42"}`):

```text
"@method": POST
"@target-uri": https://mcp.acme.com/v1/tools/invoice
"content-digest": sha-256=:/EpqTwCmMJWec/vV00pruoQR7UF0we5yMLVqQ/AN1D8=:
"@signature-params": ("@method" "@target-uri" "content-digest");created=1765840000;keyid="creduent://acme.com/orchestrator";alg="ed25519";nonce="9f8e7d6c5b4a";tag="creduent-agent-http"
```

### 4.1 Derived Component Resolution

* `@method`: Uppercase HTTP method (e.g., `POST`).
* `@target-uri`: Full target URL including scheme, authority, path, and query string.
* `@authority`: Lowercase host (and port if non-default).
* `@path`: URL path (`/` if empty).
* `@scheme`: Lowercase URL scheme (`http` or `https`).
* `@query`: Query string starting with `?` (or `?` if empty).

### 4.2 Emitted HTTP Headers

* `Signature-Input`: `sig1=("@method" "@target-uri" "content-digest");created=...;keyid="creduent://...";alg="ed25519";nonce="...";tag="creduent-agent-http"`
* `Signature`: `sig1=:<base64_ed25519_signature>:`
* `Content-Digest` (when body is non-empty): `sha-256=:<base64_sha256_digest>:`

---

## 5. Verification & Anti-Replay Rules

A verifier MUST execute the following checks in fail-closed order:

1. **Header Presence**: Both `Signature-Input` and `Signature` MUST be present (`HTTP_SIG_MISSING`).
2. **Parameter Parsing**: Parse the matching label (`sig1` or first valid label). `alg` MUST equal `"ed25519"`, `keyid` MUST be present, and `created` MUST be a valid integer (`HTTP_SIG_MALFORMED`).
3. **Temporal Window**:
   * Reject if `created > now + max_clock_skew_seconds` (default `60`s).
   * Reject if `now - created > max_age_seconds` (default `300`s).
   * Reject if `expires` is present and `now > expires` (`HTTP_SIG_EXPIRED`).
4. **Anti-Replay Nonce Check**: If a nonce store or replay callback is configured, reject previously seen `(keyid, nonce)` pairs (`HTTP_SIG_REPLAY`).
5. **Content-Digest Verification**: If `"content-digest"` is in covered components (or `Content-Digest` is present with a body), recompute SHA-256 over the raw body bytes and compare in constant time (`HTTP_SIG_DIGEST_MISMATCH`).
6. **Public Key Lookup**: Resolve `keyid` via `trusted_keys`, local cache, or `CREDUENT-004` (`https://<domain>/.well-known/creduent.json` + `_creduent.<domain>` DNS TXT) (`HTTP_SIG_KEY_NOT_FOUND`).
7. **Ed25519 Signature Verification**: Reconstruct the exact RFC 9421 signature base using the sender's `Signature-Input` parameter string and verify the Ed25519 signature bytes (`HTTP_SIG_INVALID`).

---

## 6. Standard Error Codes

| Error Code | Condition |
| :--- | :--- |
| `HTTP_SIG_MISSING` | Missing `Signature` or `Signature-Input` header. |
| `HTTP_SIG_MALFORMED` | Unparseable header syntax, missing `keyid`/`created`, or unsupported `alg`. |
| `HTTP_SIG_EXPIRED` | `created` outside `max_age_seconds` / clock skew window, or `now > expires`. |
| `HTTP_SIG_REPLAY` | `(keyid, nonce)` pair already observed within the replay window. |
| `HTTP_SIG_DIGEST_MISMATCH` | `Content-Digest` header does not match SHA-256 of raw HTTP body bytes. |
| `HTTP_SIG_KEY_NOT_FOUND` | `keyid` could not be resolved to an Ed25519 public key. |
| `HTTP_SIG_INVALID` | Ed25519 signature verification failed against the reconstructed signature base. |
