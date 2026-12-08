# CREDUENT-013: Ephemeral Subagent Pointer Resolution

| Field | Value |
| :--- | :--- |
| **Number** | CREDUENT-013 |
| **Title** | Ephemeral Subagent Pointer Resolution |
| **Status** | Active |
| **Version** | 1.0 |
| **Author** | Kashish Kanojia (`kashish@idevsec.com`) |
| **Steward** | IDevSec |
| **Requires** | CREDUENT-001, CREDUENT-004, CREDUENT-007, CREDUENT-010 |

---

## 1. Abstract

This specification defines short-lived, CDT-signed (`CREDUENT-007`) **Ephemeral Subagent Pointers** under `creduent://` organization namespaces, cryptographically anchored back to the parent domain's DNSSEC-verified public key. Ephemeral pointers enable multi-agent orchestrators, serverless runtimes, and tool pipelines to spawn temporary subagents with verifiable identities, Proof-of-Possession (`PoP`) authentication, and attenuated capabilities without registering every ephemeral worker in DNS TXT records, persistent registry databases, or `CREDUENT-010` StatusLists.

---

## 2. Motivation

Autonomous orchestrators frequently spawn dozens or hundreds of short-lived subagents whose lifetimes range from seconds to a single workflow run:
1. Writing every ephemeral subagent to a persistent registry and allocating monotonic `CREDUENT-010` StatusList bits creates unnecessary state bloat and latency.
2. Leaving subagents unauthenticated prevents downstream MCP servers, API gateways, and peer agents from verifying parent provenance, capability attenuation, or revocation status.

`CREDUENT-013` resolves this by allowing a verified parent agent to mint ephemeral subagent keypairs locally and issue self-contained, short-lived pointers anchored to the parent's long-lived DNSSEC-verified identity.

---

## 3. URI & Pointer Format

### 3.1 Ephemeral Subagent URI Convention

An ephemeral subagent URI MUST use a `#ephemeral:<nonce>` fragment anchored directly to its parent `creduent://` (or legacy `agent://`) URI:

```text
creduent://<namespace>/<parent-agent>#ephemeral:<nonce-or-id>
```

### 3.2 Normative Pointer Schema

| Field | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `version` | `string` | Yes | Protocol schema version (`"1.0"`). |
| `type` | `string` | Yes | MUST equal `"EphemeralSubagentPointer"`. |
| `parent_agent_id` | `string` | Yes | Parent `creduent://` URI whose `creduent.json` / DNSSEC key signs the pointer. |
| `subagent_id` | `string` | Yes | Fragment URI `<parent_agent_id>#ephemeral:<nonce>`. |
| `subagent_public_key` | `string` | Yes | Ephemeral Ed25519 public key (`ed25519:<base64>`). |
| `capabilities` | `string[]` | Yes | Attenuated capabilities granted to this ephemeral subagent. |
| `issued_at` | `string` | Yes | RFC 3339 UTC timestamp (`Z` suffix). |
| `expires_at` | `string` | Yes | RFC 3339 UTC expiry timestamp (`Z` suffix). |
| `ttl_seconds` | `integer` | Yes | Declared lifetime in seconds (`1 <= ttl_seconds <= 3600`). |
| `nonce` | `string` | Yes | Unique per-pointer nonce matching the `#ephemeral:<nonce>` suffix. |
| `delegation_token` | `object` | Optional | Embedded `CREDUENT-007` CDT signed by the parent for multi-hop/gateway enforcement. |
| `signature` | `string` | Yes | Base64 Ed25519 signature over the RFC 8785 JCS canonicalized object (excluding `signature`). |

### 3.3 Example Payload

```json
{
  "version": "1.0",
  "type": "EphemeralSubagentPointer",
  "parent_agent_id": "creduent://acme.com/orchestrator",
  "subagent_id": "creduent://acme.com/orchestrator#ephemeral:9f3a1c2b",
  "subagent_public_key": "ed25519:...",
  "capabilities": ["invoice.read"],
  "issued_at": "2026-12-08T14:00:00Z",
  "expires_at": "2026-12-08T14:15:00Z",
  "ttl_seconds": 900,
  "nonce": "9f3a1c2b",
  "signature": "<base64-ed25519-signature>"
}
```

---

## 4. Two-Step Resolution Algorithm

Verifiers resolving a pointer end-to-end (`resolve_ephemeral_pointer` / `resolveEphemeralPointer`) MUST execute the following steps fail-closed:

1. **Parent Identity & DNSSEC Resolution:**
   - Parse `parent_agent_id` (stripping any `#fragment`) and resolve the parent's `/.well-known/creduent.json` (with `agent.json` fallback per `CREDUENT-004`) or Root/Node registry attestation.
   - Verify the parent's Ed25519 signature locally (`CREDUENT-001`).
   - When `require_dnssec` is enabled (default `true` for online resolution), verify that the parent domain's DNSSEC chain (`RRSIG` via DoH) validated (`dnssec_verified == true`).
   - Check parent revocation status (`CREDUENT-010` StatusList or HTTP `410 Gone`).

2. **Pointer Verification:**
   - Assert `type == "EphemeralSubagentPointer"` and `subagent_id` begins with `<parent_agent_id>#ephemeral:`.
   - Assert `issued_at < now < expires_at` and `(expires_at - issued_at) <= max_ttl_seconds` (default `3600` seconds).
   - Assert `capabilities` is a strict subset of the verified parent's `capabilities` (unless the parent holds `"*"`).
   - Verify `signature` over the RFC 8785 JCS canonicalized pointer (without `signature`) against the verified parent `public_key`.
   - If `delegation_token` is present, verify the `CREDUENT-007` CDT chain against `parent_public_key` and confirm `delegate_public_key == subagent_public_key`.

---

## 5. Stateless Registry Verification (`POST /ephemeral/verify`)

Registries MAY expose a stateless verification endpoint so lightweight gateways can delegate parent lookup and cascade revocation checks without storing ephemeral workers:

- **Request:**
  ```json
  {
    "pointer": { "...": "..." },
    "required_capability": "invoice.read"
  }
  ```
- **Response (`200 OK`):**
  ```json
  {
    "valid": true,
    "parent_agent_id": "creduent://acme.com/orchestrator",
    "subagent_id": "creduent://acme.com/orchestrator#ephemeral:9f3a1c2b",
    "subagent_public_key": "ed25519:...",
    "capabilities": ["invoice.read"],
    "expires_at": "2026-12-08T14:15:00Z",
    "reason": "ok"
  }
  ```

Registries MUST NOT persist ephemeral subagent records into permanent agent tables or `CREDUENT-010` StatusList bitvectors.

---

## 6. Subagent Proof-of-Possession (`PoP`) Binding

When an ephemeral subagent invokes an external MCP server or API, it MUST authenticate HTTP requests using its own ephemeral private key (`subagent_public_key`) via `CREDUENT-007` PoP headers (`X-Creduent-Agent: <subagent_id>`, `X-Creduent-PoP`, `X-Creduent-PoP-Timestamp`), presenting the signed pointer as its delegation proof.

---

## 7. Security Considerations

1. **Cascade Revocation:** Revoking or rotating the parent key immediately invalidates all outstanding ephemeral pointers anchored to that parent.
2. **Privilege Escalation Prevention:** Pointers claiming capabilities absent from the verified parent manifest MUST be rejected fail-closed.
3. **Short-TTL Replay Window:** Enforcing `MAX_EPHEMERAL_TTL_SECONDS = 3600` bounds exposure if an ephemeral worker memory snapshot is compromised.
4. **DNSSEC Downgrade Resistance:** High-assurance verifiers MUST set `require_dnssec = true` so spoofed DNS responses cannot substitute an attacker's parent key.
