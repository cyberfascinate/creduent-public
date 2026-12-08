# CREDUENT-012: Least-Disclosure Capability Discovery API

| Field | Value |
| :--- | :--- |
| **Number** | CREDUENT-012 |
| **Title** | Least-Disclosure Capability Discovery API |
| **Status** | Active |
| **Version** | 1.0 |
| **Author** | Kashish Kanojia (`kashish@idevsec.com`) |
| **Steward** | IDevSec |
| **Requires** | CREDUENT-001, CREDUENT-003, CREDUENT-005, CREDUENT-010, CREDUENT-011 |

---

## 1. Abstract

This specification defines `GET /agents?capability=...`, a privacy-preserving, least-disclosure capability discovery API for Creduent Root and Node registries. Unlike full-directory enumeration, least-disclosure discovery allows orchestrators, MCP gateways, and peer agents to locate verified agents supporting a specific capability without exposing unrelated agent capabilities, owner contact metadata, or internal enterprise fleet topology.

---

## 2. Motivation

Prior to `CREDUENT-012`, registries either required exact `agent_id` knowledge (`GET /resolve/{agent_id}`) or returned unredacted `list_agents()` payloads containing every registered agent, its full capability set, `owner` metadata, and private metadata. In enterprise environments, unredacted directory dumps enable fleet enumeration, reveal internal tooling inventory, and leak administrative contacts.

---

## 3. Query Parameters (`GET /agents`)

Registries compliant with `CREDUENT-012` MUST support the following optional query parameters on `GET /agents`:

| Parameter | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `capability` | `string` | `null` | Case-insensitive exact capability identifier to match (e.g., `invoice.read`, `code.review`). |
| `protocol` | `string` | `null` | Optional transport protocol hint filter (`mcp`, `a2a`, `openapi`, `grpc`, `ws`). |
| `trust_level` | `string` | `null` | Optional minimum or exact trust level filter (`verified`, `trusted`). |
| `disclosure` | `string` | `minimal` when `capability` is provided; `full` otherwise | Projection mode: `minimal` (least-disclosure) or `full` (backward-compatible legacy mode for `public` agents). |
| `limit` | `integer` | `50` | Maximum results to return, bounded to `[1, 100]`. |
| `federated` | `boolean` | `false` | Root Registry (`creduent.idevsec.com`) only: when `true`, includes `federated_nodes` directory hints for Root-attested Nodes without blocking on synchronous cross-node fan-out. |

When `capability` is supplied and `disclosure` is omitted, registries MUST default to `disclosure=minimal` (least-disclosure projection).

---

## 4. Least-Disclosure Response Schema (`disclosure=minimal`)

When `disclosure=minimal` is active, each returned agent entry MUST contain **only** the minimal fields required to verify and invoke the requested capability:

```json
{
  "agents": [
    {
      "agent_id": "creduent://acme.com/billing-bot",
      "did": "did:creduent:acme.com:billing-bot",
      "matched_capability": "invoice.read",
      "trust_level": "verified",
      "protocol": "mcp",
      "endpoint": "https://agents.acme.com/billing/mcp",
      "public_key": "ed25519:...",
      "status_list": {
        "id": "https://registry.acme.com/statuslist/default#42",
        "statusListIndex": "42",
        "statusListCredential": "https://registry.acme.com/statuslist/default"
      },
      "visibility": "public",
      "registry_id": "creduent://acme.com/registry"
    }
  ],
  "count": 1,
  "disclosure": "minimal",
  "federated_nodes": []
}
```

### 4.1 Mandatory Redactions under Least-Disclosure

Under `disclosure=minimal`, the registry MUST omit:
1. All unrelated `capabilities` not matching the `capability` query.
2. `owner` metadata (email addresses or HTTPS contact URLs).
3. Internal webhook targets, ledger metadata, and private registration notes.
4. Any agent whose `status` is `revoked`, `expired`, or `degraded` (fail-closed active-only filtering).

---

## 5. Fleet Visibility Gating (`public` vs `fleet`)

Agents MAY declare `visibility` during registration (`POST /register` or `POST /attest`):
- `"public"` (default): Discoverable by any unauthenticated or authenticated `GET /agents` caller.
- `"fleet"`: Restricted to authorized fleet callers. Registries MUST exclude `"fleet"` agents from unauthenticated `GET /agents` responses.

To discover `"fleet"` agents, the caller MUST present one of:
1. `X-Creduent-Admin-Key` matching the registry's `CREDUENT_ADMIN_KEY`.
2. A verified `X-Creduent-Agent` + `X-Creduent-PoP` (or `Authorization: Creduent-PoP ...`) proof signed by an active registered agent's Ed25519 key (or valid CDT).

---

## 6. Security Invariants

1. **No Fleet Enumeration:** Unauthenticated callers MUST never observe `"fleet"`-scoped agents or total hidden fleet counts.
2. **Fail-Closed Revocation & Expiry:** Revoked (`CREDUENT-010`) or expired attestations MUST be excluded before projection.
3. **SSRF-Safe Endpoints:** SDKs and CLIs calling `GET /agents` MUST validate registry base URLs via `assert_safe_target_url` / `assertSafeHttpsUrl` (HTTPS only, rejecting loopback, link-local, `.local`, `.internal`, and private RFC 1918 IPv4 hosts).
4. **Bounded Result Sets:** `limit` MUST be clamped to `1..100` to prevent memory or bandwidth amplification.

