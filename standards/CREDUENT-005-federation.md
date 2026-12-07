# CREDUENT-005: Federation and Cross-Registry Trust

**Status:** Active  
**Version:** 1.0  
**Author:** IDevSec (`kashish@idevsec.com`)  
**Date:** 2026-12-07  
**Related:** [CREDUENT-001](CREDUENT-001-agent-json.md), [CREDUENT-002](CREDUENT-002-attestation.md), [CREDUENT-003](CREDUENT-003-registry-api.md), [CREDUENT-004](CREDUENT-004-uri-resolution.md)

---

## 1. Introduction

This specification defines the normative Parent-and-Child federation model for Creduent registries. It establishes `creduent.idevsec.com` (`creduent://creduent/registry`) as the default Root Registry that cryptographically attests and federates enterprise, community, and regional Node registries.

Single-registry deployments remain supported, and all existing `creduent://` and legacy `agent://` identities, `creduent.json` / `agent.json` manifests, and single-registry attestations remain 100% valid.

---

## 2. Trust Architecture

### 2.1 Trust Anchor Model

Creduent federation uses a **Parent-and-Child Trust Anchor Hierarchy (Option A)** as the normative default for public verification:

```text
Root Registry (creduent.idevsec.com | creduent://creduent/registry)
    |
    +-- Attests Node: Registry A (registry.acme.com | creduent://acme/registry)
    +-- Attests Node: Registry B (registry.partner.io | creduent://partner/registry)
    +-- Attests Node: Registry C (registry.eu-gov.org | creduent://eu-gov/registry)
```

A verifier that trusts the Root Registry public key transitively verifies any Node registry holding a valid, non-revoked, non-expired `root_attestation` signed by the Root Registry, and transitively verifies any agent attestation issued by that Node registry.

Two local fallback profiles remain supported for air-gapped or private environments:
- **Explicit Allowlist (Option C):** Verifiers pin a local list of trusted Node registry `public_key` values without contacting or trusting the public Root Registry.
- **Web of Trust (Option B):** Peer registries mutually attest each other in isolated peer-to-peer deployments where no Root Registry is present.

### 2.2 Registry as an Agent

Each federated registry publishes its own self-signed `creduent.json` manifest at `/.well-known/creduent.json` (with legacy `/.well-known/agent.json` fallback) alongside its federation metadata at `/.well-known/creduent-registry.json`:

```json
{
  "version": "2.0",
  "identity": {
    "agent_id": "creduent://acme/registry",
    "owner": "https://acme.com",
    "endpoint": "https://registry.acme.com",
    "keys": [
      {
        "id": "key-1",
        "type": "ed25519",
        "public_key": "ed25519:<node_public_key_b64>",
        "status": "active"
      }
    ]
  },
  "policy": {
    "capabilities": ["attest", "resolve", "revoke", "federate"]
  },
  "signature": "<jcs_ed25519_signature_b64>"
}
```

---

## 3. Normative `/.well-known/creduent-registry.json` Schema

Every Root and Node registry **MUST** expose a JSON metadata document at:

```text
https://<registry-domain>/.well-known/creduent-registry.json
```

### 3.1 Fields

| Field | Type | Required | Description |
|:---|:---|:---|:---|
| `version` | `string` | Yes | Federation schema version (`"1.0"`). |
| `registry_id` | `string` | Yes | Canonical `creduent://` URI of this registry (for example `creduent://creduent/registry` or `creduent://acme/registry`). Legacy `agent://` URIs remain accepted for v1.x compatibility. |
| `name` | `string` | Yes | Human-readable registry name. |
| `role` | `"root" \| "node"` | Yes | Registry role in the hierarchy. `"root"` for `creduent.idevsec.com`; `"node"` for federated child registries. |
| `public_key` | `string` | Yes | Active Ed25519 public key prefixed with `ed25519:`. |
| `endpoint` | `string` | Yes | Canonical HTTPS base URL of the registry API (SSRF-safe, `https://` required). |
| `namespaces` | `string[]` | No | Optional list of `creduent://` namespaces this Node registry is authorized to attest (for example `["acme.com", "acme"]`). Empty or omitted means unconstrained unless restricted by `root_attestation.namespaces`. |
| `root_endpoint` | `string` | Conditional | HTTPS base URL of the parent Root Registry (`https://creduent.idevsec.com`). Required when `role` is `"node"`. |
| `root_attestation` | `object` | Conditional | Root-signed Node attestation object (Section 3.2). Required when `role` is `"node"`. |

### 3.2 Example (`role: "root"`)

```json
{
  "version": "1.0",
  "registry_id": "creduent://creduent/registry",
  "name": "Creduent Root Registry",
  "role": "root",
  "public_key": "ed25519:<root_public_key_b64>",
  "endpoint": "https://creduent.idevsec.com"
}
```

### 3.3 Example (`role: "node"`) and `root_attestation` Schema

```json
{
  "version": "1.0",
  "registry_id": "creduent://acme/registry",
  "name": "Acme Enterprise Creduent Node",
  "role": "node",
  "public_key": "ed25519:<node_public_key_b64>",
  "endpoint": "https://registry.acme.com",
  "namespaces": ["acme.com", "acme"],
  "root_endpoint": "https://creduent.idevsec.com",
  "root_attestation": {
    "version": "1.0",
    "registry_id": "creduent://acme/registry",
    "issuer": "creduent://creduent/registry",
    "role": "node",
    "level": "trusted",
    "public_key": "ed25519:<node_public_key_b64>",
    "endpoint": "https://registry.acme.com",
    "namespaces": ["acme.com", "acme"],
    "issued_at": "2026-12-07T00:00:00Z",
    "expires_at": "2027-12-07T00:00:00Z",
    "signature": "<base64_ed25519_sig_over_jcs>"
  }
}
```

`root_attestation.signature` **MUST** be computed by signing the RFC 8785 JCS canonical serialization of `root_attestation` (with the `signature` field removed) using the Root Registry's active Ed25519 private key.

---

## 4. Root-and-Node Registry Endpoints

The Root Registry (`creduent.idevsec.com`) exposes three federation endpoints alongside [CREDUENT-003](CREDUENT-003-registry-api.md):

1. `POST /federation/attest-node` (Admin / Multisig protected): Issues and stores a Root-signed `root_attestation` for a verified Node registry (`registry_id`, `name`, `public_key`, `endpoint`, optional `namespaces`, `level`).
2. `GET /federation/nodes`: Lists active attested Node registries and their `root_attestation` records.
3. `DELETE /federation/nodes/{registry_id}` (Admin / Multisig protected): Revokes a Node registry from the Root federation directory.

---

## 5. Two-Hop Verification Algorithm (Normative)

Given an agent attestation `A` issued by `A.issuer` and a Node registry metadata document `N` fetched from `https://<node-domain>/.well-known/creduent-registry.json` (with SSRF validation via `assert_safe_target_url`):

1. **Key & Issuer Binding:**
   - Verify `A.issuer == N.registry_id`.
   - If `A` was issued by the Root Registry (`N.role == "root"` and `N.public_key == root_public_key`), verify `A.signature` directly against `root_public_key` and verify `A.expires_at` is in the future.
2. **Root-to-Node Verification (`N.role == "node"`):**
   - If using **Explicit Allowlist (Option C)** and `N.public_key` is in the verifier's trusted allowlist, skip Root verification.
   - Otherwise, verify `N.root_attestation` is present and not revoked.
   - Verify `N.root_attestation.issuer == "creduent://creduent/registry"` (or configured Root `registry_id`).
   - Verify `N.root_attestation.registry_id == N.registry_id` and `N.root_attestation.public_key == N.public_key`.
   - Verify `N.root_attestation.expires_at` is strictly in the future (fail-closed on missing or malformed timestamps).
   - Verify `N.root_attestation.signature` over JCS(without `signature`) using `root_public_key`.
3. **Namespace Constraint Check:**
   - If `N.root_attestation.namespaces` is non-empty, verify the agent's namespace in `A.agent_id` (for `creduent://<namespace>/<name>`) matches one of the attested `namespaces`.
4. **Node-to-Agent Verification:**
   - Verify `A.expires_at` is strictly in the future (fail-closed).
   - Verify `A.signature` over JCS(without `signature`) using `N.public_key`.

If any step fails, the verifier **MUST** reject the federated attestation.

---

## 6. Namespace Federation via DNS

To prevent cross-registry namespace squatting for `creduent://<domain>/*`, a domain owner **MAY** publish a DNS TXT record proving organizational control over a namespace:

```text
_creduent-ns.<domain> TXT "creduent://<namespace>"
```

This complements the existing `_creduent.<domain>` DNS binding in [CREDUENT-004](CREDUENT-004-uri-resolution.md) without breaking v1.0/v2.0 manifests.

---

## 7. Third-Party Federated Attestations (Endorsements)

Independent third-party attesters (security auditors, compliance bodies, LLM/cloud providers) **MAY** issue custom attestations (endorsements) bound to an agent's `agent_id`:

```json
{
  "version": "1.0",
  "agent_id": "creduent://acme.com/worker",
  "attester_id": "creduent://auditor.sec/verifier",
  "attester_public_key": "ed25519:<attester_public_key_b64>",
  "claim_type": "security_audit",
  "claims": {
    "owasp_aisvs": "pass",
    "report_sha256": "<hex>"
  },
  "evidence_url": "https://auditor.sec/reports/acme-worker.json",
  "issued_at": "2026-12-07T00:00:00Z",
  "expires_at": "2027-03-07T00:00:00Z",
  "signature": "<base64_ed25519_sig_over_jcs>"
}
```

Registries supporting endorsements expose:
- `POST /attest/third-party`: Validates `evidence_url` (HTTPS + SSRF check), verifies `expires_at` is in the future, verifies `signature` over JCS(without `signature`) using `attester_public_key`, and stores the endorsement.
- `GET /attest/{agent_id}/endorsements`: Returns active, non-expired third-party endorsements for `agent_id`.

---

## 8. Backward Compatibility

- Existing single-registry agents attested by `creduent://creduent/registry` (or legacy `agent://creduent/registry`) continue to verify in 1 hop with no configuration changes.
- Legacy `agent://` URIs and `/.well-known/agent.json` manifests remain valid alongside `creduent://` and `/.well-known/creduent.json`.

---

## 9. Changelog

| Version | Date | Notes |
|:---|:---|:---|
| 1.0 | 2026-12-07 | Promoted to Active. Standardized `creduent://` URIs, `/.well-known/creduent-registry.json`, Root federation endpoints, 2-hop verification, and third-party endorsements. |
| 0.1 | 2026-05-30 | Initial draft. |
