# CREDUENT-011: W3C Verifiable Credential v2.0 Export & DID Compatibility Layer

**Status:** Active  
**Version:** 1.0  
**Author:** IDevSec (`kashish@idevsec.com`)  
**Date:** 2026-12-08  
**Related:** [CREDUENT-001](CREDUENT-001-agent-json.md), [CREDUENT-002](CREDUENT-002-attestation.md), [CREDUENT-003](CREDUENT-003-registry-api.md), [CREDUENT-005](CREDUENT-005-federation.md), [CREDUENT-010](CREDUENT-010-statuslist.md)

---

## 1. Introduction

This specification defines a deterministic, lossless mapping from Creduent agent attestations ([CREDUENT-002](CREDUENT-002-attestation.md)) and third-party federated endorsements ([CREDUENT-005](CREDUENT-005-federation.md)) to **W3C Verifiable Credentials Data Model v2.0** (`https://www.w3.org/ns/credentials/v2`) using W3C Decentralized Identifiers (`did:creduent`, `did:web`) and `DataIntegrityProof` (`eddsa-jcs-2022`).

By preserving canonical RFC 8785 JCS JSON serialization and Ed25519 keys, external enterprise IAM wallets, DID resolvers, and W3C-compliant verifiers can verify Creduent credentials directly without a custom Creduent parser.

---

## 2. DID Compatibility Layer (`did:creduent` & `did:web`)

Creduent maps `creduent://` (and legacy `agent://`) URIs to W3C DIDs deterministically:

| Creduent URI | `did:creduent` Mapping | `did:web` Mapping |
|:---|:---|:---|
| `creduent://creduent/registry` | `did:creduent:creduent:registry` | `did:web:creduent.idevsec.com` |
| `creduent://acme.com/worker` | `did:creduent:acme.com:worker` | `did:web:acme.com:agents:worker` |
| `agent://partner/bot` (legacy) | `did:creduent:partner:bot` | `did:web:partner:agents:bot` |

### 2.1 Verification Method Resolution
- A registry or attester `issuer` URI **MUST** resolve to `did:creduent:<authority>:<path>` (or `did:web` when configured).
- The `verificationMethod` inside `proof` **MUST** append the key fragment `#key-1` (or the active `identity.keys[].id` when rotated via `next_key_hash`), for example:
  `did:creduent:creduent:registry#key-1`
- Registry DID Documents served at `GET /did/{did_uri}` publish the matching Ed25519 `verificationMethod` in `Multikey` / `Ed25519VerificationKey2020` compatible format.

---

## 3. Normative W3C VC v2.0 Mapping

### 3.1 Context & Credential Types
- `@context` **MUST** be a JSON array containing `"https://www.w3.org/ns/credentials/v2"`.
- `type` **MUST** be a JSON array containing `"VerifiableCredential"` plus one of:
  - `"CreduentAgentCredential"` for Root or Node registry attestations.
  - `"CreduentEndorsementCredential"` for third-party federated endorsements (`security_audit`, `compliance`, `runtime_provenance`).

### 3.2 Field Mapping Table

| Creduent Source Field | W3C VC v2.0 Target Field | Required | Notes |
|:---|:---|:---|:---|
| `issuer` / `attester_id` | `issuer` | Yes | Mapped via `agent_to_did` (`did:creduent:...`). |
| `agent_id` | `credentialSubject.id` & `credentialSubject.agent_id` | Yes | `id` is DID-mapped; `agent_id` preserves raw `creduent://` URI. |
| `issued_at` | `validFrom` | Conditional | RFC 3339 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`). |
| `expires_at` | `validUntil` | Yes | RFC 3339 UTC timestamp. Verifiers fail closed if missing or expired. |
| `domain`, `level`, `public_key`, `capabilities`, `owner`, `endpoint` | `credentialSubject.*` | Conditional | Copied verbatim when present on registry attestations. |
| `claim_type`, `claims`, `evidence_url`, `attester_public_key` | `credentialSubject.*` | Conditional | Copied verbatim when present on third-party endorsements. |
| `status_list` | `credentialStatus` | Conditional | Mapped to `BitstringStatusListEntry` ([CREDUENT-010](CREDUENT-010-statuslist.md)). |

### 3.3 `credentialStatus` (`CREDUENT-010` Integration)
When an attestation includes `status_list: { "id": "<list_id>", "index": <int> }`, the exported VC **MUST** populate `credentialStatus`:

```json
"credentialStatus": {
  "id": "https://creduent.idevsec.com/statuslist/default#42",
  "type": "BitstringStatusListEntry",
  "statusPurpose": "revocation",
  "statusListIndex": "42",
  "statusListCredential": "https://creduent.idevsec.com/statuslist/default"
}
```

Verifiers checking revocation **SHOULD** fetch `statusListCredential` once, cache it up to `Cache-Control` TTL, and evaluate `statusListIndex` in $O(1)$ per [CREDUENT-010](CREDUENT-010-statuslist.md).

---

## 4. Worked Examples

### 4.1 `CreduentAgentCredential` (Registry Attestation)

```json
{
  "@context": [
    "https://www.w3.org/ns/credentials/v2"
  ],
  "type": [
    "VerifiableCredential",
    "CreduentAgentCredential"
  ],
  "issuer": "did:creduent:creduent:registry",
  "validFrom": "2026-12-08T00:00:00Z",
  "validUntil": "2027-01-07T00:00:00Z",
  "credentialSubject": {
    "id": "did:creduent:acme.com:worker",
    "agent_id": "creduent://acme.com/worker",
    "domain": "acme.com",
    "level": "verified",
    "public_key": "ed25519:<agent_public_key_b64>",
    "capabilities": ["search", "read_docs"],
    "owner": "https://acme.com",
    "endpoint": "https://acme.com/mcp"
  },
  "credentialStatus": {
    "id": "https://creduent.idevsec.com/statuslist/default#42",
    "type": "BitstringStatusListEntry",
    "statusPurpose": "revocation",
    "statusListIndex": "42",
    "statusListCredential": "https://creduent.idevsec.com/statuslist/default"
  },
  "proof": {
    "type": "DataIntegrityProof",
    "cryptosuite": "eddsa-jcs-2022",
    "verificationMethod": "did:creduent:creduent:registry#key-1",
    "proofPurpose": "assertionMethod",
    "created": "2026-12-08T00:00:00Z",
    "proofValue": "u<base64url_no_pad_ed25519_sig_over_jcs>"
  }
}
```

### 4.2 `CreduentEndorsementCredential` (Third-Party Federated Attestation)

```json
{
  "@context": [
    "https://www.w3.org/ns/credentials/v2"
  ],
  "type": [
    "VerifiableCredential",
    "CreduentEndorsementCredential"
  ],
  "issuer": "did:creduent:auditor.sec:verifier",
  "validFrom": "2026-12-08T00:00:00Z",
  "validUntil": "2027-03-08T00:00:00Z",
  "credentialSubject": {
    "id": "did:creduent:acme.com:worker",
    "agent_id": "creduent://acme.com/worker",
    "claim_type": "security_audit",
    "claims": {
      "owasp_aisvs": "pass",
      "report_sha256": "<hex>"
    },
    "evidence_url": "https://auditor.sec/reports/acme-worker.json",
    "attester_public_key": "ed25519:<auditor_public_key_b64>"
  },
  "proof": {
    "type": "DataIntegrityProof",
    "cryptosuite": "eddsa-jcs-2022",
    "verificationMethod": "did:creduent:auditor.sec:verifier#key-1",
    "proofPurpose": "assertionMethod",
    "created": "2026-12-08T00:00:00Z",
    "proofValue": "u<base64url_no_pad_ed25519_sig_over_jcs>"
  }
}
```

### 4.3 Export Without Re-Signing (`evidence` Fallback)
When an external caller exports a Creduent attestation without holding the issuer's private key, `proof` is omitted and the original Creduent signature is preserved inside `evidence`:

```json
"evidence": [
  {
    "type": "CreduentNativeSignature",
    "signature": "<original_creduent_ed25519_signature_b64>"
  }
]
```

Offline W3C verifiers requiring `DataIntegrityProof` **MUST** reject un-signed `evidence`-only exports unless the caller explicitly validates the underlying Creduent attestation object.

---

## 5. Data Integrity Proof & Verification Algorithm (Normative)

### 5.1 Signing (`eddsa-jcs-2022`)
1. Construct the W3C VC JSON-LD object without `proof` or `evidence`.
2. Canonicalize the object using RFC 8785 JSON Canonicalization Scheme (JCS) encoded as UTF-8 bytes.
3. Sign the canonical bytes with the issuer's Ed25519 private key.
4. Encode the 64-byte signature using unpadded `base64url` (RFC 4648 §5) prefixed with multibase `"u"` (`"u" + base64url_no_pad(sig)`).

### 5.2 Verification (Fail-Closed)
Given a VC object `V` and expected issuer `ed25519:<base64>` public key `P`:

1. **Context Check:** Verify `V["@context"]` is an array containing `"https://www.w3.org/ns/credentials/v2"`.
2. **Key Format Check:** Verify `P` starts with `"ed25519:"`.
3. **Expiry Check:** Verify `V["validUntil"]` is a valid RFC 3339 timestamp strictly greater than current UTC time. Missing, empty, or malformed timestamps **MUST** fail closed.
4. **Proof Presence Check:** Verify `V["proof"]` is an object with non-empty `proofValue`.
5. **Multibase Decode:** Decode `proofValue`:
   - Leading `"u"`: strip `"u"` and decode unpadded `base64url`.
   - Leading `"ed25519:"`: strip prefix and decode standard `base64`.
   - Otherwise decode standard `base64`.
6. **JCS Signature Check:** Clone `V`, remove `"proof"`, serialize via RFC 8785 JCS, and verify the Ed25519 signature against `P`.
7. **Status Check (Optional / Recommended):** If `V["credentialStatus"]` is present, verify revocation status against `statusListCredential` at `statusListIndex` per [CREDUENT-010](CREDUENT-010-statuslist.md).

---

## 6. Registry Endpoint & SDK Parity

### 6.1 Registry API
Root and Enterprise Node registries expose:
- `GET /attest/{agent_id}/vc`: Exports the agent's active attestation as a signed W3C VC v2.0 document (`404` if unknown, `410` if revoked).

### 6.2 Official SDK Functions

| SDK | Export Function | Verify Function |
|:---|:---|:---|
| Python (`creduent`) | `export_verifiable_credential(record, issuer_private_key=None, status_list_base_url=...)` | `verify_verifiable_credential(vc, issuer_public_key)` |
| JS/TS (`@idevsec/creduent`) | `exportVerifiableCredential({ record, issuerPrivateKeyPem, statusListBaseUrl })` | `verifyVerifiableCredential(vc, issuerPublicKey)` |
| Rust (`creduent`) | `export_verifiable_credential(&record, Some(priv_key), None)` | `verify_verifiable_credential(&vc, &pub_key)` |

---

## 7. Security Considerations

- **No Downgrade to Unverified `evidence`:** `verify_verifiable_credential` **MUST** require `proof.proofValue` and **MUST NEVER** return `valid: true` for `evidence`-only objects.
- **No Trust in `credentialSubject.public_key` Alone:** Verifiers **MUST** obtain `issuer_public_key` from a trusted Root/Node registry (`CREDUENT-005`), DID resolution, or explicit allowlist, never blindly trusting self-asserted keys inside `credentialSubject`.
- **SSRF Protection on `credentialStatus` & `evidence_url`:** Fetching `statusListCredential` or `evidence_url` **MUST** pass through `assert_safe_target_url` (`https://` only, blocking localhost, private, link-local, and metadata IPs).

---

## 8. Changelog

| Version | Date | Notes |
|:---|:---|:---|
| 1.0 | 2026-12-08 | Initial normative specification for W3C VC v2.0 export, DID compatibility (`did:creduent`/`did:web`), `CREDUENT-010` `credentialStatus`, `eddsa-jcs-2022` verification, registry endpoint, and cross-SDK parity. |
