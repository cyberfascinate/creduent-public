# CREDUENT-010: StatusList Bitstring Revocation Standard

**Status:** Active  
**Version:** 1.0  
**Author:** IDevSec (`kashish@idevsec.com`)  
**Date:** 2026-12-08  
**Related:** [CREDUENT-002](CREDUENT-002-attestation.md), [CREDUENT-003](CREDUENT-003-registry-api.md), [CREDUENT-005](CREDUENT-005-federation.md), [CREDUENT-011](CREDUENT-011-w3c-vc.md)

---

## 1. Introduction

This specification defines a compressed bitvector revocation list (`GET /statuslist/{id}`) for constant-time $O(1)$ edge verification across Root and Enterprise Node registries.

Checking revocation via per-agent `GET /attest/{agent_id}` calls introduces network latency on every tool call, adds read load to the registry database, and leaks which agent a verifier is checking (herd privacy loss). With `CREDUENT-010`, each registry publishes a compact, Ed25519-signed `gzip+base64url` bitstring that verifiers and CDN edges cache and query locally in $O(1)$ time with zero per-agent network calls.

---

## 2. Attestation Pointer (`status_list`)

Root and Node registries assign each attested agent a stable, non-negative bit index within a named status list (default `"default"`):

```json
{
  "agent_id": "creduent://acme.com/bot",
  "issuer": "creduent://creduent/registry",
  "level": "verified",
  "status_list": {
    "id": "default",
    "index": 42,
    "url": "https://creduent.idevsec.com/statuslist/default"
  }
}
```

### 2.1 Pointer Fields

| Field | Type | Required | Description |
|:---|:---|:---|:---|
| `id` | `string` | Yes | Alphanumeric status list identifier (for example `"default"`). |
| `index` | `integer` | Yes | Zero-based bit index allocated monotonically for this attestation (`index >= 0`). |
| `url` | `string` | No | Canonical HTTPS URL for fetching `GET /statuslist/{id}`. |

When exported to W3C Verifiable Credential v2.0 ([CREDUENT-011](CREDUENT-011-w3c-vc.md)), `status_list` maps directly to a `BitstringStatusListEntry` in `credentialStatus`.

---

## 3. Normative `GET /statuslist/{id}` Response Schema

```json
{
  "version": "1.0",
  "id": "default",
  "issuer": "creduent://creduent/registry",
  "purpose": "revocation",
  "encoding": "gzip+base64url",
  "bit_size": 131072,
  "issued_at": "2026-12-08T00:00:00Z",
  "expires_at": "2026-12-09T00:00:00Z",
  "encoded_list": "H4sIAAAAAAAC_-3BAQ0AMAgDsOHkUvCvCmQ8pG1lvfyuAwAAAAAAAAAAAAAAAAAAAIcNrrASGQBAAAA",
  "signature": "<base64_ed25519_sig_over_jcs>"
}
```

### 3.1 StatusList Fields

| Field | Type | Required | Description |
|:---|:---|:---|:---|
| `version` | `string` | Yes | StatusList schema version (`"1.0"`). |
| `id` | `string` | Yes | List identifier matching the `{id}` path parameter. |
| `issuer` | `string` | Yes | Canonical `creduent://` URI of the issuing Root or Node registry. |
| `purpose` | `"revocation"` | Yes | Fixed purpose string (`"revocation"`). |
| `encoding` | `"gzip+base64url" \| "base64url"` | Yes | Bitstring compression/encoding (`"gzip+base64url"` is normative default). |
| `bit_size` | `integer` | No | Total number of addressable bits (`byte_len * 8`, minimum `131072`). |
| `issued_at` | `string` | No | RFC 3339 UTC timestamp when this StatusList snapshot was signed. |
| `expires_at` | `string` | Yes | RFC 3339 UTC expiry timestamp (default `issued_at + 24h`). Verifiers fail closed if expired. |
| `encoded_list` | `string` | Yes | Unpadded URL-safe Base64 (`RFC 4648 §5`) of the gzip-compressed bitvector. |
| `signature` | `string` | Yes | Base64 Ed25519 signature over RFC 8785 JCS of the object without `signature`. |

---

## 4. Bitstring Layout & Test Vector (Normative)

### 4.1 Bit Ordering (MSB-First)
- Uncompressed bitvectors **MUST** allocate at least `16,384` bytes (`131,072` bits), zero-initialized to `0x00`.
- Bit ordering within each byte is **MSB-first** (compatible with W3C Bitstring Status List v1.0):
  - `byte_index = index >> 3`
  - `bit_mask = 0x80 >> (index & 7)`
- Bit `0` indicates **active** (not revoked); bit `1` indicates **revoked**.

### 4.2 Worked Byte-Layout Examples
- `index = 7`: `byte_index = 0`, `bit_mask = 0x80 >> 7 = 0x01`
- `index = 42`: `byte_index = 5`, `bit_mask = 0x80 >> 2 = 0x20`
- `index = 1337`: `byte_index = 167`, `bit_mask = 0x80 >> 1 = 0x40`

### 4.3 Interoperability Vector
Setting indices `[7, 42, 1337]` in a `16,384`-byte array compressed with `gzip` (`mtime=0`) and encoded with unpadded `base64url` produces a **79-character** `encoded_list`:

```text
H4sIAAAAAAAC_-3BAQ0AMAgDsOHkUvCvCmQ8pG1lvfyuAwAAAAAAAAAAAAAAAAAAAIcNrrASGQBAAAA
```

All conformant SDK decoders (Python `gzip`, Node/Edge Web Streams `DecompressionStream("gzip")`, and Rust pure-DEFLATE `gunzip_slice`) **MUST** decode this vector to `revoked == true` at indices `7`, `42`, `1337` and `revoked == false` at index `43`.

---

## 5. Registry Lifecycle & Caching

1. **Allocation:** `save_attestation(agent_id, ...)` assigns a monotonic index via `allocate_status_index(agent_id)` if `status_list` is not yet set, ensuring an agent keeps a stable bit index across renewals and key rotations.
2. **Revocation:** `DELETE /revoke/{agent_id}` invokes `mark_status_revoked(index)` alongside tombstone storage, setting bit `index` to `1`.
3. **Edge Delivery:** `GET /statuslist/{list_id}` returns the freshly signed StatusList with CDN-friendly headers (`Cache-Control: public, max-age=60, s-maxage=300`).

---

## 6. Constant-Time $O(1)$ Edge Verification Algorithm

Given a `StatusList` document `S`, target `index >= 0`, and issuing registry public key `P` (`ed25519:<base64>`):

1. **Index & Key Pre-Check:** Reject negative `index` or non-`ed25519:` `P`.
2. **Expiry Check (Fail-Closed):** Verify `S.expires_at` parses as RFC 3339 and is strictly greater than current UTC time.
3. **Signature Verification:** Strip `signature` from `S`, serialize with RFC 8785 JCS, and verify `S.signature` using `P`.
4. **Bounded Decompression:** Decode unpadded `base64url` `S.encoded_list`. If `encoding == "gzip+base64url"`, decompress `gzip` while enforcing a strict maximum output size of **16 MiB** (`16,777,216` bytes) to neutralize decompression bombs.
5. **Bounds & Bit Check:** Verify `(index >> 3) < len(raw_bytes)`. Compute:
   `revoked = (raw_bytes[index >> 3] & (0x80 >> (index & 7))) != 0`

If any validation step (1 through 5) fails, the verifier **MUST** fail closed (`valid = false`, `revoked = true`).

---

## 7. Cross-SDK API Parity

| SDK | Encode Helper | $O(1)$ Verify Function |
|:---|:---|:---|
| Python (`creduent`) | `encode_status_list(revoked_indices, min_bytes=16384)` | `check_status_list(status_list, index, registry_public_key)` |
| JS/TS (`@idevsec/creduent`) | `encodeStatusList(revokedIndices, minBytes=16384)` | `checkStatusList({ statusList, index, registryPublicKey })` |
| Rust (`creduent`) | `encode_status_list(&revoked_indices, 16384)` | `check_status_list(&StatusListCheckRequest { ... })` |

---

## 8. Security Considerations

- **Fail-Closed on Verification Failure:** An expired, malformed, out-of-bounds, or invalidly signed StatusList **MUST** return `revoked = true` (`valid = false`).
- **Decompression Bomb Protection:** Decoders **MUST** enforce the 16 MiB decompressed output ceiling before reading bits.
- **Issuer Binding in Federation (`CREDUENT-005`):** When verifying an agent issued by a federated Node registry, `registry_public_key` **MUST** be the Node's Root-attested public key matching `S.issuer == node_metadata.registry_id`.
- **Herd Privacy:** Minimum `16,384`-byte sizing (`131,072` bits) ensures small and medium registries remain indistinguishable in bitvector capacity.

---

## 9. Changelog

| Version | Date | Notes |
|:---|:---|:---|
| 1.0 | 2026-12-08 | Initial normative specification for `CREDUENT-010` StatusList Bitstring Revocation, MSB-first bit layout, 79-char gzip test vector, registry caching, and cross-SDK parity. |
