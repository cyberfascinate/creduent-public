# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [2.9.0] - 2026-12-18

### Added
- **Two-Tier Delegation Grants & Two-Issuer Authority (`CREDUENT-007` §12)**: Added `ConsentGrant` (human user -> orchestrator) + CDT attenuation + `Effective Authority = C_platform intersect S_grant intersect S_cdt`.
- **In-Process Policy Enforcement & Gateway Templates (`CREDUENT-014` Active v1.0)**: Published `standards/CREDUENT-014-policy-enforcement.md` and `standards/templates/gateway/` (`creduent.rego`, `envoy-cel.yaml`, `kong-creduent.yaml`, `bifrost-policy.json`).
- **Wire-Level HTTP Message Signatures Profile (`CREDUENT-015` Active v1.0)**: Published `standards/CREDUENT-015-http-signatures.md` for RFC 9421 + RFC 9530 `Content-Digest` signing with `creduent://` `keyid` and anti-replay nonces.
- **RFC 8693 OAuth 2.0 Token Exchange Bridge & CIMD (`CREDUENT-016` Active v1.0)**: Published `standards/CREDUENT-016-oauth-bridge.md` and synced `POST /oauth/token`, `GET /.well-known/creduent-oauth.json`, and OIDC Bearer JWT admin validation in `registry/`.
- **MCP Marketplace Verification Templates**: Added `standards/templates/mcp/` (`creduent-mcp-marketplace.md`, `server-verification-badge.json`).
- **Go SDK (`creduent-go/v2`)**: Published pure-stdlib Go SDK (`github.com/idevsec/creduent-go/v2`) with full parity across `CREDUENT-001` through `CREDUENT-016` and `net/http` zero-trust gateway middleware.

### Fixed
- **Enterprise Node `POST /oauth/token`**: Added `python-multipart>=0.0.9` to `registry/requirements.txt` for Starlette form parsing.

## [2.8.0] - 2026-12-08

### Added
- **Least-Disclosure Capability Discovery (`CREDUENT-012` Active v1.0)**:
  - Published `standards/CREDUENT-012-discovery.md` defining privacy-preserving capability queries (`GET /agents?capability=...`), minimal least-disclosure response projection, and `public`/`fleet` visibility gating.
  - Updated `registry/` (`main.py`, `signer.py`, `tests/test_discovery.py`) with `visibility` (`public`/`fleet`), `protocol`/`trust_level`/`limit` filters, and PoP/admin gating for `fleet` agents.
- **Ephemeral Subagent Pointer Resolution (`CREDUENT-013` Active v1.0)**:
  - Published `standards/CREDUENT-013-ephemeral-pointers.md` defining short-lived (`<= 3600s`), CDT-bound (`CREDUENT-007`) `#ephemeral:<nonce>` pointers anchored to DNSSEC-verified parent keys.
  - Added stateless `POST /ephemeral/verify` in `registry/main.py` and `registry/tests/test_ephemeral.py` with cascade parent revocation checks.
- **Interoperable Agent Metadata Exporter (`GET /attest/{agent_id}/facts`)**:
  - Added `GET /attest/{agent_id}/facts?format=nanda|oasf|vc_v2` in `registry/main.py` (`registry/tests/test_vc.py`).

## [2.7.0] - 2026-12-08

### Added
- **Cross-Registry Root-and-Node Trust (`CREDUENT-005` v1.0)**:
  - Promoted `standards/CREDUENT-005-federation.md` from Draft `0.1` to Active `1.0`, standardizing `creduent://` URIs, `/.well-known/creduent-registry.json`, Root-signed `root_attestation`, 2-hop verification, and Section 7 third-party endorsements (`POST /attest/third-party`, `GET /attest/{agent_id}/endorsements`).
  - Packaged the open-source headless Enterprise Node Registry in `registry/` (Apache 2.0): `main.py`, `store.py`, `signer.py`, `verifier.py`, `daemon.py`, `audit_log.py` (SHA-256 hash-chained SOC 2 log + `/audit-log/verify`), `env_loader.py`, non-root `Dockerfile`, `docker-compose.yml`, `requirements.txt`, `.env.example`, `README.md`, and `tests/` (`8 passed`).
  - Marked `Cross-Registry Root-and-Node Trust (CREDUENT-005)`, `Federated attestation`, and `Enterprise Node Registry` complete in `ROADMAP.md` and `standards/README.md`.
- **StatusList Bitstring Revocation Standard (`CREDUENT-010` Active v1.0)**:
  - Published `standards/CREDUENT-010-statuslist.md` and added `GET /statuslist/{list_id}` + `status_list` index allocation to `registry/`.
- **W3C VC v2.0 Export & DID Compatibility (`CREDUENT-011` Active v1.0)**:
  - Published `standards/CREDUENT-011-w3c-vc.md` and added `GET /attest/{agent_id}/vc` exporting W3C VC v2.0 JSON-LD with `eddsa-jcs-2022` proofs to `registry/`.

## [2.6.0] - 2026-12-07

### Added
- **Code-Execution Sandbox Guard (All 3 SDKs + Roadmap)**:
  - Standardized host-side Creduent enforcement for sandboxed code execution (V8 isolates, containers, WASM) across Python, JS/TS, and Rust (`evaluate_sandbox_call` / `evaluateSandboxCall`).
  - Marked `Code-Execution Sandbox Guard` and `Rust SDK (creduent-rs)` complete in `ROADMAP.md`.
  - Added Example 20 (`Code-Execution Sandbox Guard`) in `EXAMPLES.md` covering Rust, Python, and JS/TS host-side enforcement.

## [2.5.0] - 2026-12-06

### Added
- **`next_key_hash` Pre-Rotation Commitment (`CREDUENT-001`)**: Documented optional `next_key_hash` (`sha256:<64-hex>`) in `standards/CREDUENT-001-agent-json.md`, `schemas/agent.schema.json`, and `schemas/agent.v2.schema.json` to enable cryptographic key-rotation continuity verification even under joint DNS and origin compromise.
- **Tool-Schema Hash Pinning (`tool_schema_hash`)**: Added optional `tool_schema_hash` (`sha256:<64-hex>`) over RFC 8785 JCS canonicalized tool definitions in `CREDUENT-001`, `schemas/agent.schema.json`, and `schemas/agent.v2.schema.json` for `MCP03` tool poisoning and rug-pull protection.

## [2.4.0] - 2026-11-28

### Changed
- **IANA `creduent://` URI Migration**: Registered `creduent://` as an IANA provisional URI scheme (CRI Scheme Number 1045) and published `draft-kanojia-creduent-agent-uri-02` on IETF Datatracker. Updated `SPEC.md`, `standards/CREDUENT-001-agent-json.md`, `standards/CREDUENT-004-did-interop.md`, `schemas/agent.schema.json`, `schemas/agent.v2.schema.json`, `examples/`, `mcp/creduent_mcp_server.py`, and `README.md` to use `creduent://` and `/.well-known/creduent.json` while preserving backward compatibility for legacy `agent://` and `/.well-known/agent.json`.
- **Citation & Metadata**: Added `CITATION.cff` and `.zenodo.json` (`ORCID: 0009-0002-3978-9363`) and achieved 100% Passing OpenSSF Best Practices badge (`#17202`).

## [2.3.0] - 2026-11-15

### Added
- **CREDUENT-009: Automated 1-Click DNS Provisioning via Domain Connect**: Published complete standard specification (`standards/CREDUENT-009-domain-connect.md`) standardizing frictionless, zero-typo agent DNS binding using the IETF Domain Connect protocol.
- **Official Domain Connect Service Template**: Created `standards/templates/creduent-agent-identity.json` fully validated against the official Domain Connect JSON Schema, featuring `txtConflictMatchingMode: "Prefix"` (`v=creduent1;`) to enable atomic TXT record updates without duplicate entries.
- **Ephemeral Loopback Authorization Architecture**: Standardized secure local authorization handshake (`http://127.0.0.1:<port>/callback`) using cryptographically secure CSPRNG anti-CSRF state nonces (`state=<hex>`).
- **Universal DNS Provider Compatibility**: Documented and verified discovery flows across Cloudflare, GoDaddy, 1&1 IONOS, and WordPress.com, with headless CI/CD fallback support for REST API token provisioning.
- **Specification Indexing**: Added CREDUENT-009 to `standards/README.md` and updated root protocol documentation.

## [2.2.1] - 2026-09-15

### Added
- **Path Traversal & Relative Sequence Mitigation**: Enforced strict boundary validation across SDK target resolution routines (`creduent-python` and `creduent-js`), rejecting relative path traversal sequences (`../`, `..\`) to prevent file/identity boundary escaping.
- **Administrative Owner Metadata Validation**: Hardened `owner` field validation in `identity` schema to strictly enforce `mailto:` (e.g., `mailto:admin@domain.com`) or `https://` schemes, reducing attack surface ahead of Phase C DID integrations.
- **Client-Side DNSSEC RRSIG Validation**: Added DoH (DNS-over-HTTPS) DNSSEC validation helpers (`verify_dnssec` in Python, `verifyDnssec` in TypeScript) attaching `dnssec_verified` boolean to `VerifyResult` in non-breaking advisory mode.
- **Dynamic Cache-Control Max-Age Tuning**: Configured CDN caching headers (`max-age=60`, `s-maxage=300`, `stale-while-revalidate=600`) in `creduent-vercel` and client-side LRU TTL max-age calculation.
- **Automated Registry Polling & Health-Sync Daemon**: Integrated server-side daemon (`health_sync_all_agents()`) and Vercel Cron endpoint (`/api/cron/health-sync`) to re-verify registered agents, auto-sync document updates, and transition unreachable or tampered agents to `degraded` or `revoked`.

### Changed
- **CLI Output & Scaffolding**: Updated `creduent verify` terminal display to render `DNSSEC: PASSED (RRSIG Verified)` / `NOT ENABLED (Advisory)` status, and set default scaffold owner in `creduent init` to `mailto:admin@namespace.com`.

## [2.1.2] - 2026-09-10

### Added
- **Identity-Based Rate Limiting (IBRL / CREDUENT-008)**: Added rate limiting middleware and decorators across Python and TypeScript SDKs, backed by Redis sliding window logs and LRU fallback.
- **DID Interoperability (`did:creduent`)**: Added bidirectional conversion primitives between `agent://` URIs and W3C DID Documents (`did:creduent`).
- **Delegation Token (CDT / CREDUENT-007)**: Added cryptographic delegation chain signing and verification primitives (`sign_delegation`, `verify_delegation`).

## [2.1.1-hotfix] - 2026-08-06

### Added
- **SDK Adapter Reversibility Guards**: Released runtime hotfixes across `creduent-python` and `creduent-js` adding entry-boundary `ProvenanceGuard` (fail-closed `IRREVERSIBLE` default on unclassified/un-bound tool metadata) and `LedgerChainVerifier` (independent Merkle ledger hash-chain step-count verifier).

## [2.1.0] - 2026-07-31

### Added
- **Complete Framework Ecosystem Integrations**: Completed 100% native framework coverage across Python and TypeScript SDKs. Introduced native zero-trust verification adapters for **LangChain (Python & JS)**, **LlamaIndex (Python & TS)**, **Microsoft Semantic Kernel**, and **Google Agent Development Kit (ADK)**.
- **Documentation & Examples Expansion**: Appended Examples 16-19 to `EXAMPLES.md` covering runnable integration snippets for LangChain, LlamaIndex, Semantic Kernel, and Google ADK.
- **Roadmap Milestone Completion**: Updated Phase 4 framework integrations milestone to completed `[x]` in `ROADMAP.md`.

## [2.0.12] - 2026-07-21

### Added
- **Ecosystem Contribution Directory**: Added a centralized contributor task directory in `CONTRIBUTING.md` linking global roadmap goals to language-specific repositories (`creduent-cli`, `creduent-js`, `creduent-python`).
- **CREDUENT-007 Expansion (v0.2)**: Expanded the Creduent Delegation Token (CDT) spec with dedicated sections on Security Considerations (privilege escalation, replay attacks, depth limit), Error Codes, Token Revocation, JWT/OAuth Comparison, Conformance Requirements, and reference implementation appendices.

### Changed
- **Roadmap Synchronization**: Checked off the CDT Specification and 6-Layer Composite Trust Integration milestones in the Phase 5 roadmap.

## [2.0.11] - 2026-07-21

### Added
- **HMAC Webhook Verification (SDK + CLI)**: Completed full-stack rollout of HMAC-SHA256 webhook signature verification across all Creduent SDKs and the CLI:
  - **`creduent-vercel` (daemon)**: `daemon.py` now loads webhook configs via `list_webhooks_configs()` (url + pre-shared secret per agent) and signs every outgoing alert notification with `X-Creduent-Signature256` and `X-Creduent-Timestamp` headers using HMAC-SHA256 over the JCS-canonical payload.
  - **`creduent-js`**: Added `verifyWebhookSignature(secret, signatureHex, timestamp, payload)` to `crypto.ts`, exported from the package root. Web Crypto API based — compatible with Node.js 18+, Vercel Edge, Cloudflare Workers, and Deno.
  - **`creduent-python`**: Added `verify_webhook_signature(secret, signature_hex, timestamp, payload)` to `creduent/webhook.py`, exported from the package root. Uses `hmac.compare_digest` for timing-safe comparison.
  - **`creduent-cli`**: Added `verifyWebhookSignature()` to `crypto.ts` (uses `timingSafeEqual`) and new `webhook verify` sub-command for command-line signature validation. Supports `--secret`, `--sig`, `--ts`, `--payload` flags and `CREDUENT_WEBHOOK_SECRET` env variable.

### Changed
- **Specifications Alignment**: Aligned sitemap, FAQ, index (`standards/README.md`), and main README files to cover standard specs `CREDUENT-001` through `CREDUENT-007`.

## [2.0.10] - 2026-07-21

### Added
- **CREDUENT-007 (Delegation Token)**: Drafted the formal Creduent Delegation Token (CDT) specification (`standards/CREDUENT-007-delegation.md`). Defined the attenuated capability delegation payload structure, fields schema, and recursive delegation chain verification guidelines.

### Changed
- **Specifications Alignment**: Aligned sitemap, FAQ, index (`standards/README.md`), and main README files to cover standard specs `CREDUENT-001` through `CREDUENT-007`.

## [2.0.9] - 2026-07-20

### Added
- **HMAC Webhook Signatures**: Added HMAC-SHA256 signing headers (`X-Creduent-Signature256` and `X-Creduent-Timestamp`) to the attestation registry alert webhooks. Updated specs `CREDUENT-002` and `CREDUENT-003` to document payload signing over JCS canonical body concatenated with timestamp.
- **Registry Webhook Config Storage**: Upgraded `/webhook/register` response to yield hex-encoded pre-shared secret keys (`whsec_...`) and persist webhook metadata as nested JSON configurations in Upstash Redis. Added Legacy Webhook HMAC derivation fallback to preserve backwards compatibility for existing webhooks.

## [2.0.8] - 2026-07-13

### Changed
- **CREDUENT-006 (Dynamic Attestation)**: Merged PR #8 (resolves Issue #6) by @Mayur021. Added action reversibility class specifications (read-only, reversible, external-reversible, and irreversible) based on OWASP AISVS v1.0 (C9.2.3). Implemented dual-gate verification (build-time manifest schema gate and runtime proxy safety gate), Merkle chain worst-case logic, and compliance test vectors.

## [2.0.7] - 2026-07-10

### Changed
- **ROADMAP accuracy**: Corrected the Phase 2 GitHub Action entry from `creduent-attest` (implies a standalone marketplace action) to `GitHub Actions Workflow`, accurately reflecting the actual deliverable: a reference CI workflow that calls the Python SDK inline. Pointer added to `EXAMPLES.md` Example 15.

## [2.0.6] - 2026-07-09

### Changed
- **Capability Refinement:** Renamed and consolidated capability names in `api/index.py` and `api/services.py` from `osint`, `dns_lookup`, and `vulnerability_scan` to `scan` and `query` to match the frontend and specifications.
- **Removed Legacy Features:** Completely dropped the legacy `osint` capability logic and all references to banned legacy scanner terms.
- **Creator and Steward Realignment:** Standardized all documentation (`AUTHORS.md`, `README.md`, `SPEC.md`, `ROADMAP.md`, tool manuals) to clearly designate Kashish Kanojia as Creator/Original Author and IDevSec as Steward.

## [2.0.5] - 2026-07-08

### Added
- **DNS Recovery Override Endpoint:** Added the `/recovery/override` API route in the reference registry implementation for out-of-band key rotation overrides.

### Fixed
- **Version 2.0/1.1 Schema Key Array Validation:** Fixed registration pipeline to correctly extract active public keys from keys arrays in version 2.0 (nested `identity.keys`) and version 1.1 (top-level `keys`) agent documents.

## [2.0.4] - 2026-07-05

### Changed
- **Documentation & Examples:** Updated the canonical example agent identity in all documentation and docstrings. Replaced the `reconbot` test agent with `agent://idevsec/steward` to align with the authoritative registry.

## [2.0.2] - 2026-06-27

### Changed
- **Unified Domain Name Migration:** Standardized default registry URL on `creduent.idevsec.com` across all configuration files, templates, specifications, and reference registry endpoints.

## [2.0.1] - 2026-06-27

### Added
- **Decoupled Scanning Services:** Decoupled agent scan capability checks (DNS, OSINT headers, clickjacking/HSTS rules) from API endpoints in `index.py` into a modular `services.py` layer.

### Fixed
- **Fail-Closed Date Parsing:** Hardened attestation timestamp check inside `get_attest` route to default `expired = True` upon parsing exceptions.
- **Serverless Rate Limiting Guard:** Implemented explicit validation raising an `HTTP 500` error if Upstash Redis credentials are not configured when running in Vercel serverless contexts.
- **Unified Canonicalization:** Removed direct `jcs` module imports and standardized all cryptographic dictionary serialization on the project's canonical JCS wrapper.

## [2.0.0] - 2026-06-23

### Added
- **v2.0 Schema Split Support**: Added dynamic parsing and version-gating for the v2.0 schema structure separating `identity`, `policy`, and `signature` blocks.
- **DNS Recovery Override Endpoint**: Implemented the `/recovery/override` route for out-of-band identity recovery using DNS TXT record checks.
- **Multisig Quorum Authorization**: Implemented threshold signature verification over administrative routes utilizing multiple admin public keys in `CREDUENT_ADMIN_KEYS`.
- **Database Expiry Migration Script**: Included `migrate_attestations.py` to cap existing active expirations to 30 days.

### Changed
- **Attestation Expiration Window**: Shortened default attestation TTL from 365 days to 30 days, enforcing the 30-day cap on all new registrations and renewals.
- **Keys Array Extraction**: Enabled fallback lookup from the `keys` array in `agent.json` when the root-level `public_key` is not present.
- **Distinct Revocation Status Response**: Configured `/attest/{agent_id}` to yield `HTTP 410 Gone` if the attestation is revoked.

## [1.2.0] - 2026-06-21

### Added
- **Attestation Renewal**: Added `creduent renew` command to the CLI and native `renew` methods to the Node.js and Python SDKs.
- **Webhook Management**: Added `creduent webhook register` and `creduent webhook query` commands to the CLI, alongside `register_webhook` and `query_webhook` SDK methods.
- **Feature Parity**: Full parity of `discover`, `renew`, and `webhook` commands between Node.js and Python implementations.
- **Framework Integrations**: Web/SDK documentation updated with Vercel AI SDK and LangGraph JS integration guides.

## [1.1.0] - 2026-06-19

### Added
- **Multi-key Support**: Support for rotating signing keys via `keys` array in `agent.json` without losing historical attestation data.
- **Capability-level Attestations**: Support for `capabilities` defined as complex objects (`name` and `schema` properties).
- **Organization Namespaces**: Namespace validation allowing organizations to claim `agent://<org_name>/*` scopes.
- **Discovery API**: Native `discover()` API with support for authenticated, private capability sharing.
- **Creduent CLI v2**: Revamped CLI with `init`, `keygen`, `build`, and `discover` tools.
- **CRD Shorthand**: Support for declarative Kubernetes-style `agent.yaml` for generating `agent.json` documents.
- **Integrations**: Native verification tools/nodes for CrewAI, LangGraph, and AutoGen in `creduent.integrations`.

## [1.0.4] - 2026-06-13

### Changed
- Migrated default registry URL from `api.idevsec.com` to `creduent.idevsec.com`.

## [1.0.3] - 2026-06-11

### Added
- Premium agent info card header (favicon, agent name, domain, attestation badge) to **Level**, **Renew**, and **Revoke** modals, consistent with the View modal design.
- `populateModalCard(prefix, agent)` JavaScript helper for instant modal population from the local `window.loadedAgents` cache — no extra network round-trip.
- Responsive mobile card stack layout replacing the data table on small viewports, with async favicon rendering, level badges, and touch-optimised action buttons.

### Changed
- Removed plain `Agent ID` display input fields from Level, Renew, and Revoke modals; replaced by the premium agent info card.
- Register Agent, Webhook Manager, and Refresh toolbar buttons are now forced onto a single row (`flex-wrap: nowrap`, `white-space: nowrap`) to prevent unintended wrapping.
- `showRenewModal()`, `showUpgradeModal()`, and `showRevokeModal()` functions updated to call `populateModalCard()` and drop stale references to deleted display inputs.
- CORS: set `allow_credentials=False` in `api/index.py` to comply with wildcard origin restriction.
- CORS: updated `Access-Control-Allow-Origin` in `vercel.json` from `https://creduent.idevsec.com` to `*` for broader client compatibility.

## [1.0.2] - 2026-06-08

### Added
- Outbound IPv6 SSRF bypass protection checking all resolved IPv4 and IPv6 addresses.
- In-memory challenge store pruning fallback to prevent memory leaks.
- CSS classes, variables, and styling support for the `trusted` attestation level badge.

### Changed
- Standardized the specifications (`CREDUENT-002`, `CREDUENT-003`) to define JCS-canonicalized signature payloads as the modern standard format and pipe-delimited strings as deprecated fallback.
- Standardized the specifications to clearly separate **Trust Level** (unverified, verified, trusted, revoked) and **Lifecycle Status** (active, expiring, expired, revoked).
- Updated the registry reference implementation (`registry/main.py`) to correctly computed attestation status and map them to standard levels.
