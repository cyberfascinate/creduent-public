# Creduent Protocol - Full Roadmap v1.1

This document outlines the development phases, adoption targets, and infrastructure path for the Creduent Protocol.

> [!NOTE]
> **Status:** Early Developer Preview / Public Beta (Active Development).
> In preparation for the launch on July 11, 2026, the core protocol components are in dynamic beta. We continuously refine the specifications, CLI, and SDKs based on community feedback, issues, and security reviews.

---

## Protocol Origins

Kashish Kanojia is the creator of the Creduent Protocol, reference registry, signing utilities, and SDKs, stewarded by IDevSec. Under this model, the protocol evolution and development roadmap represent a collaborative effort among autonomous system developers, security practitioners, and open standards organizations.

---

## Phase 1 - Foundation - Complete
* [x] `agent.json` schema + Ed25519 + JCS signing standard
* [x] DNS TXT domain ownership verification
* [x] Attestation registry with signed attestations (Upstash Redis)
* [x] MCP server integration (`verify_agent` tool)
* [x] SSRF protection, rate limiting, and expiry enforcement
* [x] Vercel production deployment (`creduent.idevsec.com`)
* [x] v1.0 security hardening + full regression test suite

---

## Phase 2 - Ecosystem - Complete
**Goal:** Drop integration friction to zero. Make adoption a 3-minute decision.  
* [x] **`pip install creduent`**: Python SDK with `sign()`, `verify()`, `register()`, and `attest()` as first-class methods.
* [x] **`agent://` URI public resolver**: Any client can resolve `agent://<namespace>/<name>` to a live `agent.json` without knowing the host domain.
* [x] **JavaScript/TypeScript SDK**: `npm install @idevsec/creduent` for MCP hosts running Node.
* [x] **Rust SDK (`creduent-rs`)**: `cargo add creduent` (`crates.io`) with full `v2.5.0` cryptographic, `next_key_hash`, `tool_schema_hash`, `evaluate_admission`, DID, CDT, and Rig/`rmcp` integration parity.
* [x] **Auto-renewal daemon**: Lightweight background process for agents to automatically re-attest 30 days before expiry.
* [x] **Webhook notifications**: POST notifications to a configured URL on registration, revocation, and expiry.
* [x] **Developer dashboard**: Web UI at `creduent.idevsec.com/dashboard` to manage registered agents, view attestation status, and rotate keys.
* [x] **GitHub Actions Workflow**: Reference CI workflow for auto-attestation on every deploy using the Python SDK (`register()` call inside a GitHub Actions step). See `EXAMPLES.md` Example 15.

---

## Phase 3 - Scale - Complete
**Goal:** Make Creduent the default trust layer in major agent frameworks.  
* [x] **CrewAI integration**: Native `creduent_verify` step in Crew definitions.
* [x] **LangGraph integration**: Creduent verification node in graph pipelines.
* [x] **AutoGen integration**: Agent identity verification middleware.
* [x] **JavaScript integrations**: Native Vercel AI SDK tool wrapper and LangGraph JS node.
* [x] **Multi-key support**: Rotate signing keys without losing historical attestation data.
* [x] **Capability-level attestations**: Attest specific capabilities separately (e.g. `osint: verified`, `code_execution: unverified`).
* [x] **Agent discovery API**: `GET /agents?capability=osint` returns all verified agents exposing that capability.
* [x] **Organization namespaces**: `agent://<org_name>/*` namespaces owned and managed under one organizational account.
* [x] **Creduent CLI v2**: `creduent register`, `creduent verify`, `creduent revoke`, `creduent renew`, `creduent webhook`, and `creduent discover` packaged as a native command-line tool.
* [x] **CRD shorthand**: If the team wants something terse for technical contexts, introduce CRD as a short tag alongside Creduent (e.g., header X-CRD-Version), without renaming the protocol itself.
* [x] **Native Ed25519 JS SDK**: Zero-dependency cryptographic verification via `globalThis.crypto.subtle` and RFC 8785 JCS canonicalization. It is compatible with Vercel Edge, Cloudflare Workers, Deno, and Node.js 18+.
* [x] **CLI native verification**: `creduent verify` now performs local Ed25519 signature validation using the native SDK instead of querying the registry API.

---

## Phase 4 - Expansion & Hardening
**Goal:** Expand framework coverage, introduce local developer tooling, and harden core cryptography/revocation infrastructure.  
* [x] **More Framework Integrations**: Native integrations for LlamaIndex, LangChain (Python & JS), Semantic Kernel, and Google ADK (Agent Development Kit).
* [x] **SDK Adapter Provenance & Ledger Verifier**: Integrated fail-closed `ProvenanceGuard` (OWASP AISVS C9.2.3) and independent `LedgerChainVerifier` (`/ledger/chain/{chain_id}`) across all Python and JS framework adapters.
* [x] **Creduent Playground**: Interactive sandbox on the developer dashboard to cryptographically sign, verify, and debug `agent.json` files live in-browser.
* [x] **Key Revocation & Cache Tuning**: Implement edge-native cached endpoints (Vercel/Cloudflare KV) and local SDK LRU cache hooks (5-min TTL) to protect registry origin under live check workloads.
* [x] **Short-Lived Attestation Windows**: Transition the default attestation TTL from 1 year to 30 days, supported by background SDK auto-renewal workers that refresh keys 7 days before expiry.
* [x] **DNS-Based Emergency Recovery Flow**: Build an out-of-band recovery path that bypasses compromised-key signatures by allowing owners to overwrite public keys via temporary DNS TXT records (`creduent-override:<hash>`).
* [x] **Multisig Admin Quorum**: Deprecate the symmetric `CREDUENT_ADMIN_KEY` for the `trusted` tier, replacing it with an asymmetric multisig threshold verification (e.g., 2-of-3 signatures from admin public keys).
* [x] **HMAC Webhook Signatures**: Add HMAC-SHA256 signing headers (`X-Creduent-Signature256` and `X-Creduent-Timestamp`) to the daemon’s alert notifications so endpoints can verify webhook authenticity.
* [x] **Schema Decoupling (v2.0)**: Release the v2.0 schema structure separating cryptographic identity (version, keys, owner) from transient policy declarations (endpoint, capabilities), introducing incremental version parsing to avoid breaking v1.x flat documents.
* [x] **Formal Security Audit & Patches**: Completed thorough cryptographic, SSRF, file permission, and dependency audit of the core registry, CLI, and SDKs. Patched webhook SSRF vectors using IP-filtering middleware, restricted metadata lookup endpoints, and integrated environment-based admin credential propagation in the CLI.
* [x] **Robots & Sitemap Route Integrations**: Implemented structured, dynamic crawl controls and sitemap indexing mappings (`/robots.txt` and `/sitemap.xml`) to support optimized search engine visibility for dynamic UIs.
* [x] **DID Interoperability**: Resolve `agent://` URIs as Decentralized Identifiers (standardizing `did:creduent` and `did:web` mapping in SDKs and CLI).
* [x] **Identity-Based Rate Limiting (IBRL)**: Standardize and implement middleware that rate-limits and blocks request flows by verified `agent_id` (rather than transient IPs), preventing rapid API scanning/probing.
* [x] **Client-Side DNSSEC RRSIG Validation**: Enforce mandatory DNSSEC validation (RFC 4035) for TXT records at `_creduent.<authority>` during resolution to eliminate unvalidated DNS cache poisoning risks.
* [x] **URI Path Normalization & Traversal Mitigation**: Implement strict ABNF parser normalization rejecting `.` and `..` path segments in `agent://` URIs prior to HTTPS URL resolution.
* [x] **Dynamic Cache-Control Max-Age Tuning**: Parse HTTP `Cache-Control: max-age=N` headers dynamically in SDK LRU caches to accurately bound key compromise residual risk windows.
* [x] **Administrative Owner Metadata Validation**: Standardize `identity.owner` validation for WHOIS-style administrative contact URIs (`mailto:` and `https://`).
* [x] **Automated Registry Polling & Health-Sync Daemon**: Server-side background worker (`/api/cron/health-sync`) that periodically re-verifies registered `agent.json` endpoints to auto-sync verified metadata updates or mark unreachable/tampered agents.
* [x] **`creduent audit` CLI Diagnostic Engine**: Shipped native terminal command (`creduent audit <domain|uri> [--json]`) in `creduent-cli#18` checking DNSSEC (`_creduent`), `creduent://` resolution, Ed25519 JCS signatures, `protocol` hints, endpoint latency, and registry attestation.
* [x] **Transport Protocol Typing Hints**: Formalized optional `protocol: "mcp" | "a2a" | "openapi" | "grpc" | "ws"` hints in `CREDUENT-001`, JSON schemas, `creduent-js`, and `creduent-python`.
* [x] **Pre-Rotation Key Commitment (`next_key_hash`)**: Added optional `sha256:<64-hex>` pre-rotation commitment to `CREDUENT-001`, JSON schemas, `computeNextKeyHash`/`verifyKeyRotation` (`creduent-js`), and `compute_next_key_hash`/`verify_key_rotation` (`creduent-python`).
* [x] **Tool-Schema Hash Pinning (`tool_schema_hash`)**: Added JCS-canonicalized tool-schema pinning (`MCP03` rug-pull protection) in `CREDUENT-001`, JSON schemas, `verifyToolSchemaPin` (`creduent-js`), and `verify_tool_schema_pin` (`creduent-python`).
* [x] **Deterministic Admission Gate (`evaluate_admission`)**: Implemented single-call `allow` / `require_approval` / `deny` policy enforcement (`evaluateAdmission` in `creduent-js`, `evaluate_admission` in `creduent-python`) combining identity, DNSSEC, tool-schema pinning, CDT delegation, and `ProvenanceGuard`.
* [x] **StatusList Bitstring Revocation Standard (`CREDUENT-010`)**: Compressed bitvector revocation list (`/statuslist/{id}`) for constant-time $O(1)$ edge verification (`standards/CREDUENT-010-statuslist.md`, `creduent-vercel`, `creduent-public/registry`, and all 3 SDKs).
* [x] **W3C VC v2 Export & DID Compatibility Layer (`CREDUENT-011`)**: Out-of-the-box W3C Verifiable Credential v2.0 export (`eddsa-jcs-2022` proof + `CREDUENT-010` `credentialStatus`) from attestations and third-party endorsements (`standards/CREDUENT-011-w3c-vc.md`, `GET /attest/{agent_id}/vc`, and all 3 SDKs).
* [x] **Least-Disclosure Capability Discovery API (`CREDUENT-012`)**: Privacy-preserving capability queries (`GET /agents?capability=...`), `public`/`fleet` visibility gating, and minimal projection across `standards/CREDUENT-012-discovery.md`, both registries, all 3 SDKs, and CLI.
* [x] **Ephemeral Subagent Pointer Resolution (`CREDUENT-013`)**: Short-lived (`<= 3600s`), CDT-signed (`CREDUENT-007`) `#ephemeral:<nonce>` subagent pointers anchored to DNSSEC-verified parent keys across `standards/CREDUENT-013-ephemeral-pointers.md`, stateless `POST /ephemeral/verify`, all 3 SDKs, and CLI.
* [x] **Interoperable Agent Metadata Exporter (`export_agent_facts()`)**: Cross-catalog projection helpers for NANDA `AgentFacts`, OASF, and W3C VC v2.0 across `GET /attest/{agent_id}/facts`, all 3 SDKs, and CLI.

---

## Phase 5 - Cryptographic Delegation & Gateway Integration
**Goal:** Build verifiable provenance and delegation capabilities directly solving the inter-agent security boundaries.  
* [x] **Creduent Delegation Token (CDT) Specification (CREDUENT-007)**: Draft formal specification defining attenuated capability delegation payload structure.
* [x] **CREDUENT-007 PoP Specification Update**: Update CREDUENT-007 to mandate Proof-of-Possession (PoP) key-binding (`delegate_public_key`) and `X-CDT-PoP-Signature` presentation headers to neutralize static token replay vectors (LiteLLM breach mitigation).
* [ ] **The 6-Layer Composite Trust Integration**: Standardize the architectural mapping between Identity, Posture (APH), Delegation (CDT), Policy, Execution Context, and Evidence (Execution Receipts) across all reference specs.
* [ ] **Verifiable Audit Logging Standard**: Draft specification for linking agent-to-agent call chains and identities into cryptographically signed trace logs (e.g., integrating Langfuse observability traces), enabling machine-speed correlation for compliance audits.
* [ ] **Intent-to-Action Cryptographic Binding**: Bind delegation policies (CDT) directly to historical execution trace hashes (via Langfuse or equivalent), enabling downstream gateways to verify that the agent's behavior did not deviate from its authorized intent.
* [x] **Instruction & Prompt Integrity Attestation (CREDUENT-006)**: Draft specification for hashing and cryptographically signing active system prompts, model versions, and tool boundaries to prevent mid-session prompt hijacking.
* [x] **1-Click Domain Connect DNS Provisioning Specification (CREDUENT-009)**: Standardize zero-friction DNS TXT provisioning leveraging the IETF Domain Connect protocol. Includes standard service template (`creduent-agent-identity.json`) with `txtConflictMatchingMode: "Prefix"`, sync UX `/apply` authorization flow, and ephemeral loopback handshake (`127.0.0.1:<port>/callback`) with cryptographic anti-CSRF state nonces.
* [x] **Universal Provider & Headless CLI Provisioning**: Built native discovery (`_domainconnect.<domain>`) and 1-click browser flow in Creduent CLI (`creduent dns`, `--auto-dns`), with direct Cloudflare REST API fallback (`--cloudflare-token`) for headless CI/CD automation across Cloudflare, GoDaddy, 1&1 IONOS, and WordPress.com.
* [x] **Upstream Domain-Connect Registry Catalog Merge**: Upstream integration of `idevsec.com.creduent-agent-identity.json` into official `Domain-Connect/Templates` repository (Merged in PR [#3101](https://github.com/Domain-Connect/Templates/pull/3101)) for universal global provider recognition.
* [ ] **Confidential Computing & TPM Attestation**: Design registry workflows to verify virtual Trusted Platform Module (vTPM) quotes and Intel SGX/AWS Nitro enclave measurements, introducing a "Hardware-Attested" trust level.
* [x] **SDK Cryptographic Delegation & PoP Verification**: Implemented recursive client-side delegation verification (`sign_delegation` and `verify_delegation_chain`) with PoP header signing in both JS/TS and Python SDKs.
* [ ] **Zero-Trust Gateway Integration**: Implement reference middlewares for LLM Gateways (Bifrost, CyberArk) and MCP Gateways to dynamically scope API keys and enforce mandatory PoP signatures based on CDTs.
* [x] **Rust SDK (`creduent-rs`)**: Published `creduent v2.5.0` on `crates.io` (`cargo add creduent`) with full Ed25519 + RFC 8785 JCS, `next_key_hash`, `tool_schema_hash`, `evaluate_admission`, DID, CDT/PoP, IBRL, SSRF IP pinning, and `rig` / `rmcp` / `langchain-rust` / `autoagents` / `tower` adapters.
* [x] **Code-Execution Sandbox Guard**: Standardized host-side Creduent enforcement across Python, JS/TS, and Rust SDKs for sandboxed code execution (V8 isolates, containers, WASM), combining `verify_document`, `verify_delegation_chain`, `assert_safe_target_url` SSRF IP-pinning, host-signed `PoP` headers, and `evaluate_admission` gating.
* [x] **Federated attestation**: Supported third-party attesters (security auditors, compliance bodies, LLM providers) issuing signed endorsements via `POST /attest/third-party`, `GET /attest/{agent_id}/endorsements`, and `sign_third_party_attestation` / `verify_third_party_attestation` across all 3 SDKs.
* [x] **Cross-Registry Root-and-Node Trust (CREDUENT-005)**: Implemented the Parent-and-Child federation model across `CREDUENT-005` (`Active v1.0`), `creduent-vercel` (`/.well-known/creduent-registry.json`, `/federation/attest-node`, `/federation/nodes`), and all 3 SDKs (`verify_federated_attestation` / `verifyFederatedAttestation`), establishing `creduent.idevsec.com` as the default Root Registry.
* [x] **Formal RFC Submission**: Submitted Internet-Draft `draft-kanojia-creduent-agent-uri-02` to the IETF Datatracker.
* [x] **Enterprise Node Registry**: Packaged a self-hostable, SOC 2-ready Creduent Node registry (`Dockerfile`, `enterprise-node/docker-compose.yml`, `scripts/bootstrap_node.py`, and SHA-256 hash-chained `registry/audit_log.py` with `GET /audit-log/verify`), attested by the global Root Registry.
* [x] **`creduent://` IANA Registration (`#1497681` / CRI 1045)**: Completed IANA registration for the canonical `creduent://` URI scheme (CRI Scheme Number 1045); separate expert review active for `#1498212` (DNS Underscore `_creduent`) and `#1498213` (Well-Known URI `creduent.json`).
* [ ] **IANA Well-Known & DNS Underscore Finalization (`#1498212`, `#1498213`)**: Complete expert review and achieve formal registration in the IANA Well-Known URIs registry and DNS Underscore Node Names registry.
* [x] **Upstream SchemaStore, MCP Registry & OpenSSF/Zenodo**: Merged `creduent.json` JSON Schema (`SchemaStore/schemastore#6746`), published `io.github.idevsec/creduent` (`v2.4.1`) on Official MCP Registry, and enabled OpenSSF Best Practices + Zenodo DOI (`10.5281/zenodo.24595529`).
* [x] **Zero-Secret OIDC Release & DCO Enforcement**: Configured credential-free PyPI and npm (`--provenance`) OIDC Trusted Publishing (`release.yml`) and automated DCO verification (`dco.yml`) across `creduent-python` and `creduent-js`.
* [x] **W3C Agent Identity CG Participation**: Joined `w3c-cg/agent-identity` and `w3c-ccg` on behalf of IDevSec to align `creduent://` (IANA CRI 1045), `did:creduent`, and DNSSEC-bound `creduent.json` with cross-organizational agent identity standards.
* [ ] **MCP marketplace integration**: Verification requirement integration with major MCP marketplaces.

---

## Phase 6 - Infrastructure
**Goal:** Creduent is to agents what TLS is to HTTPS, invisible, universal, assumed.
* [ ] Creduent becomes a standard requirement in enterprise AI procurement checklists.
* [ ] **Accredited Node & Attester Program**: Establish an open accreditation framework for cloud providers, IAM vendors, and security auditors operating federated Node registries under the Root.
* [ ] **Neutral Root Operations & Transparency Logs**: Operate multi-region, vendor-neutral root registry infrastructure backed by public append-only transparency logs and published SLAs.
* [ ] **IETF Proposed Standard RFC Advancement**: Advance `draft-kanojia-creduent-agent-uri` through IETF Working Group review to Proposed Standard RFC status.
* [ ] **Cyber Insurance Compliance Standard**: Partner with security underwriters to validate compliance boundaries, reducing liability premiums for Creduent-certified agent deployments.
* [ ] LLM providers (Anthropic, OpenAI, Google) reference Creduent in their agent hosting documentation.
* [ ] **Community Stewardship**: Establish an independent governance body, open membership, and transition protocol stewardship from IDevSec to the community.
