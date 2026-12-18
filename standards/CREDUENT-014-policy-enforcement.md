# CREDUENT-014: In-Process Policy Enforcement & Gateway Templates (APO)

| Field | Value |
| :--- | :--- |
| **Number** | CREDUENT-014 |
| **Title** | In-Process Policy Enforcement & Gateway Templates (APO) |
| **Status** | Active |
| **Version** | 1.0 |
| **Author** | Kashish Kanojia (`kashish@idevsec.com`) |
| **Steward** | IDevSec |
| **Requires** | CREDUENT-004, CREDUENT-007, CREDUENT-015 |

---

## 1. Abstract

This specification defines the **Agent Policy Object (APO)** and deterministic, zero-I/O **In-Process Policy Evaluation** for Creduent-authenticated requests, paired with declarative policy templates for **OPA/Rego**, **Envoy (CEL)**, **Kong**, and **Bifrost**. Evaluating pre-verified identity, trust level, `CREDUENT-007` effective capabilities, and `CREDUENT-015` HTTP signature status in-process enables sub-10 microsecond Policy Enforcement Point (PEP) decisions without external PDP network round-trips.

---

## 2. Motivation

LLM gateways, MCP proxies, and service meshes handle thousands of tool and model invocations per second. Calling an external policy daemon on every request adds tail latency and creates a availability bottleneck. By separating **cryptographic verification** (cached or edge-terminated via `CREDUENT-004` / `CREDUENT-007` / `CREDUENT-015`) from **in-process policy evaluation** over a pre-compiled `AgentPolicyObject` (APO), gateways achieve:

1. **Sub-10us Decision Latency**: Pure in-memory matching with no DNS, HTTP, or disk I/O.
2. **Fail-Closed Defaults**: `default_effect` defaults to `"deny"`.
3. **Cross-Gateway Portability**: Identical semantics across Python, JS/TS, Rust SDKs and OPA/Rego, Envoy CEL, Kong, and Bifrost templates.

---

## 3. Agent Policy Object (APO) Schema

| Field | Type | Required | Default | Description |
| :--- | :--- | :--- | :--- | :--- |
| `policy_id` | `string` | Yes | - | Unique identifier for the policy bundle. |
| `version` | `string` | Yes | `"1.0"` | APO schema version. |
| `default_effect` | `string` | No | `"deny"` | Fallback decision (`"allow"` or `"deny"`) when no rule matches. |
| `require_http_signature` | `boolean` | No | `false` | Require verified `CREDUENT-015` RFC 9421 HTTP signature. |
| `require_delegation` | `boolean` | No | `false` | Require verified `CREDUENT-007` delegation or consent grant. |
| `min_trust_level` | `string` | No | `"unverified"` | Minimum trust level (`"unverified"`, `"verified"`, `"trusted"`). |
| `allowed_namespaces` | `string[]` | No | `[]` | Optional allowlist of `creduent://` namespaces (exact or `*.domain`). |
| `denied_agents` | `string[]` | No | `[]` | Explicit denylist of blocked `creduent://` agent URIs. |
| `rules` | `PolicyRule[]` | No | `[]` | Ordered list of evaluation rules (first matching rule wins). |

### 3.1 `PolicyRule` Schema

| Field | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `id` | `string` | Yes | Rule identifier recorded in `matched_rule_id`. |
| `effect` | `string` | Yes | `"allow"`, `"deny"`, or `"require_approval"`. |
| `actions` | `string[]` | Yes | Action/tool patterns (exact match or trailing `*` prefix wildcard, e.g., `"invoice.*"` or `"*"`). |
| `allowed_methods` | `string[]` | No | Optional uppercase HTTP methods (e.g., `["GET", "POST"]`). |
| `required_capabilities` | `string[]` | No | Capabilities that MUST be present in `effective_capabilities`. |
| `max_reversibility` | `string` | No | Ceiling (`"read-only"`, `"reversible"`, `"external-reversible"`, `"irreversible"`). |

---

## 4. Deterministic Evaluation Algorithm

Given an `AgentPolicyObject` and a `PolicyContext` (`agent_id`, `action`, `method`, `trust_level`, `http_signature_valid`, `delegation_valid`, `effective_capabilities`, `reversibility`), the evaluator MUST execute in fail-closed order:

1. **Agent Denylist**: If `agent_id` is in `denied_agents`, return `deny` (`POLICY_AGENT_DENIED`).
2. **HTTP Signature Gate**: If `require_http_signature` is true and `http_signature_valid` is false, return `deny` (`POLICY_HTTP_SIG_REQUIRED`).
3. **Delegation Gate**: If `require_delegation` is true and `delegation_valid` is false, return `deny` (`POLICY_DELEGATION_REQUIRED`).
4. **Trust Level Floor**: Compare `trust_level` rank (`unverified=0 < verified=1 < trusted=2`) against `min_trust_level`. If below floor, return `deny` (`POLICY_TRUST_LEVEL_INSUFFICIENT`).
5. **Namespace Allowlist**: If `allowed_namespaces` is non-empty, extract `<domain>` from `creduent://<domain>/...` and verify exact match or `*.<suffix>` wildcard match. Otherwise return `deny` (`POLICY_NAMESPACE_DENIED`).
6. **Ordered Rule Matching**: For each rule in `rules`:
   * Check if any pattern in `rule.actions` matches `context.action` and (if `allowed_methods` is non-empty) `context.method` matches.
   * On first match:
     * If any capability in `rule.required_capabilities` is absent from `context.effective_capabilities`, return `deny` (`POLICY_CAPABILITY_MISSING`).
     * If `rule.max_reversibility` is set and `rank(context.reversibility) > rank(rule.max_reversibility)`, return `deny` (`POLICY_REVERSIBILITY_EXCEEDED`).
     * Otherwise return `rule.effect` with `matched_rule_id = rule.id`.
7. **Default Fallback**: Return `policy.default_effect` (`POLICY_DEFAULT_DENY` or `POLICY_DEFAULT_ALLOW`).

---

## 5. Gateway Templates

Reference gateway templates are published in `standards/templates/gateway/`:

* **OPA / Rego**: `standards/templates/gateway/creduent.rego`
* **Envoy CEL / RBAC**: `standards/templates/gateway/envoy-cel.yaml`
* **Kong Gateway**: `standards/templates/gateway/kong-creduent.yaml`
* **Bifrost LLM Gateway**: `standards/templates/gateway/bifrost-policy.json`
