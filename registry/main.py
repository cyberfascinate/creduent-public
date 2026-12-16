# Copyright 2026 IDevSec
# Licensed under the Apache License, Version 2.0

"""
Open-Source Headless Enterprise Node Registry (CREDUENT-005).

Strictly headless API-only server running as a federated Node (`role: "node"`)
attested by a Root Registry (default: https://creduent.idevsec.com).
"""

import base64
import hashlib
import hmac
import ipaddress
import json
import os
import secrets
import sys
import time
from datetime import datetime, timedelta, timezone
from urllib.parse import urlparse

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from fastapi import APIRouter, FastAPI, HTTPException, Request, Response
from pydantic import BaseModel

BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from creduent.crypto import canonicalize
from creduent.verify import verify
from registry.audit_log import record_audit_event, verify_audit_log_chain
from registry.env_loader import load_local_env
from registry.signer import (
    get_registry_id,
    get_registry_private_key,
    get_registry_public_key,
    sign_attestation,
    sign_status_list,
    verify_attestation,
    verify_third_party_attestation,
)
from registry.store import (
    delete_challenge,
    get_attestation,
    get_challenge,
    get_endorsements,
    get_revoked_status_indices,
    get_webhook,
    is_redis_configured,
    is_revoked,
    list_agents,
    revoke_agent,
    save_attestation,
    save_challenge,
    save_endorsement,
    save_webhook,
)
from registry.verifier import verify_agent_registration, verify_dns_txt

load_local_env()

app = FastAPI(
    title="Creduent Enterprise Node Registry",
    version="2.7.0",
    description="Open-source headless CREDUENT-005 Enterprise Node Registry (Apache 2.0)",
)
router = APIRouter()

# In-memory IBRL sliding-window buckets
_RATE_BUCKETS: dict[str, list[float]] = {}


def normalize_agent_uri(uri: str) -> str:
    uri = uri.strip()
    if uri.startswith("creduent:/") and not uri.startswith("creduent://"):
        uri = "creduent://" + uri[len("creduent:/") :].lstrip("/")
    elif uri.startswith("agent:/") and not uri.startswith("agent://"):
        uri = "agent://" + uri[len("agent:/") :].lstrip("/")
    return uri


def _validate_https_url(raw_url: str) -> str:
    parsed = urlparse(raw_url.strip())
    if parsed.scheme != "https" or not parsed.hostname:
        raise HTTPException(
            status_code=400, detail="URL must use valid https:// scheme."
        )
    if parsed.username or parsed.password:
        raise HTTPException(status_code=400, detail="URL userinfo is not allowed.")
    host = parsed.hostname.lower()
    if host in {"localhost", "127.0.0.1", "::1", "0.0.0.0", "169.254.169.254"} or host.endswith(  # nosec B104 - SSRF blocklist, not a socket bind
        (".local", ".internal")
    ):
        raise HTTPException(status_code=400, detail="SSRF blocked: private/local host.")
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_unspecified:
            raise HTTPException(
                status_code=400, detail="SSRF blocked: non-public IP address."
            )
    except ValueError:
        pass
    return raw_url.strip().rstrip("/")


def check_rate_limit(request: Request, agent_id: str | None = None):
    """Identity-Based Rate Limiting (IBRL): higher quota for verified agents than raw IPs."""
    limit = int(os.environ.get("CREDUENT_IBRL_AGENT_RPM", "120")) if agent_id else int(
        os.environ.get("CREDUENT_IBRL_IP_RPM", "60")
    )
    key = f"agent:{agent_id}" if agent_id else f"ip:{request.client.host if request.client else 'unknown'}"
    now = time.time()
    window = [t for t in _RATE_BUCKETS.get(key, []) if now - t < 60.0]
    if len(window) >= limit:
        raise HTTPException(status_code=429, detail="Rate limit exceeded (IBRL).")
    window.append(now)
    _RATE_BUCKETS[key] = window


def verify_admin_authorization(request: Request, payload_for_sig: str = ""):
    """Enforces OIDC EdDSA Bearer JWT, legacy CREDUENT-ADMIN-KEY, or Ed25519 multisig quorum authorization."""
    auth_header = request.headers.get("Authorization") or ""
    oidc_pub_env = os.environ.get("CREDUENT_OIDC_ADMIN_PUBKEY", "").strip()
    if auth_header.startswith("Bearer ") and oidc_pub_env:
        bearer_token = auth_header[7:].strip()
        try:
            from registry.oauth import load_ed25519_public_key, verify_eddsa_jwt

            pub_obj = load_ed25519_public_key(oidc_pub_env)
            expected_aud = os.environ.get(
                "CREDUENT_REGISTRY_ENDPOINT", "https://creduent.idevsec.com"
            ).rstrip("/")
            ok, claims = verify_eddsa_jwt(bearer_token, pub_obj, expected_audience=expected_aud)
            if ok and claims:
                scopes = set(str(claims.get("scope") or "").split())
                allowed_subs_env = os.environ.get("CREDUENT_OIDC_ADMIN_SUBJECTS", "").strip()
                allowed_subs = (
                    {s.strip() for s in allowed_subs_env.split(",") if s.strip()}
                    if allowed_subs_env
                    else None
                )
                sub = claims.get("sub")
                if "creduent:admin" in scopes and (allowed_subs is None or sub in allowed_subs):
                    return
        except Exception:
            pass

    configured_key = os.environ.get("CREDUENT_ADMIN_KEY", "").strip()
    provided_key = (
        request.headers.get("CREDUENT-ADMIN-KEY")
        or request.headers.get("X-Admin-Key")
        or ""
    ).strip()
    if configured_key and provided_key and hmac.compare_digest(configured_key, provided_key):
        return

    multisig_raw = os.environ.get("CREDUENT_ADMIN_MULTISIG_KEYS", "").strip()
    quorum = int(os.environ.get("CREDUENT_ADMIN_QUORUM", "2"))
    keys_hdr = request.headers.get("CREDUENT-ADMIN-KEYS", "").strip()
    sigs_hdr = request.headers.get("CREDUENT-ADMIN-SIGNATURES", "").strip()
    ts_hdr = request.headers.get("CREDUENT-ADMIN-TIMESTAMP", "").strip()

    if multisig_raw and keys_hdr and sigs_hdr:
        allowed_keys = {k.strip() for k in multisig_raw.split(",") if k.strip()}
        req_keys = [k.strip() for k in keys_hdr.split(",") if k.strip()]
        req_sigs = [s.strip() for s in sigs_hdr.split(",") if s.strip()]
        if len(req_keys) != len(req_sigs):
            raise HTTPException(status_code=403, detail="Multisig keys/signatures count mismatch.")

        msg = (payload_for_sig or f"{request.method}:{request.url.path}:{ts_hdr}").encode("utf-8")
        verified = set()
        for pub_str, sig_b64 in zip(req_keys, req_sigs):
            if pub_str not in allowed_keys or not pub_str.startswith("ed25519:"):
                continue
            try:
                pub_bytes = base64.b64decode(pub_str.split(":", 1)[1])
                pub_key = ed25519.Ed25519PublicKey.from_public_bytes(pub_bytes)
                pub_key.verify(base64.b64decode(sig_b64), msg)
                verified.add(pub_str)
            except Exception:
                continue
        if len(verified) >= quorum:
            return
        raise HTTPException(
            status_code=403,
            detail=f"Multisig quorum not met ({len(verified)}/{quorum}).",
        )

    raise HTTPException(status_code=403, detail="Unauthorized admin operation.")


class RegisterRequest(BaseModel):
    agent_id: str
    domain: str
    agent_json_url: str
    visibility: str | None = None
    protocol: str | None = None


class DirectAttestRequest(BaseModel):
    agent_id: str
    domain: str
    public_key: str
    capabilities: list[str] | None = None
    owner: str | None = None
    endpoint: str | None = None
    visibility: str | None = None
    protocol: str | None = None


class EphemeralVerifyRequest(BaseModel):
    pointer: dict
    required_capability: str | None = None


class VerifyRequest(BaseModel):
    document: dict
    expected_agent_id: str | None = None


class RenewRequest(BaseModel):
    agent_id: str
    new_expires_at: str
    signature: str


class RecoveryOverrideRequest(BaseModel):
    agent_id: str
    domain: str
    new_public_key: str


class ThirdPartyAttestationRequest(BaseModel):
    version: str | None = "1.0"
    agent_id: str
    attester_id: str
    attester_public_key: str
    claim_type: str
    claims: dict = {}
    evidence_url: str | None = None
    issued_at: str | None = None
    expires_at: str
    signature: str


class WebhookRegisterRequest(BaseModel):
    agent_id: str
    webhook_url: str
    signature: str


class VerifyChallengeRequest(BaseModel):
    agent_id: str
    nonce: str
    signature: str


@app.get("/")
def root_info():
    return {
        "service": "Creduent Enterprise Node Registry",
        "version": "2.7.0",
        "role": "node",
        "registry_id": get_registry_id(),
        "metadata": "/.well-known/creduent-registry.json",
        "health": "/health",
    }


@app.get("/.well-known/creduent-registry.json")
def get_well_known_node_metadata():
    """Publishes CREDUENT-005 Node federation metadata (strictly role: node)."""
    pubkey = get_registry_public_key()
    if not pubkey:
        raise HTTPException(status_code=500, detail="Registry public key not configured.")
    pub_bytes = pubkey.public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    )
    pub_b64 = base64.b64encode(pub_bytes).decode("utf-8")

    meta: dict = {
        "version": "1.0",
        "registry_id": get_registry_id(),
        "name": os.environ.get("CREDUENT_REGISTRY_NAME", "Creduent Enterprise Node"),
        "role": "node",
        "public_key": f"ed25519:{pub_b64}",
        "endpoint": os.environ.get(
            "CREDUENT_REGISTRY_ENDPOINT", "https://registry.enterprise.local"
        ).rstrip("/"),
        "root_endpoint": os.environ.get(
            "CREDUENT_ROOT_ENDPOINT", "https://creduent.idevsec.com"
        ).rstrip("/"),
    }
    ns_env = os.environ.get("CREDUENT_REGISTRY_NAMESPACES", "").strip()
    if ns_env:
        meta["namespaces"] = [n.strip() for n in ns_env.split(",") if n.strip()]

    raw_att = os.environ.get("CREDUENT_ROOT_ATTESTATION", "").strip()
    if raw_att:
        try:
            meta["root_attestation"] = json.loads(raw_att)
        except Exception:
            pass
    return meta


@router.get("/health")
def health():
    return {
        "status": "healthy",
        "role": "node",
        "registry_id": get_registry_id(),
        "redis_configured": is_redis_configured(),
    }


@router.get("/public-key")
def get_public_key():
    pubkey = get_registry_public_key()
    if not pubkey:
        raise HTTPException(status_code=500, detail="Registry public key not configured.")
    pub_bytes = pubkey.public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    )
    pub_b64 = base64.b64encode(pub_bytes).decode("utf-8")
    return {"public_key": f"ed25519:{pub_b64}"}


@router.post("/register")
def register(req: RegisterRequest, request: Request):
    check_rate_limit(request)
    agent_id = normalize_agent_uri(req.agent_id)
    _validate_https_url(req.agent_json_url)
    ok, reason, doc = verify_agent_registration(agent_id, req.domain, req.agent_json_url)
    if not ok:
        raise HTTPException(status_code=400, detail=reason)

    pub = doc.get("public_key") or (
        doc.get("identity", {}).get("keys", [{}])[0].get("public_key")
    )
    caps = doc.get("capabilities") or doc.get("policy", {}).get("capabilities")
    owner = doc.get("owner") or doc.get("identity", {}).get("owner")
    endpoint = doc.get("endpoint") or doc.get("identity", {}).get("endpoint")

    visibility = _normalize_visibility(req.visibility or doc.get("visibility"))
    protocol = req.protocol or doc.get("protocol")

    att = sign_attestation(
        {
            "agent_id": agent_id,
            "domain": req.domain,
            "public_key": pub,
            "capabilities": caps,
            "owner": owner,
            "endpoint": endpoint,
            "visibility": visibility,
            "protocol": protocol,
        },
        level="verified",
    )
    save_attestation(agent_id, att)
    record_audit_event("agent.register", target=agent_id, actor=agent_id)
    return {"status": "registered", "attestation": att}


@router.post("/attest")
def direct_attest(req: DirectAttestRequest, request: Request):
    verify_admin_authorization(request)
    agent_id = normalize_agent_uri(req.agent_id)
    if not req.public_key.startswith("ed25519:"):
        raise HTTPException(status_code=400, detail="public_key must start with ed25519:")
    if req.endpoint:
        _validate_https_url(req.endpoint)

    visibility = _normalize_visibility(req.visibility)

    att = sign_attestation(
        {
            "agent_id": agent_id,
            "domain": req.domain,
            "public_key": req.public_key,
            "capabilities": req.capabilities,
            "owner": req.owner,
            "endpoint": req.endpoint,
            "visibility": visibility,
            "protocol": req.protocol,
        },
        level="trusted",
    )
    save_attestation(agent_id, att)
    record_audit_event("agent.attest", target=agent_id, actor="admin")
    return {"status": "attested", "attestation": att}


@router.post("/verify")
def verify_document_endpoint(req: VerifyRequest, request: Request):
    check_rate_limit(request)
    res = verify(req.document)
    if req.expected_agent_id:
        doc_id = req.document.get("agent_id") or req.document.get("identity", {}).get("agent_id")
        if doc_id != normalize_agent_uri(req.expected_agent_id):
            return {"valid": False, "agent_id": doc_id, "reason": "agent_id mismatch"}
    reason = getattr(res, "reason", None) or getattr(res, "error", None) or (
        "ok" if res.valid else "verification failed"
    )
    return {
        "valid": True,
        "agent_id": res.agent_id,
        "reason": reason,
    } if False else {"valid": res.valid, "agent_id": res.agent_id, "reason": reason}


@router.post("/ephemeral/verify")
def verify_ephemeral_endpoint(req: EphemeralVerifyRequest, request: Request):
    """Statelessly verifies a CREDUENT-013 Ephemeral Subagent Pointer against its parent attestation."""
    check_rate_limit(request)
    p = req.pointer or {}
    parent_raw = str(p.get("parent_agent_id", "")).strip()
    sub_id = str(p.get("subagent_id", "")).strip()
    sub_pub = str(p.get("subagent_public_key", "")).strip()
    if not parent_raw:
        return {"valid": False, "subagent_id": sub_id, "reason": "Missing parent_agent_id"}
    try:
        parent_id = normalize_agent_uri(parent_raw)
    except Exception:
        return {"valid": False, "subagent_id": sub_id, "reason": "Invalid parent_agent_id"}

    if is_revoked(parent_id):
        return {"valid": False, "subagent_id": sub_id, "reason": "Parent attestation revoked"}
    parent_att = get_attestation(parent_id)
    if not parent_att or not parent_att.get("public_key"):
        return {"valid": False, "subagent_id": sub_id, "reason": "Parent attestation not found"}

    now_utc = datetime.now(timezone.utc)
    if not _is_agent_active(parent_att, now_utc):
        return {"valid": False, "subagent_id": sub_id, "reason": "Parent attestation inactive"}

    if p.get("type") != "EphemeralSubagentPointer":
        return {"valid": False, "subagent_id": sub_id, "reason": "Invalid pointer type"}
    if not sub_id.startswith(f"{parent_id.split('#', 1)[0]}#ephemeral:"):
        return {"valid": False, "subagent_id": sub_id, "reason": "subagent_id not anchored to parent"}
    if not sub_pub.startswith("ed25519:"):
        return {"valid": False, "subagent_id": sub_id, "reason": "Invalid subagent_public_key"}

    try:
        issued_dt = datetime.fromisoformat(str(p.get("issued_at", "")).replace("Z", "+00:00"))
        expires_dt = datetime.fromisoformat(str(p.get("expires_at", "")).replace("Z", "+00:00"))
    except Exception:
        return {"valid": False, "subagent_id": sub_id, "reason": "Invalid timestamps"}

    if expires_dt <= now_utc:
        return {"valid": False, "subagent_id": sub_id, "reason": "Ephemeral pointer expired"}
    ttl = (expires_dt - issued_dt).total_seconds()
    if ttl <= 0 or ttl > 3600:
        return {"valid": False, "subagent_id": sub_id, "reason": "TTL exceeds 3600s"}

    caps = list(p.get("capabilities") or [])
    parent_caps = parent_att.get("capabilities")
    if parent_caps is not None:
        allowed = {str(c) for c in parent_caps}
        if "*" not in allowed and not set(caps).issubset(allowed):
            return {"valid": False, "subagent_id": sub_id, "reason": "Privilege escalation"}
    if req.required_capability and req.required_capability not in caps and "*" not in caps:
        return {"valid": False, "subagent_id": sub_id, "reason": "Required capability missing"}

    sig_b64 = str(p.get("signature", ""))
    if not sig_b64:
        return {"valid": False, "subagent_id": sub_id, "reason": "Missing signature"}

    from cryptography.hazmat.primitives.asymmetric import ed25519
    from creduent.crypto import canonicalize
    import base64

    try:
        pub_raw = base64.b64decode(parent_att["public_key"].split(":", 1)[1])
        pub_key = ed25519.Ed25519PublicKey.from_public_bytes(pub_raw)
        unsigned = {k: v for k, v in p.items() if k != "signature"}
        pub_key.verify(base64.b64decode(sig_b64), canonicalize(unsigned).encode("utf-8"))
    except Exception:
        return {"valid": False, "subagent_id": sub_id, "reason": "Invalid signature"}

    return {
        "valid": True,
        "parent_agent_id": parent_id,
        "subagent_id": sub_id,
        "subagent_public_key": sub_pub,
        "capabilities": caps,
        "expires_at": p.get("expires_at"),
        "reason": "ok",
    }


@router.post("/attest/third-party")
def post_third_party_attestation(req: ThirdPartyAttestationRequest, request: Request):
    check_rate_limit(request)
    if req.evidence_url:
        _validate_https_url(req.evidence_url)
    endorsement = req.model_dump(exclude_none=True)
    endorsement["agent_id"] = normalize_agent_uri(req.agent_id)
    endorsement["attester_id"] = normalize_agent_uri(req.attester_id)
    if not verify_third_party_attestation(endorsement):
        raise HTTPException(
            status_code=400,
            detail="Invalid or expired third-party attestation signature.",
        )
    save_endorsement(endorsement["agent_id"], endorsement)
    record_audit_event(
        "endorsement.create",
        target=endorsement["agent_id"],
        actor=endorsement["attester_id"],
        details={"claim_type": endorsement["claim_type"]},
    )
    return {"status": "endorsed", "endorsement": endorsement}


@router.get("/attest/{agent_id:path}/endorsements")
def get_agent_endorsements(agent_id: str, request: Request):
    check_rate_limit(request)
    normalized = normalize_agent_uri(agent_id)
    items = [e for e in get_endorsements(normalized) if verify_third_party_attestation(e)]
    return {"agent_id": normalized, "endorsements": items}


@router.get("/attest/{agent_id:path}/facts")
def export_agent_facts_endpoint(agent_id: str, request: Request, format: str = "nanda"):
    """Projects an agent attestation into NANDA AgentFacts, OASF, or W3C VC v2.0."""
    check_rate_limit(request)
    fmt = format.strip().lower()
    if fmt in ("vc", "vc_v2", "vc-v2"):
        return export_agent_vc(agent_id, request)
    normalized = normalize_agent_uri(agent_id)
    if is_revoked(normalized):
        raise HTTPException(status_code=410, detail="Agent attestation revoked.")
    att = get_attestation(normalized)
    if not att:
        raise HTTPException(status_code=404, detail=f"Agent '{normalized}' not found.")

    from creduent.did import agent_to_did

    did = agent_to_did(normalized) if "://" in normalized else normalized
    protocol = att.get("protocol") or "https"
    endpoint = att.get("endpoint") or ""
    caps = list(att.get("capabilities") or [])
    if fmt == "nanda":
        out = {
            "schema": "nanda:AgentFacts/v1",
            "agent_id": normalized,
            "did": did,
            "name": normalized.rsplit("/", 1)[-1],
            "trust_level": att.get("level", "verified"),
            "endpoints": [{"protocol": protocol, "url": endpoint}] if endpoint else [],
            "capabilities": caps,
            "verification": {
                "public_key": att.get("public_key", ""),
                "status_list": att.get("status_list"),
            },
        }
        if att.get("expires_at"):
            out["valid_until"] = att["expires_at"]
        return out
    if fmt == "oasf":
        return {
            "schema_version": "0.7.0",
            "agent_id": normalized,
            "did": did,
            "name": normalized.rsplit("/", 1)[-1],
            "skills": [{"name": c} for c in caps],
            "locators": [{"type": protocol, "url": endpoint}] if endpoint else [],
            "extensions": {
                "creduent": {
                    "public_key": att.get("public_key", ""),
                    "trust_level": att.get("level", "verified"),
                    "protocol": protocol,
                    "status_list": att.get("status_list"),
                }
            },
        }
    raise HTTPException(status_code=400, detail="format must be 'nanda', 'oasf', or 'vc_v2'.")


@router.get("/attest/{agent_id:path}/vc")
def export_agent_vc(agent_id: str, request: Request):
    """Exports an agent's attestation as a W3C Verifiable Credential v2.0 (CREDUENT-011)."""
    check_rate_limit(request)
    normalized = normalize_agent_uri(agent_id)
    if is_revoked(normalized):
        raise HTTPException(status_code=410, detail="Agent attestation revoked.")
    att = get_attestation(normalized)
    if not att:
        raise HTTPException(status_code=404, detail=f"Agent '{normalized}' not found.")

    from creduent.did import agent_to_did

    issuer_uri = att.get("issuer") or get_registry_id()
    issuer_did = agent_to_did(issuer_uri) if "://" in issuer_uri else issuer_uri
    subject_did = agent_to_did(normalized) if "://" in normalized else normalized

    subject = {"id": subject_did, "agent_id": normalized}
    for k in ("domain", "level", "public_key", "capabilities", "owner", "endpoint"):
        if att.get(k) is not None:
            subject[k] = att[k]

    vc: dict = {
        "@context": ["https://www.w3.org/ns/credentials/v2"],
        "type": ["VerifiableCredential", "CreduentAgentCredential"],
        "issuer": issuer_did,
        "validFrom": att.get("issued_at"),
        "validUntil": att.get("expires_at"),
        "credentialSubject": subject,
    }
    sl = att.get("status_list")
    if isinstance(sl, dict) and sl.get("id") is not None and sl.get("index") is not None:
        base_ep = os.environ.get(
            "CREDUENT_REGISTRY_ENDPOINT", "https://registry.enterprise.local"
        ).rstrip("/")
        sl_url = sl.get("url") or f"{base_ep}/statuslist/{sl['id']}"
        vc["credentialStatus"] = {
            "id": f"{sl_url}#{sl['index']}",
            "type": "BitstringStatusListEntry",
            "statusPurpose": "revocation",
            "statusListIndex": str(sl["index"]),
            "statusListCredential": sl_url,
        }

    priv = get_registry_private_key()
    if priv:
        sig = priv.sign(canonicalize(vc).encode("utf-8"))
        pv = "u" + base64.urlsafe_b64encode(sig).rstrip(b"=").decode("ascii")
        vc["proof"] = {
            "type": "DataIntegrityProof",
            "cryptosuite": "eddsa-jcs-2022",
            "verificationMethod": f"{issuer_did}#key-1",
            "proofPurpose": "assertionMethod",
            "created": datetime.now(timezone.utc)
            .isoformat(timespec="seconds")
            .replace("+00:00", "Z"),
            "proofValue": pv,
        }
    return vc


@router.get("/attest/{agent_id:path}")
def get_attest(agent_id: str, request: Request, response: Response):
    check_rate_limit(request)
    normalized = normalize_agent_uri(agent_id)
    if is_revoked(normalized):
        raise HTTPException(status_code=410, detail="Agent attestation revoked.")
    att = get_attestation(normalized)
    if not att:
        raise HTTPException(status_code=404, detail=f"Agent '{normalized}' not found.")
    response.headers["Cache-Control"] = "public, max-age=60"
    return att


def _normalize_visibility(raw: str | None) -> str:
    vis = (raw or "public").strip().lower()
    if vis not in ("public", "fleet"):
        raise HTTPException(
            status_code=400, detail="visibility must be 'public' or 'fleet'."
        )
    return vis


def _is_fleet_authorized(request: Request) -> bool:
    try:
        verify_admin_authorization(request)
        return True
    except HTTPException:
        pass

    caller_id = request.headers.get("X-Creduent-Agent")
    pop_sig = request.headers.get("X-Creduent-PoP")
    pop_ts = request.headers.get("X-Creduent-PoP-Timestamp")
    if not caller_id or not pop_sig or not pop_ts:
        return False

    try:
        norm_caller = normalize_agent_uri(caller_id)
    except Exception:
        return False
    if is_revoked(norm_caller):
        return False
    caller_att = get_attestation(norm_caller)
    if not caller_att or not caller_att.get("public_key"):
        return False

    try:
        from creduent import verify_pop_header

        return bool(
            verify_pop_header(
                pop_signature=pop_sig.strip(),
                timestamp=pop_ts.strip(),
                delegate_public_key=caller_att["public_key"],
                http_method="GET",
                uri_path=request.url.path,
                token_id=norm_caller,
            )
        )
    except Exception:
        return False


def _is_agent_active(agent: dict, now_utc: datetime) -> bool:
    agent_id = agent.get("agent_id", "")
    if is_revoked(agent_id):
        return False
    if agent.get("status") in ("revoked", "expired", "degraded") or agent.get("level") in (
        "revoked",
        "expired",
        "degraded",
    ):
        return False
    expires_at_str = agent.get("expires_at")
    if expires_at_str:
        try:
            exp_dt = datetime.fromisoformat(expires_at_str.replace("Z", "+00:00"))
            if exp_dt <= now_utc:
                return False
        except Exception:
            return False
    return True


def _project_least_disclosure(
    agent: dict, matched_cap: str | None, registry_id: str
) -> dict:
    from creduent.did import agent_to_did

    agent_id = agent.get("agent_id", "")
    did = agent_to_did(agent_id) if "://" in agent_id else agent_id
    entry: dict = {
        "agent_id": agent_id,
        "did": did,
        "trust_level": agent.get("level", "verified"),
        "public_key": agent.get("public_key"),
        "visibility": agent.get("visibility", "public"),
        "registry_id": registry_id,
    }
    if matched_cap is not None:
        entry["matched_capability"] = matched_cap
    if agent.get("protocol"):
        entry["protocol"] = agent["protocol"]
    if agent.get("endpoint"):
        entry["endpoint"] = agent["endpoint"]

    sl = agent.get("status_list")
    if isinstance(sl, dict) and sl.get("id") is not None and sl.get("index") is not None:
        base_ep = os.environ.get(
            "CREDUENT_REGISTRY_ENDPOINT", "https://registry.enterprise.local"
        ).rstrip("/")
        sl_url = sl.get("url") or f"{base_ep}/statuslist/{sl['id']}"
        entry["status_list"] = {
            "id": f"{sl_url}#{sl['index']}",
            "statusListIndex": str(sl["index"]),
            "statusListCredential": sl_url,
        }
    return entry


@router.get("/agents")
def get_agents(
    request: Request,
    capability: str | None = None,
    protocol: str | None = None,
    trust_level: str | None = None,
    disclosure: str | None = None,
    limit: int = 50,
):
    check_rate_limit(request)
    mode = (disclosure or ("minimal" if capability else "full")).strip().lower()
    if mode not in ("minimal", "full"):
        raise HTTPException(
            status_code=400, detail="disclosure must be 'minimal' or 'full'."
        )
    clamped_limit = max(1, min(limit, 100))
    fleet_allowed = _is_fleet_authorized(request)
    all_agents = list_agents()

    if mode == "full" and not capability and not protocol and not trust_level:
        return [
            a
            for a in all_agents
            if a.get("visibility", "public") == "public" or fleet_allowed
        ][:clamped_limit]

    now_utc = datetime.now(timezone.utc)
    cap_q = capability.strip().lower() if capability else None
    proto_q = protocol.strip().lower() if protocol else None
    trust_q = trust_level.strip().lower() if trust_level else None
    registry_id = get_registry_id()

    results = []
    for agent in all_agents:
        if not _is_agent_active(agent, now_utc):
            continue
        vis = (agent.get("visibility") or "public").lower()
        if vis == "fleet" and not fleet_allowed:
            continue
        if proto_q and (agent.get("protocol") or "").lower() != proto_q:
            continue
        if trust_q and (agent.get("level") or "").lower() != trust_q:
            continue

        matched_cap: str | None = None
        if cap_q:
            caps = agent.get("capabilities") or []
            matched_cap = next(
                (c for c in caps if isinstance(c, str) and c.lower() == cap_q), None
            )
            if matched_cap is None:
                continue

        if mode == "minimal":
            results.append(_project_least_disclosure(agent, matched_cap, registry_id))
        else:
            results.append(agent)

        if len(results) >= clamped_limit:
            break

    if mode == "minimal":
        return {
            "agents": results,
            "count": len(results),
            "disclosure": "minimal",
            "federated_nodes": [],
        }
    return results


@router.post("/renew")
def renew_attestation(req: RenewRequest, request: Request):
    check_rate_limit(request)
    agent_id = normalize_agent_uri(req.agent_id)
    att = get_attestation(agent_id)
    if not att or is_revoked(agent_id):
        raise HTTPException(status_code=404, detail="Active attestation not found.")

    pub_str = att.get("public_key", "")
    if not pub_str.startswith("ed25519:"):
        raise HTTPException(status_code=400, detail="Stored attestation has invalid key.")
    try:
        pub_key = ed25519.Ed25519PublicKey.from_public_bytes(
            base64.b64decode(pub_str.split(":", 1)[1])
        )
        msg = canonicalize(
            {"agent_id": agent_id, "new_expires_at": req.new_expires_at}
        ).encode("utf-8")
        pub_key.verify(base64.b64decode(req.signature), msg)
    except Exception:
        raise HTTPException(status_code=403, detail="Invalid renewal signature.")

    new_exp = datetime.fromisoformat(req.new_expires_at.replace("Z", "+00:00"))
    max_exp = datetime.now(timezone.utc) + timedelta(days=30)
    if new_exp > max_exp:
        raise HTTPException(status_code=400, detail="Renewal exceeds 30-day maximum.")

    updated = sign_attestation(att, level=att.get("level", "verified"))
    updated["expires_at"] = new_exp.isoformat(timespec="seconds").replace("+00:00", "Z")
    save_attestation(agent_id, updated)
    record_audit_event("agent.renew", target=agent_id, actor=agent_id)
    return {"status": "renewed", "attestation": updated}


@router.delete("/revoke/{agent_id:path}")
def revoke(agent_id: str, request: Request):
    normalized = normalize_agent_uri(agent_id)
    verify_admin_authorization(request, payload_for_sig=f"DELETE:/revoke/{normalized}")
    revoke_agent(normalized)
    record_audit_event("agent.revoke", target=normalized, actor="admin")
    return {"status": "revoked", "agent_id": normalized}


@router.post("/recovery/override")
def recovery_override(req: RecoveryOverrideRequest, request: Request):
    check_rate_limit(request)
    agent_id = normalize_agent_uri(req.agent_id)
    if not req.new_public_key.startswith("ed25519:"):
        raise HTTPException(status_code=400, detail="new_public_key must start with ed25519:")
    dns_ok, dns_err = verify_dns_txt(req.domain, agent_id)
    if not dns_ok:
        raise HTTPException(status_code=403, detail=dns_err)

    existing = get_attestation(agent_id) or {
        "agent_id": agent_id,
        "domain": req.domain,
    }
    existing["public_key"] = req.new_public_key
    att = sign_attestation(existing, level=existing.get("level", "verified"))
    save_attestation(agent_id, att)
    record_audit_event("agent.recovery", target=agent_id, actor=req.domain)
    return {"status": "recovered", "attestation": att}


@router.post("/webhook/register")
def register_webhook(req: WebhookRegisterRequest, request: Request):
    check_rate_limit(request)
    agent_id = normalize_agent_uri(req.agent_id)
    clean_url = _validate_https_url(req.webhook_url)
    att = get_attestation(agent_id)
    if not att:
        raise HTTPException(status_code=404, detail="Agent not found.")
    pub_str = att.get("public_key", "")
    try:
        pub_key = ed25519.Ed25519PublicKey.from_public_bytes(
            base64.b64decode(pub_str.split(":", 1)[1])
        )
        msg = canonicalize({"agent_id": agent_id, "webhook_url": clean_url}).encode("utf-8")
        pub_key.verify(base64.b64decode(req.signature), msg)
    except Exception:
        raise HTTPException(status_code=403, detail="Invalid webhook signature.")
    secret = save_webhook(agent_id, clean_url)
    return {"status": "registered", "webhook_url": clean_url, "secret": secret}


@router.get("/webhook/{agent_id:path}")
def query_webhook(agent_id: str, request: Request):
    check_rate_limit(request)
    normalized = normalize_agent_uri(agent_id)
    url = get_webhook(normalized)
    if not url:
        raise HTTPException(status_code=404, detail="Webhook not registered.")
    return {"agent_id": normalized, "webhook_url": url}


@router.get("/challenge/{agent_id:path}")
def issue_challenge(agent_id: str, request: Request):
    check_rate_limit(request)
    normalized = normalize_agent_uri(agent_id)
    nonce = secrets.token_hex(16)
    challenge = secrets.token_urlsafe(24)
    exp = (datetime.now(timezone.utc) + timedelta(minutes=5)).isoformat(
        timespec="seconds"
    ).replace("+00:00", "Z")
    obj = {"agent_id": normalized, "nonce": nonce, "challenge": challenge, "expires_at": exp}
    save_challenge(normalized, nonce, obj)
    return obj


@router.post("/verify-challenge")
def verify_challenge(req: VerifyChallengeRequest, request: Request):
    check_rate_limit(request)
    agent_id = normalize_agent_uri(req.agent_id)
    att = get_attestation(agent_id)
    ch = get_challenge(agent_id, req.nonce)
    if not att or not ch:
        raise HTTPException(status_code=404, detail="Agent or challenge not found.")
    pub_str = att.get("public_key", "")
    try:
        pub_key = ed25519.Ed25519PublicKey.from_public_bytes(
            base64.b64decode(pub_str.split(":", 1)[1])
        )
        digest = hashlib.sha256((ch["challenge"] + req.nonce).encode("utf-8")).digest()
        pub_key.verify(base64.b64decode(req.signature), digest)
    except Exception:
        raise HTTPException(status_code=403, detail="Invalid challenge signature.")
    delete_challenge(agent_id, req.nonce)
    return {
        "agent_id": agent_id,
        "verified": True,
        "level": att.get("level", "verified"),
        "issuer": get_registry_id(),
    }


@router.get("/audit-log/verify")
def verify_soc2_audit_log(request: Request):
    verify_admin_authorization(request)
    return verify_audit_log_chain()


@router.get("/statuslist/{list_id}")
def get_status_list(list_id: str, request: Request, response: Response):
    """Serves a CREDUENT-010 signed compressed bitvector revocation list."""
    check_rate_limit(request)
    if not list_id.replace("-", "").replace("_", "").isalnum():
        raise HTTPException(status_code=400, detail="Invalid status list id.")
    indices = get_revoked_status_indices(list_id)
    sl = sign_status_list(list_id, indices)
    response.headers["Cache-Control"] = "public, max-age=60, s-maxage=300"
    return sl


@router.get("/.well-known/creduent-oauth.json")
def get_well_known_oauth_cimd():
    """Publishes CREDUENT-016 OAuth Client ID Metadata Document (CIMD)."""
    from registry.oauth import build_registry_cimd
    from registry.signer import get_registry_public_key

    pubkey = get_registry_public_key()
    if not pubkey:
        raise HTTPException(status_code=500, detail="Registry public key not configured")
    endpoint = os.environ.get("CREDUENT_REGISTRY_ENDPOINT", "https://creduent.idevsec.com")
    return build_registry_cimd(endpoint=endpoint, public_key=pubkey)


@router.post("/oauth/token")
async def oauth_token_exchange(request: Request):
    """CREDUENT-016 RFC 8693 OAuth 2.0 Token Exchange endpoint."""
    import base64 as _b64
    import json as _json
    from creduent.delegation import verify_delegation_chain
    from registry.oauth import (
        OAUTH_ACCESS_TOKEN_TYPE,
        RFC8693_GRANT_TYPE,
        issue_eddsa_jwt,
    )
    from registry.signer import get_registry_private_key

    content_type = (request.headers.get("content-type") or "").lower()
    if "application/json" in content_type:
        body = await request.json()
    else:
        form = await request.form()
        body = dict(form)

    if body.get("grant_type") != RFC8693_GRANT_TYPE:
        raise HTTPException(status_code=400, detail="unsupported_grant_type")

    subject_token = body.get("subject_token")
    if not subject_token or not isinstance(subject_token, str):
        raise HTTPException(status_code=400, detail="invalid_request: missing subject_token")

    raw_tok = subject_token.strip()
    try:
        if not raw_tok.startswith("{") and not raw_tok.startswith("["):
            raw_tok = _b64.b64decode(raw_tok).decode("utf-8")
        parsed = _json.loads(raw_tok)
        cdt_chain = parsed if isinstance(parsed, list) else [parsed]
    except Exception:
        raise HTTPException(status_code=400, detail="invalid_request: malformed subject_token")

    trusted_keys: dict = {}
    root_delegator = cdt_chain[0].get("delegator") if cdt_chain else None
    if root_delegator:
        if is_revoked(root_delegator):
            raise HTTPException(status_code=403, detail="invalid_grant: root delegator is revoked")
        record = get_attestation(root_delegator)
        if record and record.get("public_key") and record.get("level") in ("verified", "trusted"):
            trusted_keys[root_delegator] = record["public_key"]

    del_res = verify_delegation_chain(cdt_chain=cdt_chain, trusted_public_keys=trusted_keys)
    if not del_res.valid:
        raise HTTPException(
            status_code=403,
            detail=f"invalid_grant: {del_res.error or del_res.error_code or 'delegation invalid'}",
        )

    priv = get_registry_private_key()
    if not priv:
        raise HTTPException(status_code=500, detail="Registry private key not configured")

    reserved_admin_scopes = {"creduent:admin", "registry:admin", "admin"}
    allowed_caps = [
        c for c in (del_res.allowed_capabilities or []) if c not in reserved_admin_scopes
    ]
    req_scope = body.get("scope")
    if req_scope:
        requested = [s for s in str(req_scope).split() if s and s not in reserved_admin_scopes]
        granted_scopes = [s for s in requested if not allowed_caps or s in allowed_caps]
    else:
        granted_scopes = allowed_caps

    actor_chain = [tok.get("delegator") for tok in cdt_chain if tok.get("delegator")]
    if del_res.leaf_delegate:
        actor_chain.append(del_res.leaf_delegate)

    endpoint = os.environ.get("CREDUENT_REGISTRY_ENDPOINT", "https://creduent.idevsec.com").rstrip("/")
    audience = str(body.get("audience") or body.get("resource") or endpoint)
    subject = str(del_res.leaf_delegate or del_res.root_delegator or "creduent://unknown/agent")

    access_token = issue_eddsa_jwt(
        issuer=endpoint,
        subject=subject,
        audience=audience,
        scopes=granted_scopes,
        private_key=priv,
        kid="creduent://creduent/registry",
        actor_chain=actor_chain,
        ttl_seconds=300,
    )
    return {
        "access_token": access_token,
        "issued_token_type": OAUTH_ACCESS_TOKEN_TYPE,
        "token_type": "Bearer",
        "expires_in": 300,
        "scope": " ".join(granted_scopes),
    }


app.include_router(router)
app.include_router(router, prefix="/registry")
