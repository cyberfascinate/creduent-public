"""
CREDUENT-016 Server Helpers for Creduent Registry:
- RFC 8693 OAuth 2.0 Token Exchange (EdDSA JWT with nested `act` delegation claims)
- CIMD (`/.well-known/creduent-oauth.json`) metadata projection
- OIDC / EdDSA Bearer JWT admin validation
"""

import base64
import json
import os
import time
import uuid
from typing import Any, Dict, List, Optional, Tuple

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

RFC8693_GRANT_TYPE = "urn:ietf:params:oauth:grant-type:token-exchange"
CREDUENT_CDT_TOKEN_TYPE = "urn:creduent:params:oauth:token-type:cdt"
OAUTH_ACCESS_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:access_token"


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + padding)


def load_ed25519_public_key(pub_str: str) -> ed25519.Ed25519PublicKey:
    s = pub_str.strip()
    if "BEGIN PUBLIC KEY" in s:
        loaded = serialization.load_pem_public_key(s.encode("utf-8"))
        if not isinstance(loaded, ed25519.Ed25519PublicKey):
            raise ValueError("Expected Ed25519 public key")
        return loaded
    if s.startswith("ed25519:"):
        s = s.split(":", 1)[1]
    raw = base64.b64decode(s)
    return ed25519.Ed25519PublicKey.from_public_bytes(raw)


def build_actor_claim(actor_chain: List[str]) -> Optional[Dict[str, Any]]:
    cleaned = [a for a in actor_chain if a]
    if not cleaned:
        return None
    node: Dict[str, Any] = {"sub": cleaned[-1]}
    for actor in reversed(cleaned[:-1]):
        node = {"sub": actor, "act": node}
    return node


def issue_eddsa_jwt(
    issuer: str,
    subject: str,
    audience: str,
    scopes: List[str],
    private_key: ed25519.Ed25519PrivateKey,
    kid: Optional[str] = None,
    actor_chain: Optional[List[str]] = None,
    ttl_seconds: int = 300,
) -> str:
    now = int(time.time())
    header: Dict[str, Any] = {"alg": "EdDSA", "typ": "JWT"}
    if kid:
        header["kid"] = kid
    claims: Dict[str, Any] = {
        "iss": issuer,
        "sub": subject,
        "aud": audience,
        "scope": " ".join(scopes),
        "iat": now,
        "exp": now + max(1, int(ttl_seconds)),
        "jti": f"urn:uuid:{uuid.uuid4()}",
    }
    if actor_chain:
        act = build_actor_claim(actor_chain)
        if act:
            claims["act"] = act

    header_b64 = _b64url_encode(json.dumps(header, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    claims_b64 = _b64url_encode(json.dumps(claims, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    signing_input = f"{header_b64}.{claims_b64}".encode("ascii")
    sig_b64 = _b64url_encode(private_key.sign(signing_input))
    return f"{header_b64}.{claims_b64}.{sig_b64}"


def verify_eddsa_jwt(
    token: str,
    public_key: ed25519.Ed25519PublicKey,
    expected_audience: Optional[str] = None,
) -> Tuple[bool, Optional[Dict[str, Any]]]:
    parts = token.split(".")
    if len(parts) != 3:
        return False, None
    try:
        header = json.loads(_b64url_decode(parts[0]).decode("utf-8"))
        claims = json.loads(_b64url_decode(parts[1]).decode("utf-8"))
        sig_bytes = _b64url_decode(parts[2])
        if header.get("alg") != "EdDSA":
            return False, None
        public_key.verify(sig_bytes, f"{parts[0]}.{parts[1]}".encode("ascii"))
    except Exception:
        return False, None

    now = int(time.time())
    exp = claims.get("exp")
    if not isinstance(exp, int) or now > exp:
        return False, None
    if expected_audience is not None:
        aud = claims.get("aud")
        if aud != expected_audience and not (isinstance(aud, list) and expected_audience in aud):
            return False, None
    return True, claims


def build_registry_cimd(endpoint: str, public_key: ed25519.Ed25519PublicKey) -> Dict[str, Any]:
    raw_pub = public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    base = endpoint.rstrip("/")
    return {
        "client_id": f"{base}/.well-known/creduent-oauth.json",
        "client_name": os.environ.get("CREDUENT_REGISTRY_NAME", "Creduent Root Registry"),
        "client_uri": base,
        "creduent_uri": "creduent://creduent/registry",
        "token_endpoint": f"{base}/oauth/token",
        "grant_types": ["authorization_code", RFC8693_GRANT_TYPE],
        "response_types": ["code"],
        "token_endpoint_auth_method": "private_key_jwt",
        "scope": "attestation discovery statuslist federation",
        "jwks": {
            "keys": [
                {
                    "kty": "OKP",
                    "crv": "Ed25519",
                    "use": "sig",
                    "alg": "EdDSA",
                    "kid": "creduent://creduent/registry",
                    "x": _b64url_encode(raw_pub),
                }
            ]
        },
    }
