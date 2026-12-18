import base64
import json
import os
import sys

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from fastapi.testclient import TestClient

BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, BASE_DIR)

if not os.environ.get("CREDUENT_REGISTRY_KEY"):
    _priv = ed25519.Ed25519PrivateKey.generate()
    os.environ["CREDUENT_REGISTRY_KEY"] = _priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")

from creduent import generate_keys
from creduent.delegation import sign_delegation
from registry.main import app
from registry.oauth import RFC8693_GRANT_TYPE, issue_eddsa_jwt, verify_eddsa_jwt
from registry.signer import get_registry_private_key, get_registry_public_key
from registry.store import save_attestation

client = TestClient(app)


def test_enterprise_node_oauth_bridge_and_oidc_admin():
    cimd_res = client.get("/.well-known/creduent-oauth.json")
    assert cimd_res.status_code == 200
    assert cimd_res.json()["jwks"]["keys"][0]["crv"] == "Ed25519"

    orch_priv, orch_pub = generate_keys()
    _, sub_pub = generate_keys()
    orch_uri = "creduent://acme.com/orchestrator"
    sub_uri = "creduent://acme.com/subagent"

    save_attestation(
        orch_uri,
        {
            "agent_id": orch_uri,
            "public_key": orch_pub,
            "domain": "acme.com",
            "level": "verified",
        },
    )

    cdt = sign_delegation(
        delegator_private_key=orch_priv,
        delegator_uri=orch_uri,
        delegate_uri=sub_uri,
        delegate_public_key=sub_pub,
        constraints={"allowed_capabilities": ["invoice.read", "audit.log"]},
    )

    tok_res = client.post(
        "/oauth/token",
        data={
            "grant_type": RFC8693_GRANT_TYPE,
            "subject_token": base64.b64encode(json.dumps(cdt).encode("utf-8")).decode("ascii"),
            "audience": "https://api.enterprise.internal",
            "scope": "invoice.read admin.delete",
        },
    )
    assert tok_res.status_code == 200, tok_res.text
    tok_json = tok_res.json()
    assert tok_json["scope"] == "invoice.read"

    ok, claims = verify_eddsa_jwt(
        tok_json["access_token"],
        get_registry_public_key(),
        expected_audience="https://api.enterprise.internal",
    )
    assert ok is True
    assert claims["sub"] == sub_uri
    assert claims["act"]["sub"] == orch_uri

    oidc_priv = ed25519.Ed25519PrivateKey.generate()
    os.environ["CREDUENT_OIDC_ADMIN_PUBKEY"] = oidc_priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")

    admin_jwt = issue_eddsa_jwt(
        issuer="https://idp.enterprise.internal",
        subject="mailto:admin@idevsec.com",
        audience="https://creduent.idevsec.com",
        scopes=["creduent:admin"],
        private_key=oidc_priv,
    )
    assert (
        client.get("/audit-log/verify", headers={"Authorization": f"Bearer {admin_jwt}"}).status_code
        == 200
    )

    non_admin_jwt = issue_eddsa_jwt(
        issuer="https://idp.enterprise.internal",
        subject="mailto:user@acme.com",
        audience="https://creduent.idevsec.com",
        scopes=["invoice.read"],
        private_key=oidc_priv,
    )
    assert (
        client.get("/audit-log/verify", headers={"Authorization": f"Bearer {non_admin_jwt}"}).status_code
        == 403
    )

