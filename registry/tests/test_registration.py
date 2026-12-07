import base64
import os

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from fastapi.testclient import TestClient

from creduent.crypto import canonicalize
from registry.main import app

client = TestClient(app)


def _gen_kp():
    priv = ed25519.Ed25519PrivateKey.generate()
    pub_raw = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    )
    return priv, "ed25519:" + base64.b64encode(pub_raw).decode("utf-8")


def test_direct_attest_resolve_verify_and_ssrf_block():
    priv, pub = _gen_kp()
    headers = {"CREDUENT-ADMIN-KEY": os.environ["CREDUENT_ADMIN_KEY"]}

    # SSRF endpoint rejected
    bad = client.post(
        "/attest",
        json={
            "agent_id": "creduent://acme.com/bot",
            "domain": "acme.com",
            "public_key": pub,
            "endpoint": "https://127.0.0.1/mcp",
        },
        headers=headers,
    )
    assert bad.status_code == 400

    # Valid direct attest
    ok = client.post(
        "/attest",
        json={
            "agent_id": "creduent://acme.com/bot",
            "domain": "acme.com",
            "public_key": pub,
            "capabilities": ["search"],
            "endpoint": "https://acme.com/mcp",
        },
        headers=headers,
    )
    assert ok.status_code == 200
    assert ok.json()["status"] == "attested"

    # Resolve
    get_res = client.get("/attest/creduent://acme.com/bot")
    assert get_res.status_code == 200
    assert get_res.json()["public_key"] == pub

    # Verify document endpoint
    doc = {
        "version": "1.0",
        "agent_id": "creduent://acme.com/bot",
        "owner": "https://acme.com",
        "public_key": pub,
        "endpoint": "https://acme.com/mcp",
        "capabilities": ["search"],
    }
    doc["signature"] = base64.b64encode(
        priv.sign(canonicalize(doc).encode("utf-8"))
    ).decode("utf-8")
    v = client.post(
        "/verify", json={"document": doc, "expected_agent_id": "creduent://acme.com/bot"}
    )
    assert v.status_code == 200
    assert v.json()["valid"] is True

