import base64
from datetime import datetime, timedelta, timezone

from creduent.crypto import canonicalize
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from fastapi.testclient import TestClient

from registry.main import app


def _gen_keypair():
    priv = ed25519.Ed25519PrivateKey.generate()
    pub_raw = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    )
    return priv, "ed25519:" + base64.b64encode(pub_raw).decode("utf-8")


def _sign_pointer(parent_priv, parent_id, sub_pub, caps):
    now = datetime.now(timezone.utc)
    payload = {
        "version": "1.0",
        "type": "EphemeralSubagentPointer",
        "parent_agent_id": parent_id,
        "subagent_id": f"{parent_id}#ephemeral:sub1",
        "subagent_public_key": sub_pub,
        "capabilities": caps,
        "issued_at": now.isoformat(timespec="seconds").replace("+00:00", "Z"),
        "expires_at": (now + timedelta(minutes=10))
        .isoformat(timespec="seconds")
        .replace("+00:00", "Z"),
        "ttl_seconds": 600,
        "nonce": "sub1",
    }
    sig = parent_priv.sign(canonicalize(payload).encode("utf-8"))
    payload["signature"] = base64.b64encode(sig).decode("utf-8")
    return payload


def test_stateless_ephemeral_pointer_verify_and_cascade_revocation():
    client = TestClient(app)
    headers = {"CREDUENT-ADMIN-KEY": "test-node-admin-secret"}
    parent_priv, parent_pub = _gen_keypair()
    _, sub_pub = _gen_keypair()

    parent_id = "creduent://acme.com/orchestrator"
    r = client.post(
        "/attest",
        headers=headers,
        json={
            "agent_id": parent_id,
            "domain": "acme.com",
            "public_key": parent_pub,
            "capabilities": ["invoice.read", "audit.log"],
        },
    )
    assert r.status_code == 200

    ptr = _sign_pointer(parent_priv, parent_id, sub_pub, ["invoice.read"])
    ok = client.post(
        "/ephemeral/verify",
        json={"pointer": ptr, "required_capability": "invoice.read"},
    )
    assert ok.status_code == 200
    assert ok.json()["valid"] is True

    # Escalation rejected
    esc_ptr = _sign_pointer(parent_priv, parent_id, sub_pub, ["admin.root"])
    esc = client.post("/ephemeral/verify", json={"pointer": esc_ptr})
    assert esc.status_code == 200
    assert esc.json()["valid"] is False

    # Revoking parent cascades to ephemeral pointer immediately
    rev = client.delete(f"/revoke/{parent_id}", headers=headers)
    assert rev.status_code == 200
    after_rev = client.post("/ephemeral/verify", json={"pointer": ptr})
    assert after_rev.status_code == 200
    assert after_rev.json()["valid"] is False
