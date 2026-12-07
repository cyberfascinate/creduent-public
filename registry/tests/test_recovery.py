import base64

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from fastapi.testclient import TestClient

from registry.main import app

client = TestClient(app)


def test_recovery_override_via_dns_txt(monkeypatch):
    priv = ed25519.Ed25519PrivateKey.generate()
    pub_raw = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    )
    new_pub = "ed25519:" + base64.b64encode(pub_raw).decode("utf-8")

    monkeypatch.setattr(
        "registry.main.verify_dns_txt", lambda domain, agent_id: (True, "")
    )
    res = client.post(
        "/recovery/override",
        json={
            "agent_id": "creduent://acme.com/bot",
            "domain": "acme.com",
            "new_public_key": new_pub,
        },
    )
    assert res.status_code == 200
    assert res.json()["status"] == "recovered"
    assert res.json()["attestation"]["public_key"] == new_pub

