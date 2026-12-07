import base64

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from fastapi.testclient import TestClient

from registry.main import app

client = TestClient(app)


def _gen_kp():
    priv = ed25519.Ed25519PrivateKey.generate()
    pub_raw = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    )
    return priv, "ed25519:" + base64.b64encode(pub_raw).decode("utf-8")


def test_multisig_admin_quorum_revoke(monkeypatch):
    p1, pub1 = _gen_kp()
    p2, pub2 = _gen_kp()
    _, pub3 = _gen_kp()

    monkeypatch.delenv("CREDUENT_ADMIN_KEY", raising=False)
    monkeypatch.setenv("CREDUENT_ADMIN_MULTISIG_KEYS", f"{pub1},{pub2},{pub3}")
    monkeypatch.setenv("CREDUENT_ADMIN_QUORUM", "2")

    msg = b"DELETE:/revoke/creduent://acme.com/bot"
    s1 = base64.b64encode(p1.sign(msg)).decode("utf-8")
    s2 = base64.b64encode(p2.sign(msg)).decode("utf-8")

    # 1-of-2 fails
    fail = client.delete(
        "/revoke/creduent://acme.com/bot",
        headers={"CREDUENT-ADMIN-KEYS": pub1, "CREDUENT-ADMIN-SIGNATURES": s1},
    )
    assert fail.status_code == 403

    # 2-of-2 succeeds
    ok = client.delete(
        "/revoke/creduent://acme.com/bot",
        headers={
            "CREDUENT-ADMIN-KEYS": f"{pub1},{pub2}",
            "CREDUENT-ADMIN-SIGNATURES": f"{s1},{s2}",
        },
    )
    assert ok.status_code == 200
    assert ok.json()["status"] == "revoked"

