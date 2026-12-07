import base64
import gzip
import os

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from fastapi.testclient import TestClient

from creduent.crypto import canonicalize
from registry.main import app

client = TestClient(app)


def _check_bit_and_sig(sl: dict, idx: int, pub_str: str) -> bool:
    pub_bytes = base64.b64decode(pub_str.split(":", 1)[1])
    pub_key = ed25519.Ed25519PublicKey.from_public_bytes(pub_bytes)
    body = {k: v for k, v in sl.items() if k != "signature"}
    pub_key.verify(base64.b64decode(sl["signature"]), canonicalize(body).encode("utf-8"))
    enc = sl["encoded_list"]
    raw = gzip.decompress(base64.urlsafe_b64decode(enc + "=" * ((4 - len(enc) % 4) % 4)))
    return (raw[idx >> 3] & (0x80 >> (idx & 7))) != 0


def test_statuslist_o1_revocation_flow():
    priv = ed25519.Ed25519PrivateKey.generate()
    pub_raw = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    )
    pub_str = "ed25519:" + base64.b64encode(pub_raw).decode("utf-8")
    headers = {"CREDUENT-ADMIN-KEY": os.environ["CREDUENT_ADMIN_KEY"]}

    att_res = client.post(
        "/attest",
        json={
            "agent_id": "creduent://acme.com/slbot",
            "domain": "acme.com",
            "public_key": pub_str,
        },
        headers=headers,
    )
    assert att_res.status_code == 200
    idx = att_res.json()["attestation"]["status_list"]["index"]

    reg_pub = client.get("/public-key").json()["public_key"]
    sl1 = client.get("/statuslist/default").json()
    assert sl1["encoding"] == "gzip+base64url"
    assert _check_bit_and_sig(sl1, idx, reg_pub) is False

    rev_res = client.delete("/revoke/creduent://acme.com/slbot", headers=headers)
    assert rev_res.status_code == 200
    sl2 = client.get("/statuslist/default").json()
    assert _check_bit_and_sig(sl2, idx, reg_pub) is True
