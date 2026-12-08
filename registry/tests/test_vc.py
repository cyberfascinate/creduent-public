import base64
import os

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from fastapi.testclient import TestClient

from creduent.crypto import canonicalize
from registry.main import app

client = TestClient(app)


def test_export_agent_vc_endpoint():
    priv = ed25519.Ed25519PrivateKey.generate()
    pub_raw = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    )
    pub_str = "ed25519:" + base64.b64encode(pub_raw).decode("utf-8")
    headers = {"CREDUENT-ADMIN-KEY": os.environ["CREDUENT_ADMIN_KEY"]}

    att_res = client.post(
        "/attest",
        json={
            "agent_id": "creduent://acme.com/vcbot",
            "domain": "acme.com",
            "public_key": pub_str,
            "capabilities": ["search"],
        },
        headers=headers,
    )
    assert att_res.status_code == 200

    vc_res = client.get("/attest/creduent://acme.com/vcbot/vc")
    assert vc_res.status_code == 200
    vc = vc_res.json()
    assert vc["@context"] == ["https://www.w3.org/ns/credentials/v2"]
    assert "CreduentAgentCredential" in vc["type"]
    assert vc["credentialSubject"]["id"].startswith("did:creduent:")
    assert vc["credentialStatus"]["type"] == "BitstringStatusListEntry"
    assert vc["proof"]["cryptosuite"] == "eddsa-jcs-2022"

    reg_pub = client.get("/public-key").json()["public_key"]
    reg_pub_key = ed25519.Ed25519PublicKey.from_public_bytes(
        base64.b64decode(reg_pub.split(":", 1)[1])
    )
    pv = vc["proof"]["proofValue"][1:]
    sig = base64.urlsafe_b64decode(pv + "=" * ((4 - len(pv) % 4) % 4))
    body = {k: v for k, v in vc.items() if k != "proof"}
    reg_pub_key.verify(sig, canonicalize(body).encode("utf-8"))

    nanda = client.get("/attest/creduent://acme.com/vcbot/facts?format=nanda")
    assert nanda.status_code == 200
    assert nanda.json()["schema"] == "nanda:AgentFacts/v1"
    oasf = client.get("/attest/creduent://acme.com/vcbot/facts?format=oasf")
    assert oasf.status_code == 200
    assert oasf.json()["schema_version"] == "0.7.0"

