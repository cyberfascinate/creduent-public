import base64

from creduent import sign_pop_header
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


def test_least_disclosure_capability_discovery_and_fleet_gating():
    client = TestClient(app)
    headers = {"CREDUENT-ADMIN-KEY": "test-node-admin-secret"}

    _, pub_pub = _gen_keypair()
    fleet_priv, fleet_pub = _gen_keypair()

    r1 = client.post(
        "/attest",
        headers=headers,
        json={
            "agent_id": "creduent://acme.com/billing-public",
            "domain": "acme.com",
            "public_key": pub_pub,
            "capabilities": ["invoice.read", "secret.admin"],
            "owner": "mailto:private-ops@acme.com",
            "endpoint": "https://agents.acme.com/billing",
            "visibility": "public",
            "protocol": "mcp",
        },
    )
    assert r1.status_code == 200

    r2 = client.post(
        "/attest",
        headers=headers,
        json={
            "agent_id": "creduent://acme.com/billing-fleet",
            "domain": "acme.com",
            "public_key": fleet_pub,
            "capabilities": ["invoice.read", "payroll.write"],
            "owner": "mailto:internal-hr@acme.com",
            "endpoint": "https://internal.acme.com/billing",
            "visibility": "fleet",
            "protocol": "mcp",
        },
    )
    assert r2.status_code == 200

    # Unauthenticated query: least-disclosure projection, hides fleet agent, hides owner & unrelated caps
    res_anon = client.get("/agents?capability=invoice.read")
    assert res_anon.status_code == 200
    body = res_anon.json()
    assert body["disclosure"] == "minimal"
    assert body["count"] == 1
    entry = body["agents"][0]
    assert entry["agent_id"] == "creduent://acme.com/billing-public"
    assert entry["matched_capability"] == "invoice.read"
    assert entry["protocol"] == "mcp"
    assert "owner" not in entry
    assert "capabilities" not in entry

    # Authenticated PoP query: reveals fleet agent too
    pop_sig, pop_ts = sign_pop_header(
        fleet_priv, "GET", "/agents", "creduent://acme.com/billing-fleet"
    )
    res_fleet = client.get(
        "/agents?capability=invoice.read",
        headers={
            "X-Creduent-Agent": "creduent://acme.com/billing-fleet",
            "X-Creduent-PoP": pop_sig,
            "X-Creduent-PoP-Timestamp": pop_ts,
        },
    )
    assert res_fleet.status_code == 200
    fleet_body = res_fleet.json()
    assert fleet_body["count"] == 2
    ids = {a["agent_id"] for a in fleet_body["agents"]}
    assert ids == {
        "creduent://acme.com/billing-public",
        "creduent://acme.com/billing-fleet",
    }
