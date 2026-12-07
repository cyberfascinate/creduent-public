import base64
import json
import os
from datetime import datetime, timedelta, timezone

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from fastapi.testclient import TestClient

from creduent.crypto import canonicalize
from registry.audit_log import record_audit_event, verify_audit_log_chain
from registry.main import app

client = TestClient(app)


def test_node_well_known_and_health(monkeypatch):
    monkeypatch.setenv("CREDUENT_REGISTRY_ID", "creduent://acme/registry")
    monkeypatch.setenv("CREDUENT_REGISTRY_NAMESPACES", "acme.com,acme")
    monkeypatch.setenv(
        "CREDUENT_ROOT_ATTESTATION",
        json.dumps(
            {
                "version": "1.0",
                "registry_id": "creduent://acme/registry",
                "issuer": "creduent://creduent/registry",
                "role": "node",
                "public_key": "ed25519:dummy",
                "expires_at": "2027-12-07T00:00:00Z",
                "signature": "dummy",
            }
        ),
    )

    h = client.get("/health")
    assert h.status_code == 200
    assert h.json()["role"] == "node"

    meta_res = client.get("/.well-known/creduent-registry.json")
    assert meta_res.status_code == 200
    meta = meta_res.json()
    assert meta["role"] == "node"
    assert meta["registry_id"] == "creduent://acme/registry"
    assert meta["namespaces"] == ["acme.com", "acme"]
    assert meta["root_attestation"]["issuer"] == "creduent://creduent/registry"


def test_soc2_audit_chain_and_tamper_detection(tmp_path):
    log_file = str(tmp_path / "audit_tamper.jsonl")
    e1 = record_audit_event("agent.attest", "creduent://acme.com/a", log_path=log_file)
    e2 = record_audit_event("agent.revoke", "creduent://acme.com/a", log_path=log_file)
    assert e1 is not None and e2 is not None
    assert e2["prev_hash"] == e1["entry_hash"]
    assert verify_audit_log_chain(log_path=log_file)["valid"] is True

    with open(log_file, "r", encoding="utf-8") as f:
        lines = f.readlines()
    tampered = json.loads(lines[0])
    tampered["target"] = "creduent://evil/a"
    lines[0] = json.dumps(tampered) + "\n"
    with open(log_file, "w", encoding="utf-8") as f:
        f.writelines(lines)

    res = verify_audit_log_chain(log_path=log_file)
    assert res["valid"] is False
    assert res["broken_at"] == 1


def test_third_party_endorsement_and_audit_endpoint():
    priv = ed25519.Ed25519PrivateKey.generate()
    pub_raw = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    )
    pub_str = "ed25519:" + base64.b64encode(pub_raw).decode("utf-8")
    future = (datetime.now(timezone.utc) + timedelta(days=30)).isoformat(
        timespec="seconds"
    ).replace("+00:00", "Z")

    end = {
        "version": "1.0",
        "agent_id": "creduent://acme.com/worker",
        "attester_id": "creduent://auditor.sec/verifier",
        "attester_public_key": pub_str,
        "claim_type": "security_audit",
        "claims": {"owasp_aisvs": "pass"},
        "evidence_url": "https://auditor.sec/reports/acme.json",
        "expires_at": future,
    }
    end["signature"] = base64.b64encode(
        priv.sign(canonicalize(end).encode("utf-8"))
    ).decode("utf-8")

    post_res = client.post("/attest/third-party", json=end)
    assert post_res.status_code == 200

    list_res = client.get("/attest/creduent://acme.com/worker/endorsements")
    assert list_res.status_code == 200
    assert len(list_res.json()["endorsements"]) == 1

    unauth = client.get("/audit-log/verify")
    assert unauth.status_code == 403

    headers = {"CREDUENT-ADMIN-KEY": os.environ["CREDUENT_ADMIN_KEY"]}
    ok = client.get("/audit-log/verify", headers=headers)
    assert ok.status_code == 200
    assert ok.json()["valid"] is True
    assert ok.json()["entries"] >= 1

