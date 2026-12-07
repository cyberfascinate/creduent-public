import base64
import os
from datetime import datetime, timedelta, timezone

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from fastapi.testclient import TestClient

from creduent.crypto import canonicalize
from registry.main import app

client = TestClient(app)


def test_renew_attestation_and_30_day_cap():
    priv = ed25519.Ed25519PrivateKey.generate()
    pub_raw = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    )
    pub = "ed25519:" + base64.b64encode(pub_raw).decode("utf-8")
    headers = {"CREDUENT-ADMIN-KEY": os.environ["CREDUENT_ADMIN_KEY"]}

    client.post(
        "/attest",
        json={"agent_id": "creduent://acme.com/renewer", "domain": "acme.com", "public_key": pub},
        headers=headers,
    )

    valid_exp = (datetime.now(timezone.utc) + timedelta(days=15)).isoformat(
        timespec="seconds"
    ).replace("+00:00", "Z")
    sig = base64.b64encode(
        priv.sign(
            canonicalize(
                {"agent_id": "creduent://acme.com/renewer", "new_expires_at": valid_exp}
            ).encode("utf-8")
        )
    ).decode("utf-8")
    ok = client.post(
        "/renew",
        json={
            "agent_id": "creduent://acme.com/renewer",
            "new_expires_at": valid_exp,
            "signature": sig,
        },
    )
    assert ok.status_code == 200
    assert ok.json()["status"] == "renewed"

    too_far = (datetime.now(timezone.utc) + timedelta(days=60)).isoformat(
        timespec="seconds"
    ).replace("+00:00", "Z")
    sig_far = base64.b64encode(
        priv.sign(
            canonicalize(
                {"agent_id": "creduent://acme.com/renewer", "new_expires_at": too_far}
            ).encode("utf-8")
        )
    ).decode("utf-8")
    capped = client.post(
        "/renew",
        json={
            "agent_id": "creduent://acme.com/renewer",
            "new_expires_at": too_far,
            "signature": sig_far,
        },
    )
    assert capped.status_code == 400

