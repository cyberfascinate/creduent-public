import base64
import os
import sys

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

REGISTRY_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if REGISTRY_ROOT not in sys.path:
    sys.path.insert(0, REGISTRY_ROOT)

os.environ["TESTING"] = "True"
os.environ.setdefault("CREDUENT_ADMIN_KEY", "test-node-admin-secret")
if not os.environ.get("CREDUENT_REGISTRY_KEY"):
    _priv = ed25519.Ed25519PrivateKey.generate()
    os.environ["CREDUENT_REGISTRY_KEY"] = _priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")
    _pub_raw = _priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    )
    os.environ["CREDUENT_REGISTRY_PUBKEY"] = "ed25519:" + base64.b64encode(_pub_raw).decode("utf-8")


@pytest.fixture(autouse=True)
def isolated_node_state(tmp_path, monkeypatch):
    monkeypatch.setenv("CREDUENT_DATA_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("CREDUENT_AUDIT_LOG_PATH", str(tmp_path / "audit.jsonl"))
    import registry.main as main_mod

    main_mod._RATE_BUCKETS.clear()
    yield

