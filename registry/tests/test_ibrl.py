from fastapi.testclient import TestClient

from registry.main import app

client = TestClient(app)


def test_ibrl_ip_rate_limiting(monkeypatch):
    monkeypatch.setenv("CREDUENT_IBRL_IP_RPM", "3")
    for _ in range(3):
        r = client.get("/agents")
        assert r.status_code == 200
    blocked = client.get("/agents")
    assert blocked.status_code == 429

