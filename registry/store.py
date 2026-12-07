# Copyright 2026 IDevSec
# Licensed under the Apache License, Version 2.0

import contextlib
import hashlib
import hmac
import json
import os
import sys
import time
from datetime import datetime, timezone
from typing import Optional

from registry.env_loader import load_local_env

load_local_env()

BASE_DIR = os.path.abspath(os.path.dirname(__file__))


def _data_dir() -> str:
    return os.environ.get("CREDUENT_DATA_DIR", "").strip() or os.path.join(BASE_DIR, ".state")


def _db_path(name: str) -> str:
    return os.path.join(_data_dir(), name)


@contextlib.contextmanager
def file_lock(file_path: str):
    lock_path = file_path + ".lock"
    os.makedirs(os.path.dirname(lock_path), exist_ok=True)
    f = open(lock_path, "w", encoding="utf-8")
    try:
        if os.name == "nt":
            import msvcrt

            locked = False
            for _ in range(50):
                try:
                    f.seek(0)
                    msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 1)
                    locked = True
                    break
                except (OSError, IOError):
                    time.sleep(0.1)
            if not locked:
                raise IOError("Could not acquire registry file lock on Windows")
        else:
            import fcntl

            locked = False
            for _ in range(50):
                try:
                    fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    locked = True
                    break
                except (OSError, IOError):
                    time.sleep(0.1)
            if not locked:
                raise IOError("Could not acquire registry file lock on Unix")
        yield f
    finally:
        try:
            if os.name == "nt":
                import msvcrt

                f.seek(0)
                msvcrt.locking(f.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                import fcntl

                fcntl.flock(f, fcntl.LOCK_UN)
        except Exception:
            pass
        f.close()
        try:
            os.remove(lock_path)
        except Exception:
            pass


def is_redis_configured() -> bool:
    if os.environ.get("TESTING") == "True":
        return False
    return bool(
        os.environ.get("UPSTASH_REDIS_REST_URL")
        and os.environ.get("UPSTASH_REDIS_REST_TOKEN")
    )


def get_redis_client():
    from upstash_redis import Redis

    url = os.environ.get("UPSTASH_REDIS_REST_URL")
    token = os.environ.get("UPSTASH_REDIS_REST_TOKEN")
    if not url or not token:
        raise ValueError("Upstash Redis environment variables not set.")
    return Redis(url=url, token=token)


def _read_json_file(path: str, default):
    if not os.path.exists(path):
        return default
    with file_lock(path):
        with open(path, "r", encoding="utf-8") as f:
            try:
                return json.load(f)
            except Exception:
                return default


def _write_json_file(path: str, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    if not os.path.exists(path):
        with open(path, "w", encoding="utf-8") as f:
            f.write(json.dumps(data))
    with file_lock(path):
        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, ensure_ascii=False)


def _agent_id_candidates(agent_id: str) -> list[str]:
    out = [agent_id]
    if agent_id.startswith("creduent://"):
        out.append("agent://" + agent_id[len("creduent://") :])
    elif agent_id.startswith("agent://"):
        out.append("creduent://" + agent_id[len("agent://") :])
    return out


def save_attestation(agent_id: str, attestation_obj: dict):
    if "status_list" not in attestation_obj:
        idx = allocate_status_index(agent_id)
        attestation_obj["status_list"] = {"id": "default", "index": idx}
    val = json.dumps(attestation_obj)
    if is_redis_configured():
        get_redis_client().hset("creduent:attestations", agent_id, val)
        return
    path = _db_path("registry_db.json")
    db = _read_json_file(path, {})
    db[agent_id] = attestation_obj
    _write_json_file(path, db)


def get_attestation(agent_id: str) -> Optional[dict]:
    candidates = _agent_id_candidates(agent_id)
    if is_redis_configured():
        client = get_redis_client()
        for cid in candidates:
            val = client.hget("creduent:attestations", cid)
            if val:
                return val if isinstance(val, dict) else json.loads(val)
        return None
    db = _read_json_file(_db_path("registry_db.json"), {})
    for cid in candidates:
        val = db.get(cid)
        if val:
            return json.loads(val) if isinstance(val, str) else val
    return None


def list_agents() -> list[dict]:
    if is_redis_configured():
        raw = get_redis_client().hgetall("creduent:attestations") or {}
        return [v if isinstance(v, dict) else json.loads(v) for v in raw.values()]
    db = _read_json_file(_db_path("registry_db.json"), {})
    return [json.loads(v) if isinstance(v, str) else v for v in db.values()]


def revoke_agent(agent_id: str):
    candidates = _agent_id_candidates(agent_id)
    idx = get_status_index(agent_id)
    if idx is not None:
        mark_status_revoked(idx)
    if is_redis_configured():
        client = get_redis_client()
        for cid in candidates:
            client.sadd("creduent:revoked", cid)
            raw = client.hget("creduent:attestations", cid)
            if raw:
                att = raw if isinstance(raw, dict) else json.loads(raw)
                att["level"] = "revoked"
                client.hset("creduent:attestations", cid, json.dumps(att))
        return
    rev_path = _db_path("revoked_ids.json")
    revoked = set(_read_json_file(rev_path, []))
    revoked.update(candidates)
    _write_json_file(rev_path, sorted(revoked))

    db_path = _db_path("registry_db.json")
    db = _read_json_file(db_path, {})
    changed = False
    for cid in candidates:
        if cid in db:
            att = json.loads(db[cid]) if isinstance(db[cid], str) else dict(db[cid])
            att["level"] = "revoked"
            db[cid] = att
            changed = True
    if changed:
        _write_json_file(db_path, db)


def is_revoked(agent_id: str) -> bool:
    candidates = _agent_id_candidates(agent_id)
    if is_redis_configured():
        client = get_redis_client()
        return any(bool(client.sismember("creduent:revoked", cid)) for cid in candidates)
    revoked = set(_read_json_file(_db_path("revoked_ids.json"), []))
    return any(cid in revoked for cid in candidates)


def _derive_webhook_secret(agent_id: str) -> str:
    master = os.environ.get("CREDUENT_REGISTRY_KEY", "creduent-node-webhook-seed").encode(
        "utf-8"
    )
    return hmac.new(master, agent_id.encode("utf-8"), hashlib.sha256).hexdigest()


def save_webhook(agent_id: str, webhook_url: str) -> str:
    secret = _derive_webhook_secret(agent_id)
    record = {"webhook_url": webhook_url, "secret": secret}
    if is_redis_configured():
        get_redis_client().hset("creduent:webhooks", agent_id, json.dumps(record))
        return secret
    path = _db_path("webhooks_db.json")
    db = _read_json_file(path, {})
    db[agent_id] = record
    _write_json_file(path, db)
    return secret


def get_webhook(agent_id: str) -> Optional[str]:
    if is_redis_configured():
        raw = get_redis_client().hget("creduent:webhooks", agent_id)
        if not raw:
            return None
        obj = raw if isinstance(raw, dict) else json.loads(raw)
        return obj.get("webhook_url")
    db = _read_json_file(_db_path("webhooks_db.json"), {})
    obj = db.get(agent_id)
    if isinstance(obj, dict):
        return obj.get("webhook_url")
    return obj


def save_challenge(agent_id: str, nonce: str, challenge_obj: dict):
    key = f"{agent_id}:{nonce}"
    if is_redis_configured():
        get_redis_client().hset("creduent:challenges", key, json.dumps(challenge_obj))
        return
    path = _db_path("challenges_db.json")
    db = _read_json_file(path, {})
    db[key] = challenge_obj
    _write_json_file(path, db)


def get_challenge(agent_id: str, nonce: str) -> Optional[dict]:
    key = f"{agent_id}:{nonce}"
    if is_redis_configured():
        raw = get_redis_client().hget("creduent:challenges", key)
        if not raw:
            return None
        return raw if isinstance(raw, dict) else json.loads(raw)
    db = _read_json_file(_db_path("challenges_db.json"), {})
    return db.get(key)


def delete_challenge(agent_id: str, nonce: str):
    key = f"{agent_id}:{nonce}"
    if is_redis_configured():
        get_redis_client().hdel("creduent:challenges", key)
        return
    path = _db_path("challenges_db.json")
    db = _read_json_file(path, {})
    if key in db:
        del db[key]
        _write_json_file(path, db)


def save_endorsement(agent_id: str, endorsement: dict):
    if is_redis_configured():
        client = get_redis_client()
        raw = client.hget("creduent:endorsements", agent_id)
        items = (
            raw
            if isinstance(raw, list)
            else (json.loads(raw) if isinstance(raw, str) and raw else [])
        )
        items = [
            e
            for e in items
            if not (
                e.get("attester_id") == endorsement.get("attester_id")
                and e.get("claim_type") == endorsement.get("claim_type")
            )
        ]
        items.append(endorsement)
        client.hset("creduent:endorsements", agent_id, json.dumps(items))
        return
    path = _db_path("endorsements_db.json")
    db = _read_json_file(path, {})
    items = db.get(agent_id, [])
    items = [
        e
        for e in items
        if not (
            e.get("attester_id") == endorsement.get("attester_id")
            and e.get("claim_type") == endorsement.get("claim_type")
        )
    ]
    items.append(endorsement)
    db[agent_id] = items
    _write_json_file(path, db)


def get_endorsements(agent_id: str) -> list[dict]:
    if is_redis_configured():
        raw = get_redis_client().hget("creduent:endorsements", agent_id)
        if not raw:
            return []
        return raw if isinstance(raw, list) else json.loads(raw)
    db = _read_json_file(_db_path("endorsements_db.json"), {})
    return db.get(agent_id, [])


def allocate_status_index(agent_id: str, list_id: str = "default") -> int:
    """Assigns or returns a stable bitstring index for agent_id (CREDUENT-010)."""
    if is_redis_configured():
        client = get_redis_client()
        existing = client.hget(f"creduent:statuslist:idx:{list_id}", agent_id)
        if existing is not None:
            return int(existing)
        idx = int(client.incr(f"creduent:statuslist:seq:{list_id}")) - 1
        client.hset(f"creduent:statuslist:idx:{list_id}", agent_id, str(idx))
        return idx

    path = _db_path(f"statuslist_{list_id}.json")
    state = _read_json_file(path, {"next_index": 0, "indices": {}, "revoked": []})
    if agent_id in state["indices"]:
        return int(state["indices"][agent_id])
    idx = int(state.get("next_index", 0))
    state["indices"][agent_id] = idx
    state["next_index"] = idx + 1
    _write_json_file(path, state)
    return idx


def get_status_index(agent_id: str, list_id: str = "default") -> Optional[int]:
    if is_redis_configured():
        val = get_redis_client().hget(f"creduent:statuslist:idx:{list_id}", agent_id)
        return int(val) if val is not None else None
    path = _db_path(f"statuslist_{list_id}.json")
    state = _read_json_file(path, {"next_index": 0, "indices": {}, "revoked": []})
    for cid in _agent_id_candidates(agent_id):
        if cid in state["indices"]:
            return int(state["indices"][cid])
    return None


def mark_status_revoked(index: int, list_id: str = "default"):
    if is_redis_configured():
        get_redis_client().sadd(f"creduent:statuslist:rev:{list_id}", str(index))
        return
    path = _db_path(f"statuslist_{list_id}.json")
    state = _read_json_file(path, {"next_index": 0, "indices": {}, "revoked": []})
    rev_set = set(state.get("revoked", []))
    rev_set.add(int(index))
    state["revoked"] = sorted(rev_set)
    _write_json_file(path, state)


def get_revoked_status_indices(list_id: str = "default") -> list[int]:
    if is_redis_configured():
        members = get_redis_client().smembers(f"creduent:statuslist:rev:{list_id}") or []
        return sorted(int(m) for m in members)
    path = _db_path(f"statuslist_{list_id}.json")
    state = _read_json_file(path, {"next_index": 0, "indices": {}, "revoked": []})
    return sorted(int(i) for i in state.get("revoked", []))
