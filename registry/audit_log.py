# Copyright 2026 IDevSec
# Licensed under the Apache License, Version 2.0

"""
SOC 2 tamper-evident append-only audit log (SHA-256 hash-chained JSONL).

Enabled when CREDUENT_AUDIT_LOG_PATH is set (or an explicit log_path is passed).
Each entry commits to `prev_hash` and `entry_hash` over JCS canonical JSON.
"""

import hashlib
import json
import os
from datetime import datetime, timezone
from typing import Any, Dict, Optional

from creduent.crypto import canonicalize

GENESIS_HASH = "0" * 64


def get_audit_log_path(explicit_path: Optional[str] = None) -> Optional[str]:
    if explicit_path:
        return explicit_path
    val = os.environ.get("CREDUENT_AUDIT_LOG_PATH", "").strip()
    return val or None


def _compute_entry_hash(entry_without_hash: Dict[str, Any]) -> str:
    canonical = canonicalize(entry_without_hash).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def _read_last_hash(path: str) -> str:
    if not os.path.exists(path):
        return GENESIS_HASH
    last_line = ""
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            stripped = line.strip()
            if stripped:
                last_line = stripped
    if not last_line:
        return GENESIS_HASH
    try:
        parsed = json.loads(last_line)
        return str(parsed.get("entry_hash") or GENESIS_HASH)
    except Exception:
        return GENESIS_HASH


def record_audit_event(
    action: str,
    target: str,
    status: str = "success",
    actor: Optional[str] = None,
    details: Optional[Dict[str, Any]] = None,
    log_path: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    """Appends a hash-chained SOC 2 audit entry if CREDUENT_AUDIT_LOG_PATH is configured."""
    path = get_audit_log_path(log_path)
    if not path:
        return None

    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)

    prev_hash = _read_last_hash(path)
    entry: Dict[str, Any] = {
        "ts": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "action": action,
        "actor": actor or "system",
        "target": target,
        "status": status,
        "details": details or {},
        "prev_hash": prev_hash,
    }
    entry["entry_hash"] = _compute_entry_hash(entry)

    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry, separators=(",", ":"), ensure_ascii=False) + "\n")

    return entry


def verify_audit_log_chain(log_path: Optional[str] = None) -> Dict[str, Any]:
    """Verifies the SHA-256 hash chain across all lines in the audit log."""
    path = get_audit_log_path(log_path)
    if not path:
        return {
            "valid": True,
            "entries": 0,
            "broken_at": None,
            "reason": "Audit logging not configured (CREDUENT_AUDIT_LOG_PATH unset)",
        }
    if not os.path.exists(path):
        return {
            "valid": True,
            "entries": 0,
            "broken_at": None,
            "reason": "Audit log file not yet created",
        }

    expected_prev = GENESIS_HASH
    count = 0
    with open(path, "r", encoding="utf-8") as f:
        for idx, raw_line in enumerate(f, start=1):
            line = raw_line.strip()
            if not line:
                continue
            count += 1
            try:
                entry = json.loads(line)
            except Exception:
                return {
                    "valid": False,
                    "entries": count,
                    "broken_at": idx,
                    "reason": f"Malformed JSON at line {idx}",
                }
            if entry.get("prev_hash") != expected_prev:
                return {
                    "valid": False,
                    "entries": count,
                    "broken_at": idx,
                    "reason": f"prev_hash mismatch at line {idx}",
                }
            recorded_hash = entry.get("entry_hash")
            body = {k: v for k, v in entry.items() if k != "entry_hash"}
            if recorded_hash != _compute_entry_hash(body):
                return {
                    "valid": False,
                    "entries": count,
                    "broken_at": idx,
                    "reason": f"entry_hash tamper detected at line {idx}",
                }
            expected_prev = str(recorded_hash)

    return {
        "valid": True,
        "entries": count,
        "broken_at": None,
        "reason": "ok",
    }

