# Copyright 2026 IDevSec
# Licensed under the Apache License, Version 2.0

import base64
import os
import sys
from datetime import datetime, timedelta, timezone

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from creduent.crypto import canonicalize
from registry.env_loader import load_local_env

load_local_env()


def get_registry_id() -> str:
    """Returns the canonical Node registry URI configured via CREDUENT_REGISTRY_ID."""
    val = os.environ.get("CREDUENT_REGISTRY_ID", "").strip()
    return val or "creduent://enterprise-node/registry"


def get_registry_private_key():
    """Loads Ed25519 Node private key from CREDUENT_REGISTRY_KEY or local fallback."""
    pkey_env = os.environ.get("CREDUENT_REGISTRY_KEY")
    if pkey_env:
        try:
            pkey_env = pkey_env.strip()
            if "-----BEGIN PRIVATE KEY-----" in pkey_env:
                return serialization.load_pem_private_key(
                    pkey_env.encode("utf-8"), password=None
                )
            pkey_bytes = base64.b64decode(pkey_env)
            try:
                return serialization.load_pem_private_key(pkey_bytes, password=None)
            except Exception:
                try:
                    return serialization.load_der_private_key(pkey_bytes, password=None)
                except Exception:
                    return ed25519.Ed25519PrivateKey.from_private_bytes(pkey_bytes)
        except Exception as e:
            print(f"[-] Error loading registry private key from env: {e}", file=sys.stderr)

    key_file = os.environ.get("CREDUENT_REGISTRY_KEY_FILE", "registry_private_key.pem")
    if os.path.exists(key_file):
        try:
            with open(key_file, "rb") as f:
                return serialization.load_pem_private_key(f.read(), password=None)
        except Exception as e:
            print(f"[-] Error loading registry private key from file: {e}", file=sys.stderr)

    return None


def get_registry_public_key():
    """Loads Ed25519 Node public key from env, private key derivation, or local file."""
    pubkey_env = os.environ.get("CREDUENT_REGISTRY_PUBKEY") or os.environ.get(
        "CREDUENT_REGISTRY_PUBLIC_KEY"
    )
    if pubkey_env:
        try:
            pubkey_env = pubkey_env.strip()
            if "-----BEGIN PUBLIC KEY-----" in pubkey_env:
                return serialization.load_pem_public_key(pubkey_env.encode("utf-8"))
            if pubkey_env.startswith("ed25519:"):
                pubkey_env = pubkey_env.split(":", 1)[1]
            pubkey_bytes = base64.b64decode(pubkey_env)
            try:
                return ed25519.Ed25519PublicKey.from_public_bytes(pubkey_bytes)
            except Exception:
                try:
                    return serialization.load_pem_public_key(pubkey_bytes)
                except Exception:
                    return serialization.load_der_public_key(pubkey_bytes)
        except Exception as e:
            print(f"[-] Error loading registry public key from env: {e}", file=sys.stderr)

    private_key = get_registry_private_key()
    if private_key:
        return private_key.public_key()

    pub_file = os.environ.get("CREDUENT_REGISTRY_PUBKEY_FILE", "registry_public_key.pem")
    if os.path.exists(pub_file):
        try:
            with open(pub_file, "rb") as f:
                return serialization.load_pem_public_key(f.read())
        except Exception as e:
            print(f"[-] Error loading registry public key from file: {e}", file=sys.stderr)

    return None


def sign_attestation(agent_data: dict, level: str = "unverified") -> dict:
    """Constructs and signs a Node registry attestation for the verified agent."""
    private_key = get_registry_private_key()
    if not private_key:
        raise ValueError(
            "CREDUENT_REGISTRY_KEY environment variable is not set or invalid."
        )

    issued_at_dt = datetime.now(timezone.utc)
    expires_at_dt = issued_at_dt + timedelta(days=30)

    attestation_obj = {
        "agent_id": agent_data["agent_id"],
        "issuer": get_registry_id(),
        "level": level,
        "issued_at": issued_at_dt.isoformat(timespec="seconds").replace("+00:00", "Z"),
        "expires_at": expires_at_dt.isoformat(timespec="seconds").replace("+00:00", "Z"),
        "public_key": agent_data["public_key"],
        "domain": agent_data["domain"],
    }

    for key in ["capabilities", "owner", "endpoint", "visibility", "protocol"]:
        if key in agent_data and agent_data[key] is not None:
            attestation_obj[key] = agent_data[key]

    canonical_bytes = canonicalize(attestation_obj).encode("utf-8")
    signature_bytes = private_key.sign(canonical_bytes)
    attestation_obj["signature"] = base64.b64encode(signature_bytes).decode("utf-8")
    return attestation_obj


def verify_attestation(attestation_obj: dict) -> bool:
    """Verifies that an attestation signature is valid and signed by this Node key."""
    public_key = get_registry_public_key()
    if not public_key:
        raise ValueError("Registry public key not configured, cannot verify attestation.")

    signature_b64 = attestation_obj.get("signature")
    if not signature_b64:
        return False

    try:
        signature_bytes = base64.b64decode(signature_b64)
        obj_copy = dict(attestation_obj)
        obj_copy.pop("signature", None)
        canonical_bytes = canonicalize(obj_copy).encode("utf-8")
        public_key.verify(signature_bytes, canonical_bytes)
        return True
    except Exception:
        return False


def verify_third_party_attestation(endorsement: dict) -> bool:
    """Verifies a third-party federated endorsement signature and expiry."""
    if not isinstance(endorsement, dict):
        return False
    pub_str = endorsement.get("attester_public_key", "")
    sig_b64 = endorsement.get("signature", "")
    exp_str = endorsement.get("expires_at", "")
    if (
        not isinstance(pub_str, str)
        or not pub_str.startswith("ed25519:")
        or not isinstance(sig_b64, str)
        or not sig_b64
        or not isinstance(exp_str, str)
        or not exp_str
    ):
        return False
    if sig_b64.startswith("ed25519:"):
        sig_b64 = sig_b64.split(":", 1)[1]
    try:
        exp_dt = datetime.fromisoformat(exp_str.replace("Z", "+00:00"))
        if exp_dt.tzinfo is None:
            exp_dt = exp_dt.replace(tzinfo=timezone.utc)
        if exp_dt <= datetime.now(timezone.utc):
            return False
        pub_bytes = base64.b64decode(pub_str.split(":", 1)[1])
        pub_key = ed25519.Ed25519PublicKey.from_public_bytes(pub_bytes)
        obj_copy = dict(endorsement)
        obj_copy.pop("signature", None)
        canonical_bytes = canonicalize(obj_copy).encode("utf-8")
        pub_key.verify(base64.b64decode(sig_b64), canonical_bytes)
        return True
    except Exception:
        return False


def sign_status_list(
    list_id: str,
    revoked_indices: list[int],
    min_bytes: int = 16384,
    ttl_hours: int = 24,
) -> dict:
    """Constructs and signs a CREDUENT-010 compressed bitvector StatusList."""
    import gzip

    private_key = get_registry_private_key()
    if not private_key:
        raise ValueError("CREDUENT_REGISTRY_KEY is not configured.")

    max_idx = max(revoked_indices) if revoked_indices else 0
    byte_len = max(min_bytes, (max_idx >> 3) + 1)
    buf = bytearray(byte_len)
    for idx in revoked_indices:
        if idx >= 0:
            buf[idx >> 3] |= 0x80 >> (idx & 7)

    compressed = gzip.compress(bytes(buf), mtime=0)
    encoded_list = base64.urlsafe_b64encode(compressed).rstrip(b"=").decode("ascii")

    now = datetime.now(timezone.utc)
    expires = now + timedelta(hours=ttl_hours)
    status_list = {
        "version": "1.0",
        "id": list_id,
        "issuer": get_registry_id(),
        "purpose": "revocation",
        "encoding": "gzip+base64url",
        "bit_size": byte_len * 8,
        "issued_at": now.isoformat(timespec="seconds").replace("+00:00", "Z"),
        "expires_at": expires.isoformat(timespec="seconds").replace("+00:00", "Z"),
        "encoded_list": encoded_list,
    }
    sig_bytes = private_key.sign(canonicalize(status_list).encode("utf-8"))
    status_list["signature"] = base64.b64encode(sig_bytes).decode("utf-8")
    return status_list
