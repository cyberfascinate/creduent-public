# Copyright 2026 IDevSec
# Licensed under the Apache License, Version 2.0

import os
import re
import sys

import dns.resolver

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from creduent.utils import safe_requests_get
from creduent.verify import verify


def verify_dns_txt(domain: str, agent_id: str) -> tuple[bool, str]:
    """Checks if _creduent.{domain} contains agent_id in its TXT records."""
    txt_record_name = f"_creduent.{domain}"
    try:
        answers = dns.resolver.resolve(txt_record_name, "TXT")
        for rdata in answers:
            txt_content = "".join([s.decode("utf-8") for s in rdata.strings])
            if re.search(rf"(?:^|[\s;=]){re.escape(agent_id)}(?:$|[\s;])", txt_content):
                return True, ""
        return (
            False,
            f"DNS TXT record at {txt_record_name} found, but does not contain agent_id '{agent_id}'.",
        )
    except dns.resolver.NXDOMAIN:
        return False, f"DNS TXT record not found at {txt_record_name} (NXDOMAIN)."
    except dns.resolver.NoAnswer:
        return False, f"No TXT records found at {txt_record_name}."
    except Exception as e:
        return False, f"DNS TXT resolution failed: {str(e)}"


def verify_endpoint_health(endpoint_url: str) -> tuple[bool, str]:
    """Performs SSRF-safe GET request to verify endpoint connectivity."""
    try:
        safe_requests_get(endpoint_url, timeout=5)
        return True, ""
    except Exception as e:
        err_msg = getattr(e, "detail", str(e))
        return False, f"Endpoint healthcheck failed: {err_msg}"


def verify_agent_registration(
    agent_id: str, domain: str, agent_json_url: str
) -> tuple[bool, str, dict]:
    """Verifies creduent.json/agent.json signature, DNS TXT binding, and endpoint."""
    try:
        headers = {
            "User-Agent": "Creduent-Enterprise-Node/2.7 (+https://creduent.idevsec.com)",
            "Accept": "application/json",
        }
        response = safe_requests_get(agent_json_url, timeout=5, headers=headers)
        if response.status_code != 200:
            return False, f"Failed to fetch agent manifest: HTTP {response.status_code}", {}
        doc = response.json()
    except Exception as e:
        err_msg = getattr(e, "detail", str(e))
        return False, f"Failed to fetch agent manifest from {agent_json_url}: {err_msg}", {}

    doc_agent_id = doc.get("agent_id") or doc.get("identity", {}).get("agent_id")
    if doc_agent_id != agent_id:
        return (
            False,
            f"agent_id mismatch: manifest has '{doc_agent_id}', expected '{agent_id}'.",
            {},
        )

    verify_res = verify(doc)
    if not verify_res.valid:
        reason = getattr(verify_res, "reason", None) or getattr(verify_res, "error", "invalid signature")
        return False, f"Cryptographic verification failed: {reason}", {}

    dns_ok, dns_err = verify_dns_txt(domain, agent_id)
    if not dns_ok:
        return False, dns_err, {}

    endpoint = doc.get("endpoint") or doc.get("identity", {}).get("endpoint")
    if endpoint:
        ep_ok, ep_err = verify_endpoint_health(endpoint)
        if not ep_ok:
            return False, ep_err, {}

    return True, "ok", doc
