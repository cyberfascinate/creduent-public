# Copyright 2026 IDevSec
# Licensed under the Apache License, Version 2.0

"""Background health-sync worker for self-hosted Enterprise Node registries."""

from datetime import datetime, timezone

from registry.store import list_agents, save_attestation
from registry.verifier import verify_endpoint_health


def health_sync_all_agents() -> dict:
    """Checks registered agent endpoints and updates health metadata."""
    agents = list_agents()
    checked = 0
    healthy = 0
    degraded = 0
    now = datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")

    for agent in agents:
        agent_id = agent.get("agent_id")
        endpoint = agent.get("endpoint")
        if not agent_id or not endpoint:
            continue
        checked += 1
        ok, _ = verify_endpoint_health(endpoint)
        agent["last_health_check"] = now
        if ok:
            agent["status"] = "healthy"
            healthy += 1
        else:
            agent["status"] = "degraded"
            degraded += 1
        save_attestation(agent_id, agent)

    return {"checked": checked, "healthy": healthy, "degraded": degraded}
