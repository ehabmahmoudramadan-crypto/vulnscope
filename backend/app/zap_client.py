"""Thin client for a ZAP instance running next to the API in docker compose.

VulnScope does not pretend to reimplement ZAP. When ZAP_URL is set, the backend
drives a spider and passive scan of the in-scope demo target and normalises the
alerts into the same finding shape the browser engine uses.
"""
from __future__ import annotations

import os
from typing import Any

import httpx

from .scope import assert_in_scope


def zap_url() -> str | None:
    value = os.environ.get("ZAP_URL")
    return value.rstrip("/") if value else None


def _severity_to_score(risk: str) -> float:
    return {"High": 7.5, "Medium": 5.3, "Low": 3.1, "Informational": 0.0}.get(risk, 3.1)


async def scan(target: str) -> dict[str, Any]:
    assert_in_scope(target)
    base = zap_url()
    if not base:
        return {
            "ran": False,
            "reason": "ZAP_URL is not configured. Start the compose stack to include the dynamic scan.",
            "alerts": [],
        }

    async with httpx.AsyncClient(timeout=120.0) as client:
        await client.get(f"{base}/JSON/spider/action/scan/", params={"url": target, "maxChildren": "20"})
        response = await client.get(f"{base}/JSON/alert/view/alerts/", params={"baseurl": target})
        alerts = response.json()

    normalised = []
    for alert in alerts.get("alerts", []):
        normalised.append(
            {
                "ruleId": f"ZAP-{alert.get('pluginId', 'unknown')}",
                "title": alert.get("alert", "ZAP alert"),
                "severity": (alert.get("risk") or "Low").lower(),
                "score": _severity_to_score(alert.get("risk", "Low")),
                "evidence": (alert.get("evidence") or "")[:400],
                "location": alert.get("url", target),
                "remediation": alert.get("solution", ""),
                "source": "zap",
            }
        )
    return {"ran": True, "engine": "zap", "alerts": normalised}
