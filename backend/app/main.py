from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from . import tls_probe, zap_client
from .db import Scan, init_db, session
from .scope import OutOfScope, allowlist, assert_in_scope, target_url

app = FastAPI(
    title="VulnScope API",
    version="1.0.0",
    description=(
        "Server-side half of VulnScope. It exists for the checks a browser cannot do: a real TLS "
        "handshake, and a ZAP baseline scan. Every endpoint refuses a host that is not on the scope "
        "allowlist, so this service cannot be used as a scanner for hire."
    ),
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://localhost:4173"],
    allow_methods=["GET", "POST"],
    allow_headers=["*"],
)


class TlsRequest(BaseModel):
    url: str = Field(default_factory=target_url)


class ScanRequest(BaseModel):
    target: str = Field(default_factory=target_url)


@app.on_event("startup")
def startup() -> None:
    try:
        init_db()
    except Exception as error:  # the API stays useful without a database
        print(f"[vulnscope] database not ready: {error}")


@app.get("/api/health")
def health() -> dict[str, Any]:
    return {
        "status": "ok",
        "time": datetime.now(timezone.utc).isoformat(),
        "target": target_url(),
        "allowlist": sorted(allowlist()),
        "zap": bool(zap_client.zap_url()),
    }


@app.post("/api/tls-probe")
def tls(request: TlsRequest) -> dict[str, Any]:
    try:
        assert_in_scope(request.url)
    except OutOfScope as error:
        raise HTTPException(status_code=403, detail=str(error)) from error
    return tls_probe.probe(request.url)


@app.post("/api/scans")
async def run_scan(request: ScanRequest) -> dict[str, Any]:
    try:
        assert_in_scope(request.target)
    except OutOfScope as error:
        raise HTTPException(status_code=403, detail=str(error)) from error

    started = datetime.now(timezone.utc)
    result = await zap_client.scan(request.target)
    duration_ms = int((datetime.now(timezone.utc) - started).total_seconds() * 1000)
    findings = result.get("alerts", [])
    max_score = max([finding["score"] for finding in findings], default=0.0)

    record_id = None
    try:
        with session() as db:
            record = Scan(
                target=request.target,
                duration_ms=duration_ms,
                finding_count=len(findings),
                max_score=max_score,
                source="api",
                payload=result,
            )
            db.add(record)
            db.flush()
            record_id = record.id
    except Exception as error:
        print(f"[vulnscope] could not persist scan: {error}")

    return {
        "id": record_id,
        "target": request.target,
        "duration_ms": duration_ms,
        "finding_count": len(findings),
        "max_score": max_score,
        **result,
    }


@app.get("/api/scans")
def list_scans(limit: int = 20) -> dict[str, Any]:
    with session() as db:
        rows = db.query(Scan).order_by(Scan.started_at.desc()).limit(min(limit, 100)).all()
    return {
        "count": len(rows),
        "scans": [
            {
                "id": row.id,
                "target": row.target,
                "started_at": row.started_at.isoformat(),
                "duration_ms": row.duration_ms,
                "finding_count": row.finding_count,
                "max_score": row.max_score,
            }
            for row in rows
        ],
    }
