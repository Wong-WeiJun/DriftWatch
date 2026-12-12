from __future__ import annotations

import time
import uuid
from collections import defaultdict, deque
from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, Cookie, HTTPException, Response
from pydantic import BaseModel

from app.core.config import settings
from app.services.drift_engine import compute_drift
from app.services.policy_engine import evaluate_severity
from app.services.sqlite_store import SQLiteStore
from models.drift import DriftEvent, ScanResult

router = APIRouter(prefix="/demo", tags=["demo"])

# ---------------------------------------------------------------------------
# Rate limiters (in-process, reset on container restart)
# ---------------------------------------------------------------------------

_per_visitor: dict[str, deque] = defaultdict(deque)
_global_hourly: deque = deque()

_PER_VISITOR_LIMIT = 10
_GLOBAL_LIMIT = 200


def _rate_check(session_id: str) -> None:
    now = time.monotonic()

    visitor = _per_visitor[session_id]
    while visitor and now - visitor[0] > 60:
        visitor.popleft()
    if len(visitor) >= _PER_VISITOR_LIMIT:
        raise HTTPException(
            status_code=429, detail="Too many requests. Try again in a minute."
        )
    visitor.append(now)

    while _global_hourly and now - _global_hourly[0] > 3600:
        _global_hourly.popleft()
    if len(_global_hourly) >= _GLOBAL_LIMIT:
        raise HTTPException(status_code=429, detail="Demo is busy. Try again later.")
    _global_hourly.append(now)


# ---------------------------------------------------------------------------
# Scenario fixtures
# ---------------------------------------------------------------------------

_SCENARIOS: dict[str, dict[str, Any]] = {
    "ssh_open": {
        "resource_type": "security_group",
        "resource_id": "sg-demo-001",
        "event_name": "AuthorizeSecurityGroupIngress",
        "actor": "arn:aws:iam::123456789012:user/alice",
        "source_ip": "1.2.3.4",
        "tf_entry": {
            "id": "sg-demo-001",
            "ingress_rule_count": "1",
            "egress_rule_count": "1",
            "name": "web-sg",
            "description": "Web security group",
            "vpc_id": "vpc-demo-001",
        },
        "live_entry": {
            "id": "sg-demo-001",
            "ingress_rule_count": "3",
            "egress_rule_count": "1",
            "name": "web-sg",
            "description": "Web security group",
            "vpc_id": "vpc-demo-001",
        },
    },
    "s3_public": {
        "resource_type": "s3",
        "resource_id": "demo-assets-bucket",
        "event_name": "DeleteBucketPublicAccessBlock",
        "actor": "arn:aws:iam::123456789012:user/bob",
        "source_ip": "5.6.7.8",
        "tf_entry": {
            "id": "demo-assets-bucket",
            "bucket": "demo-assets-bucket",
            "versioning": "Enabled",
            "block_public_acls": "True",
            "block_public_policy": "True",
        },
        "live_entry": {
            "id": "demo-assets-bucket",
            "bucket": "demo-assets-bucket",
            "versioning": "Enabled",
            "block_public_acls": "False",
            "block_public_policy": "True",
        },
    },
    "tag_change": {
        "resource_type": "security_group",
        "resource_id": "sg-demo-002",
        "event_name": "CreateTags",
        "actor": "arn:aws:iam::123456789012:user/charlie",
        "source_ip": "9.10.11.12",
        "tf_entry": {
            "id": "sg-demo-002",
            "ingress_rule_count": "2",
            "egress_rule_count": "1",
            "name": "app-sg",
            "description": "App security group",
            "vpc_id": "vpc-demo-001",
            "tags": {"Environment": "production", "Owner": "platform-team"},
        },
        "live_entry": {
            "id": "sg-demo-002",
            "ingress_rule_count": "2",
            "egress_rule_count": "1",
            "name": "app-sg",
            "description": "App security group",
            "vpc_id": "vpc-demo-001",
            "tags": {"Environment": "staging", "Owner": "platform-team"},
        },
    },
    "ci_deploy": {
        "resource_type": "security_group",
        "resource_id": "sg-demo-003",
        "event_name": "AuthorizeSecurityGroupIngress",
        "actor": "arn:aws:iam::123456789012:role/github-actions-deploy",
        "source_ip": "13.236.0.0",
        "tf_entry": {},
        "live_entry": {},
    },
}

_DEFAULT_SCENARIOS = ["ssh_open", "s3_public", "tag_change"]


# ---------------------------------------------------------------------------
# Scenario runner
# ---------------------------------------------------------------------------


def _run_scenario(scenario_name: str, session_id: str) -> dict[str, Any]:
    spec = _SCENARIOS[scenario_name]
    event_id = f"demo-{scenario_name}-{uuid.uuid4().hex[:8]}"

    if scenario_name == "ci_deploy":
        return {
            "skipped": True,
            "reason": (
                "Change was made by the CI deploy role and was automatically suppressed."
            ),
            "actor": spec["actor"],
            "event_name": spec["event_name"],
            "resource_id": spec["resource_id"],
        }

    tf_entry = spec["tf_entry"]
    live_entry = spec["live_entry"]
    tf_fields = {
        k: v for k, v in tf_entry.items() if not k.startswith("_") and k != "id"
    }
    live_fields = {k: live_entry[k] for k in tf_fields if k in live_entry}

    diffs = compute_drift(tf_fields, live_fields)
    detected_at = datetime.now(UTC)

    drift_events = [
        DriftEvent(
            scan_id=event_id,
            resource_id=spec["resource_id"],
            resource_type=spec["resource_type"],
            attribute=attr,
            expected="" if delta["tf_value"] is None else str(delta["tf_value"]),
            actual="" if delta["live_value"] is None else str(delta["live_value"]),
            severity=evaluate_severity(
                {
                    "resource_type": spec["resource_type"],
                    "attribute": attr,
                    "expected": ""
                    if delta["tf_value"] is None
                    else str(delta["tf_value"]),
                    "actual": ""
                    if delta["live_value"] is None
                    else str(delta["live_value"]),
                }
            ),
            detected_at=detected_at,
            actor=spec["actor"],
            source_ip=spec["source_ip"],
            event_name=spec["event_name"],
        )
        for attr, delta in diffs.items()
    ]

    result = ScanResult(
        scan_id=event_id,
        resource_scanned=1,
        drifts_found=len(drift_events),
        status="completed",
        drift_events=drift_events,
    )

    store = SQLiteStore(db_path=settings.DEMO_DB_PATH, session_id=session_id)
    SQLiteStore.cleanup_expired(settings.DEMO_DB_PATH)
    store.save(result)

    return {
        "skipped": False,
        "scan_id": event_id,
        "scenario": scenario_name,
        "drifts_found": len(drift_events),
        "drift_events": [e.model_dump() for e in drift_events],
    }


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------


class SimulateRequest(BaseModel):
    scenario: str | None = None


@router.post("/simulate")
def simulate(
    body: SimulateRequest,
    response: Response,
    dw_session: str | None = Cookie(default=None),
) -> dict[str, Any]:
    session_id = dw_session or str(uuid.uuid4())
    _rate_check(session_id)

    store = SQLiteStore(db_path=settings.DEMO_DB_PATH, session_id=session_id)
    if len(store.list_events(limit=51)) >= 50:
        raise HTTPException(
            status_code=429,
            detail="Session finding limit reached. Use /demo/reset to continue.",
        )

    import random

    scenario_name = body.scenario
    if scenario_name is None:
        scenario_name = random.choice(_DEFAULT_SCENARIOS)
    elif scenario_name not in _SCENARIOS:
        raise HTTPException(
            status_code=400,
            detail=f"Unknown scenario. Valid choices: {list(_SCENARIOS)}",
        )

    result = _run_scenario(scenario_name, session_id)
    response.set_cookie(
        "dw_session", session_id, max_age=1800, httponly=True, samesite="lax"
    )
    return result


@router.post("/reset")
def reset(
    response: Response,
    dw_session: str | None = Cookie(default=None),
) -> dict[str, Any]:
    if dw_session:
        SQLiteStore(db_path=settings.DEMO_DB_PATH, session_id=dw_session).clear()
    new_session = str(uuid.uuid4())
    response.set_cookie(
        "dw_session", new_session, max_age=1800, httponly=True, samesite="lax"
    )
    return {"status": "reset", "session_id": new_session}


@router.get("/status")
def status() -> dict[str, Any]:
    return {"demo_mode": settings.DEMO_MODE, "scenarios": list(_SCENARIOS)}
