from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Cookie, HTTPException, Query

from app.core.config import settings
from app.services import store as dynamo_store

router = APIRouter(prefix="/drifts", tags=["drifts"])


def _store(dw_session: str | None):
    """Return the appropriate store for the current mode."""
    if settings.DEMO_MODE:
        from app.services.sqlite_store import SQLiteStore

        return SQLiteStore(
            db_path=settings.DEMO_DB_PATH,
            session_id=dw_session or "_anonymous",
        )
    return None


@router.get("/events")
def list_events(
    scan_id: str | None = None,
    limit: int = Query(default=100, ge=1, le=1000),
    dw_session: str | None = Cookie(default=None),
) -> list[dict[str, Any]]:
    s = _store(dw_session)
    if s:
        return s.list_events(scan_id=scan_id, limit=limit)
    return dynamo_store.list_drift_events(scan_id=scan_id, limit=limit)


@router.get("/scans/{scan_id}")
def get_scan_summary(
    scan_id: str,
    dw_session: str | None = Cookie(default=None),
) -> dict[str, Any]:
    s = _store(dw_session)
    summary = s.get_summary(scan_id) if s else dynamo_store.get_scan_summary(scan_id)
    if summary is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    return summary


@router.get("/scans")
def list_scans(
    limit: int = Query(default=20, le=100),
    dw_session: str | None = Cookie(default=None),
) -> list[dict[str, Any]]:
    s = _store(dw_session)
    if s:
        return s.list_summaries(limit=limit)
    return dynamo_store.list_scan_summaries(limit=limit)
