from __future__ import annotations

import logging
import sqlite3
from contextlib import closing
from datetime import UTC, datetime, timedelta
from typing import Any

from app.core.config import settings
from models.drift import ScanResult

logger = logging.getLogger(__name__)


class SQLiteStore:
    """IStore implementation backed by SQLite — used in demo mode.

    Each store instance is scoped to a single visitor session via session_id.
    Multiple instances may share the same db_path (one file, many sessions).
    """

    def __init__(self, db_path: str, session_id: str) -> None:
        self._db_path = db_path
        self._session_id = session_id
        self._init_db()

    # ------------------------------------------------------------------
    # Schema
    # ------------------------------------------------------------------

    def _init_db(self) -> None:
        with closing(sqlite3.connect(self._db_path)) as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS drift_events (
                    scan_id      TEXT NOT NULL,
                    resource_id  TEXT NOT NULL,
                    resource_type TEXT NOT NULL,
                    attribute    TEXT NOT NULL,
                    expected     TEXT DEFAULT '',
                    actual       TEXT DEFAULT '',
                    severity     TEXT NOT NULL DEFAULT 'medium',
                    detected_at  TEXT NOT NULL,
                    actor        TEXT,
                    source_ip    TEXT,
                    event_name   TEXT,
                    session_id   TEXT NOT NULL,
                    PRIMARY KEY (scan_id, resource_id, attribute)
                )
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS scan_summaries (
                    scan_id          TEXT PRIMARY KEY,
                    resource_scanned INTEGER DEFAULT 0,
                    drifts_found     INTEGER DEFAULT 0,
                    status           TEXT DEFAULT 'completed',
                    detected_at      TEXT NOT NULL,
                    session_id       TEXT NOT NULL
                )
            """)
            conn.commit()

    # ------------------------------------------------------------------
    # IStore
    # ------------------------------------------------------------------

    def save(self, result: ScanResult) -> None:
        with closing(sqlite3.connect(self._db_path)) as conn:
            for event in result.drift_events:
                detected = (
                    event.detected_at.isoformat()
                    if hasattr(event.detected_at, "isoformat")
                    else str(event.detected_at)
                )
                conn.execute(
                    """
                    INSERT OR REPLACE INTO drift_events
                        (scan_id, resource_id, resource_type, attribute,
                         expected, actual, severity, detected_at,
                         actor, source_ip, event_name, session_id)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        event.scan_id,
                        event.resource_id,
                        event.resource_type,
                        event.attribute,
                        event.expected,
                        event.actual,
                        event.severity,
                        detected,
                        event.actor,
                        event.source_ip,
                        event.event_name,
                        self._session_id,
                    ),
                )
            conn.execute(
                """
                INSERT OR REPLACE INTO scan_summaries
                    (scan_id, resource_scanned, drifts_found, status, detected_at, session_id)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    result.scan_id,
                    result.resource_scanned,
                    result.drifts_found,
                    result.status,
                    datetime.now(UTC).isoformat(),
                    self._session_id,
                ),
            )
            conn.commit()

    def list_events(
        self, *, scan_id: str | None = None, limit: int = 100
    ) -> list[dict[str, Any]]:
        with closing(sqlite3.connect(self._db_path)) as conn:
            if scan_id:
                rows = conn.execute(
                    """
                    SELECT scan_id, resource_id, resource_type, attribute,
                           expected, actual, severity, detected_at,
                           actor, source_ip, event_name
                    FROM drift_events
                    WHERE session_id = ? AND scan_id = ?
                    ORDER BY detected_at DESC LIMIT ?
                    """,
                    (self._session_id, scan_id, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT scan_id, resource_id, resource_type, attribute,
                           expected, actual, severity, detected_at,
                           actor, source_ip, event_name
                    FROM drift_events
                    WHERE session_id = ?
                    ORDER BY detected_at DESC LIMIT ?
                    """,
                    (self._session_id, limit),
                ).fetchall()

        return [
            {
                "scan_id": row[0],
                "resource_id": row[1],
                "resource_type": row[2],
                "attribute": row[3],
                "expected": row[4] or "",
                "actual": row[5] or "",
                "severity": row[6],
                "detected_at": row[7] or "",
                "actor": row[8],
                "source_ip": row[9],
                "event_name": row[10],
                "region": settings.AWS_REGION,
            }
            for row in rows
        ]

    def get_summary(self, scan_id: str) -> dict[str, Any] | None:
        with closing(sqlite3.connect(self._db_path)) as conn:
            row = conn.execute(
                """
                SELECT scan_id, resource_scanned, drifts_found, status, detected_at
                FROM scan_summaries
                WHERE session_id = ? AND scan_id = ?
                """,
                (self._session_id, scan_id),
            ).fetchone()

        if row is None:
            return None

        return {
            "scan_id": row[0],
            "resource_scanned": row[1],
            "drifts_found": row[2],
            "status": row[3],
            "detected_at": row[4] or "",
            "region": settings.AWS_REGION,
        }

    def list_summaries(self, *, limit: int = 20) -> list[dict[str, Any]]:
        with closing(sqlite3.connect(self._db_path)) as conn:
            rows = conn.execute(
                """
                SELECT scan_id, resource_scanned, drifts_found, status, detected_at
                FROM scan_summaries
                WHERE session_id = ?
                ORDER BY detected_at DESC LIMIT ?
                """,
                (self._session_id, limit),
            ).fetchall()

        return [
            {
                "scan_id": row[0],
                "resource_scanned": row[1],
                "drifts_found": row[2],
                "status": row[3],
                "detected_at": row[4] or "",
                "region": settings.AWS_REGION,
            }
            for row in rows
        ]

    # ------------------------------------------------------------------
    # Demo helpers
    # ------------------------------------------------------------------

    def clear(self) -> None:
        """Remove all findings for this session."""
        with closing(sqlite3.connect(self._db_path)) as conn:
            conn.execute(
                "DELETE FROM drift_events WHERE session_id = ?", (self._session_id,)
            )
            conn.execute(
                "DELETE FROM scan_summaries WHERE session_id = ?", (self._session_id,)
            )
            conn.commit()

    @classmethod
    def cleanup_expired(cls, db_path: str, max_age_minutes: int = 30) -> None:
        """Remove all data older than max_age_minutes across all sessions."""
        cutoff = (datetime.now(UTC) - timedelta(minutes=max_age_minutes)).isoformat()
        try:
            with closing(sqlite3.connect(db_path)) as conn:
                conn.execute(
                    "DELETE FROM drift_events WHERE detected_at < ?", (cutoff,)
                )
                conn.execute(
                    "DELETE FROM scan_summaries WHERE detected_at < ?", (cutoff,)
                )
                conn.commit()
        except sqlite3.OperationalError:
            pass
