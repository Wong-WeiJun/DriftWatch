"""Tests for app.services.sqlite_store."""

from __future__ import annotations

import tempfile
from datetime import datetime, timedelta, timezone

import pytest

from app.services.sqlite_store import SQLiteStore
from models.drift import DriftEvent, ScanResult


@pytest.fixture
def db_path(tmp_path):
    return str(tmp_path / "test.db")


@pytest.fixture
def store(db_path):
    return SQLiteStore(db_path=db_path, session_id="sess-a")


def _make_result(scan_id: str, drifts: int = 1, session_override: str | None = None) -> ScanResult:
    events = [
        DriftEvent(
            scan_id=scan_id,
            resource_id=f"sg-{i}",
            resource_type="security_group",
            attribute="ingress_rule_count",
            expected="1",
            actual="3",
            severity="critical",
        )
        for i in range(drifts)
    ]
    return ScanResult(
        scan_id=scan_id,
        resource_scanned=1,
        drifts_found=drifts,
        status="completed",
        drift_events=events,
    )


class TestSave:
    def test_save_and_list_events(self, store):
        result = _make_result("scan-001", drifts=2)
        store.save(result)
        events = store.list_events()
        assert len(events) == 2

    def test_summary_stored(self, store):
        result = _make_result("scan-002")
        store.save(result)
        summary = store.get_summary("scan-002")
        assert summary is not None
        assert summary["drifts_found"] == 1
        assert summary["status"] == "completed"

    def test_summary_not_found(self, store):
        assert store.get_summary("does-not-exist") is None

    def test_list_summaries(self, store):
        store.save(_make_result("scan-010"))
        store.save(_make_result("scan-011"))
        summaries = store.list_summaries()
        assert len(summaries) == 2

    def test_actor_fields_persisted(self, store, db_path):
        event = DriftEvent(
            scan_id="scan-003",
            resource_id="sg-1",
            resource_type="security_group",
            attribute="ingress_rule_count",
            expected="1",
            actual="2",
            severity="critical",
            actor="arn:aws:iam::123:user/alice",
            source_ip="1.2.3.4",
            event_name="AuthorizeSecurityGroupIngress",
        )
        result = ScanResult(
            scan_id="scan-003",
            resource_scanned=1,
            drifts_found=1,
            status="completed",
            drift_events=[event],
        )
        store.save(result)
        events = store.list_events(scan_id="scan-003")
        assert events[0]["actor"] == "arn:aws:iam::123:user/alice"
        assert events[0]["source_ip"] == "1.2.3.4"
        assert events[0]["event_name"] == "AuthorizeSecurityGroupIngress"


class TestSessionIsolation:
    def test_sessions_do_not_see_each_other(self, db_path):
        store_a = SQLiteStore(db_path=db_path, session_id="sess-a")
        store_b = SQLiteStore(db_path=db_path, session_id="sess-b")

        store_a.save(_make_result("scan-a"))
        store_b.save(_make_result("scan-b"))

        assert len(store_a.list_events()) == 1
        assert len(store_b.list_events()) == 1
        assert store_a.list_events()[0]["scan_id"] == "scan-a"
        assert store_b.list_events()[0]["scan_id"] == "scan-b"


class TestClear:
    def test_clear_removes_only_own_session(self, db_path):
        store_a = SQLiteStore(db_path=db_path, session_id="sess-a")
        store_b = SQLiteStore(db_path=db_path, session_id="sess-b")

        store_a.save(_make_result("scan-a"))
        store_b.save(_make_result("scan-b"))

        store_a.clear()

        assert store_a.list_events() == []
        assert len(store_b.list_events()) == 1


class TestCleanupExpired:
    def test_cleanup_removes_old_data(self, db_path):
        store = SQLiteStore(db_path=db_path, session_id="sess-old")
        store.save(_make_result("scan-old"))

        # Force the detected_at to be old by calling cleanup with 0 minutes
        SQLiteStore.cleanup_expired(db_path, max_age_minutes=0)

        assert store.list_events() == []

    def test_cleanup_keeps_recent_data(self, db_path):
        store = SQLiteStore(db_path=db_path, session_id="sess-new")
        store.save(_make_result("scan-new"))

        SQLiteStore.cleanup_expired(db_path, max_age_minutes=30)

        assert len(store.list_events()) == 1

    def test_cleanup_on_missing_db_does_not_raise(self, tmp_path):
        SQLiteStore.cleanup_expired(str(tmp_path / "nonexistent.db"))
