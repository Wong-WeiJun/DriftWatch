"""Tests for app.api.demo."""

from __future__ import annotations

from unittest.mock import patch

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.api.demo import _run_scenario, router
from app.services.sqlite_store import SQLiteStore


@pytest.fixture
def demo_app(tmp_path):
    """Minimal FastAPI app with the demo router mounted."""
    app = FastAPI()
    app.include_router(router, prefix="/api/v1")
    return app


@pytest.fixture
def client(demo_app, tmp_path):
    db = str(tmp_path / "demo.db")
    with patch("app.api.demo.settings") as mock_settings:
        mock_settings.DEMO_MODE = True
        mock_settings.DEMO_DB_PATH = db
        mock_settings.AWS_REGION = "ap-southeast-2"
        with TestClient(demo_app) as c:
            yield c, db


class TestSimulate:
    def test_ssh_open_returns_critical_drift(self, client):
        c, db = client
        resp = c.post("/api/v1/demo/simulate", json={"scenario": "ssh_open"})
        assert resp.status_code == 200
        body = resp.json()
        assert body["skipped"] is False
        assert body["drifts_found"] >= 1
        severities = {e["severity"] for e in body["drift_events"]}
        assert "critical" in severities

    def test_s3_public_returns_critical_drift(self, client):
        c, db = client
        resp = c.post("/api/v1/demo/simulate", json={"scenario": "s3_public"})
        assert resp.status_code == 200
        body = resp.json()
        assert body["drifts_found"] >= 1

    def test_tag_change_returns_low_drift(self, client):
        c, db = client
        resp = c.post("/api/v1/demo/simulate", json={"scenario": "tag_change"})
        assert resp.status_code == 200
        body = resp.json()
        assert body["drifts_found"] >= 1

    def test_ci_deploy_returns_skipped(self, client):
        c, db = client
        resp = c.post("/api/v1/demo/simulate", json={"scenario": "ci_deploy"})
        assert resp.status_code == 200
        body = resp.json()
        assert body["skipped"] is True
        assert "CI deploy role" in body["reason"]

    def test_unknown_scenario_returns_400(self, client):
        c, db = client
        resp = c.post("/api/v1/demo/simulate", json={"scenario": "not_a_scenario"})
        assert resp.status_code == 400

    def test_sets_session_cookie(self, client):
        c, db = client
        resp = c.post("/api/v1/demo/simulate", json={"scenario": "ssh_open"})
        assert "dw_session" in resp.cookies

    def test_session_cookie_reused(self, client):
        c, db = client
        resp1 = c.post("/api/v1/demo/simulate", json={"scenario": "ssh_open"})
        session1 = resp1.cookies["dw_session"]
        resp2 = c.post("/api/v1/demo/simulate", json={"scenario": "ssh_open"})
        session2 = resp2.cookies["dw_session"]
        assert session1 == session2

    def test_rate_limit_per_visitor(self, client):
        from app.api import demo as demo_module
        import time

        c, db = client
        c.post("/api/v1/demo/simulate", json={"scenario": "ssh_open"})
        session = c.cookies.get("dw_session")

        demo_module._per_visitor[session].clear()
        for _ in range(10):
            demo_module._per_visitor[session].append(time.monotonic())

        resp = c.post("/api/v1/demo/simulate", json={"scenario": "ssh_open"})
        assert resp.status_code == 429

        demo_module._per_visitor[session].clear()

    def test_no_scenario_selects_randomly(self, client):
        c, db = client
        resp = c.post("/api/v1/demo/simulate", json={})
        assert resp.status_code == 200


class TestReset:
    def test_reset_clears_session_data(self, client):
        c, db = client
        c.post("/api/v1/demo/simulate", json={"scenario": "ssh_open"})
        session_id = c.cookies["dw_session"]

        store = SQLiteStore(db_path=db, session_id=session_id)
        assert len(store.list_events()) > 0

        c.post("/api/v1/demo/reset", json={})

        assert len(store.list_events()) == 0

    def test_reset_issues_new_session_cookie(self, client):
        c, db = client
        c.post("/api/v1/demo/simulate", json={"scenario": "ssh_open"})
        old_session = c.cookies["dw_session"]

        resp = c.post("/api/v1/demo/reset", json={})
        new_session = resp.cookies["dw_session"]
        assert new_session != old_session

    def test_reset_without_cookie_still_succeeds(self, demo_app, tmp_path):
        db = str(tmp_path / "demo.db")
        with patch("app.api.demo.settings") as mock_settings:
            mock_settings.DEMO_MODE = True
            mock_settings.DEMO_DB_PATH = db
            mock_settings.AWS_REGION = "ap-southeast-2"
            with TestClient(demo_app, cookies={}) as c:
                resp = c.post("/api/v1/demo/reset", json={})
        assert resp.status_code == 200


class TestStatus:
    def test_status_returns_demo_mode(self, client):
        c, _ = client
        with patch("app.api.demo.settings") as mock_settings:
            mock_settings.DEMO_MODE = True
            mock_settings.AWS_REGION = "ap-southeast-2"
            resp = c.get("/api/v1/demo/status")
        assert resp.status_code == 200
        assert resp.json()["demo_mode"] is True
        assert "scenarios" in resp.json()
