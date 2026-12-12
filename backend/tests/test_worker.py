"""Tests for app.services.worker."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from app.services.worker import (
    ParsedEvent,
    SQSWorker,
    is_ci_event,
    parse_cloudtrail_event,
)

FIXTURES = Path(__file__).parent / "fixtures"


def _load(name: str) -> str:
    return (FIXTURES / name).read_text()


# ---------------------------------------------------------------------------
# parse_cloudtrail_event
# ---------------------------------------------------------------------------


class TestParseCloudtrailEvent:
    def test_sg_ingress_added(self):
        body = _load("cloudtrail_sg_ingress_added.json")
        result = parse_cloudtrail_event(body)
        assert result is not None
        assert result.resource_type == "security_group"
        assert result.resource_id == "sg-0abc1234def56789a"
        assert result.event_name == "AuthorizeSecurityGroupIngress"
        assert result.actor == "arn:aws:iam::123456789012:user/alice"
        assert result.source_ip == "1.2.3.4"
        assert result.event_id == "c1d2e3f4-a5b6-7890-cdef-123456789012"

    def test_sg_ingress_revoked(self):
        body = _load("cloudtrail_sg_ingress_revoked.json")
        result = parse_cloudtrail_event(body)
        assert result is not None
        assert result.resource_type == "security_group"
        assert result.resource_id == "sg-0abc1234def56789a"
        assert result.event_name == "RevokeSecurityGroupIngress"

    def test_s3_public_access_deleted(self):
        body = _load("cloudtrail_s3_public_access_deleted.json")
        result = parse_cloudtrail_event(body)
        assert result is not None
        assert result.resource_type == "s3"
        assert result.resource_id == "my-example-bucket"
        assert result.event_name == "DeleteBucketPublicAccessBlock"

    def test_s3_policy_put(self):
        body = _load("cloudtrail_s3_policy_put.json")
        result = parse_cloudtrail_event(body)
        assert result is not None
        assert result.resource_type == "s3"
        assert result.resource_id == "my-example-bucket"
        assert result.event_name == "PutBucketPolicy"

    def test_invalid_json_returns_none(self):
        assert parse_cloudtrail_event("not json at all") is None

    def test_empty_string_returns_none(self):
        assert parse_cloudtrail_event("") is None

    def test_missing_detail_returns_none(self):
        body = json.dumps({"source": "aws.ec2", "version": "0"})
        assert parse_cloudtrail_event(body) is None

    def test_unknown_event_name_returns_none(self):
        body = json.dumps(
            {
                "detail": {
                    "eventName": "DescribeInstances",
                    "eventID": "abc",
                    "requestParameters": {},
                }
            }
        )
        assert parse_cloudtrail_event(body) is None

    def test_missing_resource_id_returns_none(self):
        body = json.dumps(
            {
                "detail": {
                    "eventName": "AuthorizeSecurityGroupIngress",
                    "eventID": "abc",
                    "requestParameters": {},
                }
            }
        )
        assert parse_cloudtrail_event(body) is None

    def test_create_sg_reads_response_elements(self):
        body = json.dumps(
            {
                "detail": {
                    "eventName": "CreateSecurityGroup",
                    "eventID": "evt-create",
                    "userIdentity": {"arn": "arn:aws:iam::123:user/bob"},
                    "sourceIPAddress": "5.6.7.8",
                    "eventTime": "2024-01-01T00:00:00Z",
                    "requestParameters": {"groupDescription": "test"},
                    "responseElements": {"groupId": "sg-new123"},
                }
            }
        )
        result = parse_cloudtrail_event(body)
        assert result is not None
        assert result.resource_id == "sg-new123"
        assert result.resource_type == "security_group"


# ---------------------------------------------------------------------------
# is_ci_event
# ---------------------------------------------------------------------------


class TestIsCiEvent:
    def test_matches_configured_arn(self):
        event = ParsedEvent(
            event_id="e1",
            resource_type="security_group",
            resource_id="sg-1",
            event_name="AuthorizeSecurityGroupIngress",
            actor="arn:aws:iam::123:role/github-actions-deploy",
            source_ip="1.2.3.4",
            event_time="",
        )
        with patch("app.services.worker.settings") as mock_settings:
            mock_settings.CI_ROLE_ARN = "arn:aws:iam::123:role/github-actions-deploy"
            assert is_ci_event(event) is True

    def test_no_match(self):
        event = ParsedEvent(
            event_id="e2",
            resource_type="security_group",
            resource_id="sg-1",
            event_name="AuthorizeSecurityGroupIngress",
            actor="arn:aws:iam::123:user/alice",
            source_ip="1.2.3.4",
            event_time="",
        )
        with patch("app.services.worker.settings") as mock_settings:
            mock_settings.CI_ROLE_ARN = "arn:aws:iam::123:role/github-actions-deploy"
            assert is_ci_event(event) is False

    def test_unconfigured_ci_role_never_matches(self):
        event = ParsedEvent(
            event_id="e3",
            resource_type="security_group",
            resource_id="sg-1",
            event_name="AuthorizeSecurityGroupIngress",
            actor="arn:aws:iam::123:role/anything",
            source_ip="1.2.3.4",
            event_time="",
        )
        with patch("app.services.worker.settings") as mock_settings:
            mock_settings.CI_ROLE_ARN = ""
            assert is_ci_event(event) is False


# ---------------------------------------------------------------------------
# SQSWorker._process (async)
# ---------------------------------------------------------------------------


@pytest.fixture
def parsed_sg_event():
    return ParsedEvent(
        event_id="evt-sg-001",
        resource_type="security_group",
        resource_id="sg-0abc1234def56789a",
        event_name="AuthorizeSecurityGroupIngress",
        actor="arn:aws:iam::123456789012:user/alice",
        source_ip="1.2.3.4",
        event_time="2024-12-12T10:00:00Z",
    )


def _make_sqs_message(body: str, receipt: str = "receipt-handle-001") -> dict:
    return {"Body": body, "ReceiptHandle": receipt}


class TestSQSWorkerProcess:
    @pytest.mark.asyncio
    async def test_bad_payload_is_acked_without_scanning(self):
        queue = MagicMock()
        store = MagicMock()
        notifier = MagicMock()
        worker = SQSWorker(queue=queue, store=store, notifier=notifier)

        import asyncio

        loop = asyncio.get_event_loop()
        await worker._process(_make_sqs_message("not json"), loop)

        queue.ack.assert_called_once_with("receipt-handle-001")
        store.save.assert_not_called()

    @pytest.mark.asyncio
    async def test_ci_event_is_acked_without_scanning(self):
        queue = MagicMock()
        store = MagicMock()
        notifier = MagicMock()
        worker = SQSWorker(queue=queue, store=store, notifier=notifier)

        body = _load("cloudtrail_sg_ingress_added.json")

        with patch("app.services.worker.is_ci_event", return_value=True):
            import asyncio

            loop = asyncio.get_event_loop()
            await worker._process(_make_sqs_message(body), loop)

        queue.ack.assert_called_once()
        store.save.assert_not_called()

    @pytest.mark.asyncio
    async def test_resource_not_in_tf_state_is_acked_without_storing(self):
        queue = MagicMock()
        store = MagicMock()
        notifier = MagicMock()
        worker = SQSWorker(queue=queue, store=store, notifier=notifier)

        body = _load("cloudtrail_sg_ingress_added.json")

        with patch("app.services.worker.scan_single", return_value=None):
            import asyncio

            loop = asyncio.get_event_loop()
            await worker._process(_make_sqs_message(body), loop)

        queue.ack.assert_called_once()
        store.save.assert_not_called()
        notifier.notify.assert_not_called()

    @pytest.mark.asyncio
    async def test_drift_found_saves_and_notifies(self):
        from models.drift import DriftEvent, ScanResult

        queue = MagicMock()
        store = MagicMock()
        notifier = MagicMock()
        worker = SQSWorker(queue=queue, store=store, notifier=notifier)

        body = _load("cloudtrail_sg_ingress_added.json")

        drift_event = DriftEvent(
            scan_id="evt-sg-001",
            resource_id="sg-0abc1234def56789a",
            resource_type="security_group",
            attribute="ingress_rule_count",
            expected="1",
            actual="2",
            severity="high",
        )
        scan_result = ScanResult(
            scan_id="evt-sg-001",
            resource_scanned=1,
            drifts_found=1,
            status="completed",
            drift_events=[drift_event],
        )

        with patch("app.services.worker.scan_single", return_value=scan_result):
            import asyncio

            loop = asyncio.get_event_loop()
            await worker._process(_make_sqs_message(body), loop)

        store.save.assert_called_once_with(scan_result)
        notifier.notify.assert_called_once_with(scan_result)
        queue.ack.assert_called_once()

    @pytest.mark.asyncio
    async def test_no_drift_saves_but_does_not_notify(self):
        from models.drift import ScanResult

        queue = MagicMock()
        store = MagicMock()
        notifier = MagicMock()
        worker = SQSWorker(queue=queue, store=store, notifier=notifier)

        body = _load("cloudtrail_sg_ingress_added.json")

        clean_result = ScanResult(
            scan_id="evt-sg-002",
            resource_scanned=1,
            drifts_found=0,
            status="completed",
            drift_events=[],
        )

        with patch("app.services.worker.scan_single", return_value=clean_result):
            import asyncio

            loop = asyncio.get_event_loop()
            await worker._process(_make_sqs_message(body), loop)

        store.save.assert_called_once_with(clean_result)
        notifier.notify.assert_not_called()
        queue.ack.assert_called_once()

    @pytest.mark.asyncio
    async def test_scan_exception_does_not_ack(self):
        queue = MagicMock()
        store = MagicMock()
        notifier = MagicMock()
        worker = SQSWorker(queue=queue, store=store, notifier=notifier)

        body = _load("cloudtrail_sg_ingress_added.json")

        with patch(
            "app.services.worker.scan_single", side_effect=RuntimeError("AWS down")
        ):
            import asyncio

            loop = asyncio.get_event_loop()
            await worker._process(_make_sqs_message(body), loop)

        queue.ack.assert_not_called()
        store.save.assert_not_called()
