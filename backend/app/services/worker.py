from __future__ import annotations

import asyncio
import json
import logging
from dataclasses import dataclass
from typing import Any

from app.core.config import settings
from app.services.interfaces import INotifier, IQueue, IStore
from app.services.policy_engine import evaluate_severity

logger = logging.getLogger(__name__)

# CloudTrail event names whose affected resource lives in requestParameters.groupId
_SG_REQUEST_EVENTS = frozenset(
    {
        "AuthorizeSecurityGroupIngress",
        "AuthorizeSecurityGroupEgress",
        "RevokeSecurityGroupIngress",
        "RevokeSecurityGroupEgress",
        "DeleteSecurityGroup",
    }
)

# CreateSecurityGroup puts the new group ID in responseElements instead
_SG_RESPONSE_EVENTS = frozenset({"CreateSecurityGroup"})

_S3_EVENTS = frozenset(
    {
        "PutBucketPolicy",
        "DeleteBucketPolicy",
        "PutBucketAcl",
        "DeleteBucketPublicAccessBlock",
        "PutPublicAccessBlock",
    }
)


@dataclass
class ParsedEvent:
    event_id: str
    resource_type: str
    resource_id: str
    event_name: str
    actor: str
    source_ip: str
    event_time: str


def parse_cloudtrail_event(body: str) -> ParsedEvent | None:
    """Parse an EventBridge/SQS message body into a ParsedEvent.

    Returns None when the body is not valid JSON, the event type is not one
    we handle, or a required field (resource ID) could not be extracted.
    """
    try:
        envelope = json.loads(body)
    except (json.JSONDecodeError, TypeError):
        logger.warning("Dropping message: invalid JSON")
        return None

    detail = envelope.get("detail")
    if not detail:
        logger.warning("Dropping message: missing detail field")
        return None

    event_name: str = detail.get("eventName", "")
    event_id: str = detail.get("eventID", "")
    actor: str = detail.get("userIdentity", {}).get("arn", "")
    source_ip: str = detail.get("sourceIPAddress", "")
    event_time: str = detail.get("eventTime", "")
    params: dict[str, Any] = detail.get("requestParameters") or {}
    response: dict[str, Any] = detail.get("responseElements") or {}

    if event_name in _SG_REQUEST_EVENTS:
        resource_id = params.get("groupId", "")
        resource_type = "security_group"
    elif event_name in _SG_RESPONSE_EVENTS:
        resource_id = response.get("groupId", "")
        resource_type = "security_group"
    elif event_name in _S3_EVENTS:
        resource_id = params.get("bucketName", "")
        resource_type = "s3"
    else:
        logger.debug("Ignoring unhandled event: %s", event_name)
        return None

    if not resource_id:
        logger.warning("Dropping %s: could not extract resource ID", event_name)
        return None

    return ParsedEvent(
        event_id=event_id,
        resource_type=resource_type,
        resource_id=resource_id,
        event_name=event_name,
        actor=actor,
        source_ip=source_ip,
        event_time=event_time,
    )


def is_ci_event(parsed: ParsedEvent) -> bool:
    """Return True if the event was made by the configured CI deploy role."""
    if not settings.CI_ROLE_ARN:
        return False
    return parsed.actor == settings.CI_ROLE_ARN


def scan_single(parsed: ParsedEvent) -> Any:
    """Fetch live state for one resource and compare it to Terraform state.

    Returns a ScanResult, or None when the resource is not managed by Terraform
    or no live representation could be found.

    Uses the CloudTrail eventID as the scan_id so processing the same event
    twice produces identical DynamoDB writes (natural idempotency).
    """
    from app.services.drift_engine import compute_drift
    from app.services.scanner import get_s3_bucket_by_name, get_security_group_by_id
    from app.services.state_parser import parse_tfstate_from_s3
    from models.drift import DriftEvent, ScanResult

    tf_resources = parse_tfstate_from_s3(
        bucket=settings.TERRAFORM_STATE_BUCKET,
        key=settings.TERRAFORM_STATE_KEY,
        skip_data=True,
    )

    tf_entry = tf_resources.get(parsed.resource_id)
    if tf_entry is None:
        logger.info(
            "%s/%s is not in Terraform state — skipping",
            parsed.resource_type,
            parsed.resource_id,
        )
        return None

    if parsed.resource_type == "security_group":
        live_entry = get_security_group_by_id(parsed.resource_id)
    elif parsed.resource_type == "s3":
        live_entry = get_s3_bucket_by_name(parsed.resource_id)
    else:
        logger.warning("No single-resource scanner for type: %s", parsed.resource_type)
        return None

    if live_entry is None:
        logger.info(
            "%s/%s not found in live AWS",
            parsed.resource_type,
            parsed.resource_id,
        )
        return None

    tf_fields = {k: v for k, v in tf_entry.items() if not k.startswith("_")}
    live_fields = {k: live_entry[k] for k in tf_fields if k in live_entry}

    diffs = compute_drift(tf_fields, live_fields)

    drift_events = [
        DriftEvent(
            scan_id=parsed.event_id,
            resource_id=parsed.resource_id,
            resource_type=parsed.resource_type,
            attribute=attr,
            expected="" if delta["tf_value"] is None else str(delta["tf_value"]),
            actual="" if delta["live_value"] is None else str(delta["live_value"]),
            severity=evaluate_severity(
                {
                    "resource_type": parsed.resource_type,
                    "attribute": attr,
                    "expected": ""
                    if delta["tf_value"] is None
                    else str(delta["tf_value"]),
                    "actual": ""
                    if delta["live_value"] is None
                    else str(delta["live_value"]),
                }
            ),
            actor=parsed.actor,
            source_ip=parsed.source_ip,
            event_name=parsed.event_name,
        )
        for attr, delta in diffs.items()
    ]

    return ScanResult(
        scan_id=parsed.event_id,
        resource_scanned=1,
        drifts_found=len(drift_events),
        status="completed",
        drift_events=drift_events,
    )


class SQSWorker:
    def __init__(self, queue: IQueue, store: IStore, notifier: INotifier) -> None:
        self._queue = queue
        self._store = store
        self._notifier = notifier
        self._running = False

    async def run(self) -> None:
        self._running = True
        loop = asyncio.get_running_loop()
        logger.info("SQS worker started, polling %s", settings.SQS_QUEUE_URL)
        while self._running:
            try:
                messages = await loop.run_in_executor(
                    None, lambda: self._queue.receive(max_messages=10)
                )
                for msg in messages:
                    await self._process(msg, loop)
            except asyncio.CancelledError:
                break
            except Exception:
                logger.exception("Worker poll error — backing off 5 s")
                await asyncio.sleep(5)
        logger.info("SQS worker stopped")

    def stop(self) -> None:
        self._running = False

    async def _process(
        self, msg: dict[str, Any], loop: asyncio.AbstractEventLoop
    ) -> None:
        receipt: str = msg.get("ReceiptHandle", "")
        try:
            parsed = parse_cloudtrail_event(msg.get("Body", ""))
            if parsed is None:
                self._queue.ack(receipt)
                return

            if is_ci_event(parsed):
                logger.debug(
                    "Skipping CI event %s on %s", parsed.event_name, parsed.resource_id
                )
                self._queue.ack(receipt)
                return

            result = await loop.run_in_executor(None, lambda: scan_single(parsed))

            if result is not None:
                self._store.save(result)
                if result.drifts_found > 0:
                    self._notifier.notify(result)

            self._queue.ack(receipt)

        except Exception:
            logger.exception(
                "Failed to process message; leaving on queue for retry/DLQ"
            )
