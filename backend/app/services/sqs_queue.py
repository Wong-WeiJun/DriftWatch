from __future__ import annotations

import logging
from typing import Any

import boto3

logger = logging.getLogger(__name__)


class SQSQueue:
    """IQueue implementation backed by AWS SQS.

    Uses long polling (WaitTimeSeconds=20) to reduce empty-receive API calls.
    """

    def __init__(self, queue_url: str, region: str) -> None:
        self._queue_url = queue_url
        self._client = boto3.client("sqs", region_name=region)

    def receive(self, max_messages: int = 10) -> list[dict[str, Any]]:
        resp = self._client.receive_message(
            QueueUrl=self._queue_url,
            MaxNumberOfMessages=min(max_messages, 10),
            WaitTimeSeconds=20,
            AttributeNames=["All"],
        )
        return resp.get("Messages", [])

    def ack(self, receipt_handle: str) -> None:
        self._client.delete_message(
            QueueUrl=self._queue_url,
            ReceiptHandle=receipt_handle,
        )
