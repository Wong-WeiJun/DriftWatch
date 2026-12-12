from __future__ import annotations

from app.core.config import settings
from app.services.interfaces import INotifier, IQueue, IStore


def get_store() -> IStore:
    """Return the active IStore implementation."""
    if settings.DEMO_MODE:
        raise NotImplementedError("SQLiteStore not yet implemented")
    from app.services.store import DynamoDBStore

    return DynamoDBStore()


def get_notifier() -> INotifier:
    """Return the active INotifier implementation."""
    if settings.DEMO_MODE:
        raise NotImplementedError("Demo notifier not yet implemented")
    from app.services.notifier import SNSNotifier

    return SNSNotifier()


def get_queue() -> IQueue:
    """Return the active IQueue implementation."""
    if settings.DEMO_MODE:
        raise NotImplementedError("InMemoryQueue not yet implemented")
    if not settings.SQS_QUEUE_URL:
        raise RuntimeError("SQS_QUEUE_URL is not configured")
    from app.services.sqs_queue import SQSQueue

    return SQSQueue(queue_url=settings.SQS_QUEUE_URL, region=settings.AWS_REGION)
