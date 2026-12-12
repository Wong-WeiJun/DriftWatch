from __future__ import annotations

from app.core.config import settings
from app.services.interfaces import INotifier, IStore


def get_store() -> IStore:
    """Return the active IStore implementation."""
    if settings.DEMO_MODE:
        raise NotImplementedError("SQLiteStore not yet implemented (Phase 5)")
    from app.services.store import DynamoDBStore

    return DynamoDBStore()


def get_notifier() -> INotifier:
    """Return the active INotifier implementation."""
    if settings.DEMO_MODE:
        raise NotImplementedError("Demo notifier not yet implemented (Phase 5)")
    from app.services.notifier import SNSNotifier

    return SNSNotifier()
