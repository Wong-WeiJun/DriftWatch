from __future__ import annotations

from typing import Any, Protocol, runtime_checkable

from models.drift import ScanResult


@runtime_checkable
class IStore(Protocol):
    """Persistence layer for scan results and drift events."""

    def save(self, result: ScanResult) -> None: ...

    def list_events(
        self, *, scan_id: str | None = None, limit: int = 100
    ) -> list[dict[str, Any]]: ...

    def get_summary(self, scan_id: str) -> dict[str, Any] | None: ...

    def list_summaries(self, *, limit: int = 20) -> list[dict[str, Any]]: ...


@runtime_checkable
class INotifier(Protocol):
    """Alert channel for drift findings."""

    def notify(self, result: ScanResult) -> None: ...


@runtime_checkable
class IQueue(Protocol):
    """Message queue for inbound CloudTrail events."""

    def receive(self, max_messages: int = 10) -> list[dict[str, Any]]: ...

    def ack(self, receipt_handle: str) -> None: ...
