from __future__ import annotations

import queue
import uuid
from typing import Any


class InMemoryQueue:
    """IQueue implementation backed by an in-process queue.Queue.

    Thread-safe. The put() method is not part of IQueue — it is used by
    demo endpoints to inject events directly.
    """

    def __init__(self) -> None:
        self._q: queue.Queue[dict[str, Any]] = queue.Queue()
        self._pending: dict[str, dict[str, Any]] = {}

    def put(self, body: str) -> None:
        handle = str(uuid.uuid4())
        self._q.put({"Body": body, "ReceiptHandle": handle})

    def receive(self, max_messages: int = 10) -> list[dict[str, Any]]:
        messages: list[dict[str, Any]] = []
        for _ in range(min(max_messages, 10)):
            try:
                msg = self._q.get_nowait()
                self._pending[msg["ReceiptHandle"]] = msg
                messages.append(msg)
            except queue.Empty:
                break
        return messages

    def ack(self, receipt_handle: str) -> None:
        self._pending.pop(receipt_handle, None)
