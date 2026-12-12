"""Tests for app.services.in_memory_queue."""

from app.services.in_memory_queue import InMemoryQueue


class TestInMemoryQueue:
    def test_receive_empty_returns_nothing(self):
        q = InMemoryQueue()
        assert q.receive() == []

    def test_put_then_receive(self):
        q = InMemoryQueue()
        q.put('{"event": "test"}')
        messages = q.receive()
        assert len(messages) == 1
        assert messages[0]["Body"] == '{"event": "test"}'

    def test_receive_respects_max_messages(self):
        q = InMemoryQueue()
        for i in range(5):
            q.put(f'{{"n": {i}}}')
        messages = q.receive(max_messages=3)
        assert len(messages) == 3

    def test_ack_removes_from_pending(self):
        q = InMemoryQueue()
        q.put("msg")
        messages = q.receive()
        handle = messages[0]["ReceiptHandle"]
        assert handle in q._pending
        q.ack(handle)
        assert handle not in q._pending

    def test_ack_unknown_handle_does_not_raise(self):
        q = InMemoryQueue()
        q.ack("non-existent-handle")

    def test_messages_not_re_delivered_after_receive(self):
        q = InMemoryQueue()
        q.put("msg")
        q.receive()
        # Queue is empty after the first receive; pending holds the message
        assert q.receive() == []

    def test_each_message_has_unique_receipt_handle(self):
        q = InMemoryQueue()
        q.put("a")
        q.put("b")
        messages = q.receive(max_messages=2)
        handles = {m["ReceiptHandle"] for m in messages}
        assert len(handles) == 2
