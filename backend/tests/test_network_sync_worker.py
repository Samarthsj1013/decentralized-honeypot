from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from app.network.sync_worker import sync_once
from app.network.multi_node_demo import run_demo


class FakeStorage:
    def __init__(self):
        self.synced = set()

    def list(self, limit):
        assert limit == 500
        return [
            {"record_id": "local-1", "publisher_id": "node-a"},
            {"record_id": "imported-1", "publisher_id": "node-b"},
        ]

    def has_successful_sync(self, peer_id, record_id):
        return (peer_id, record_id) in self.synced


class FakeNode:
    config = SimpleNamespace(node_id="node-a")

    def __init__(self, *, fail_record=None):
        self.storage = FakeStorage()
        self.fail_record = fail_record
        self.calls = []

    def peers(self):
        return [
            {"peer_id": "node-b", "enabled": True},
            {"peer_id": "node-c", "enabled": False},
        ]

    async def sync_peer(self, peer_id, record_id):
        self.calls.append((peer_id, record_id))
        if record_id == self.fail_record:
            raise HTTPException(502, "peer unavailable")
        return {"status": "stored"}


@pytest.mark.anyio
async def test_worker_syncs_only_local_records_to_enabled_peers():
    node = FakeNode()

    result = await sync_once(node)

    assert result == {
        "node_id": "node-a",
        "peers_checked": 1,
        "local_records_considered": 1,
        "attempts": 1,
        "skipped_already_synced": 0,
        "succeeded": 1,
        "failed": 0,
    }
    assert node.calls == [("node-b", "local-1")]

    node.storage.synced.add(("node-b", "local-1"))
    second = await sync_once(node)
    assert second["attempts"] == 0
    assert second["skipped_already_synced"] == 1


@pytest.mark.anyio
async def test_worker_records_failure_without_stopping_other_peer_attempts():
    node = FakeNode(fail_record="local-1")
    node.peers = lambda: [
        {"peer_id": "node-b", "enabled": True},
        {"peer_id": "node-c", "enabled": True},
    ]

    result = await sync_once(node)

    assert result["attempts"] == 2
    assert result["failed"] == 2
    assert node.calls == [("node-b", "local-1"), ("node-c", "local-1")]


def test_live_polling_worker_delivers_signed_pending_record(tmp_path):
    result = run_demo(node_count=3, data_parent=tmp_path)

    assert result["result"] == "passed"
    assert result["transport"] == "direct localhost HTTP; no relay or consensus"
    assert set(result["polling_worker_imports"]) == {"dahin-node-b", "dahin-node-c"}
    assert all(
        imported["signature_valid"] and imported["state"] == "pending"
        for imported in result["polling_worker_imports"].values()
    )
    assert result["polling_worker_sync_latency_ms"] >= 0
