"""Bounded polling worker for syncing locally published records to peers.

Run one process per independently configured node with
``HONEYPOT_NODE_CONFIG`` set. Imported records are never relayed: only records
published by the local node are offered to its explicitly configured peers.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import time
from typing import Any

from fastapi import HTTPException

from app.network.replication import ReplicationNode, load_node_app_from_environment


async def sync_once(node: ReplicationNode) -> dict[str, Any]:
    """Attempt idempotent delivery of local records to enabled configured peers."""
    peers = [peer for peer in node.peers() if peer.get("enabled") is True]
    records = [
        row["record_id"]
        for row in node.storage.list(limit=500)
        if row.get("publisher_id") == node.config.node_id
    ]
    succeeded = 0
    failed = 0
    attempts = 0
    skipped = 0
    for peer in peers:
        peer_id = peer["peer_id"]
        for record_id in records:
            if node.storage.has_successful_sync(peer_id, record_id):
                skipped += 1
                continue
            attempts += 1
            try:
                await node.sync_peer(peer_id, record_id)
                succeeded += 1
            except HTTPException:
                failed += 1
            except Exception:
                # Keep other peers in the same poll moving; node.sync_peer
                # persists routine transport/rejection failures itself.
                failed += 1
    return {
        "node_id": node.config.node_id,
        "peers_checked": len(peers),
        "local_records_considered": len(records),
        "attempts": attempts,
        "skipped_already_synced": skipped,
        "succeeded": succeeded,
        "failed": failed,
    }


async def run_worker(
    node: ReplicationNode,
    *,
    interval_seconds: float,
    once: bool = False,
    sleep=time.sleep,
) -> None:
    while True:
        result = await sync_once(node)
        print(json.dumps(result, sort_keys=True), flush=True)
        if once:
            return
        await asyncio.to_thread(sleep, interval_seconds)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--interval-seconds", type=float, default=10.0)
    parser.add_argument("--once", action="store_true", help="Run one synchronization pass and exit")
    args = parser.parse_args(argv)
    if not 1.0 <= args.interval_seconds <= 3600.0:
        parser.error("--interval-seconds must be between 1 and 3600")
    try:
        app = load_node_app_from_environment()
        node: ReplicationNode = app.state.replication_node
        asyncio.run(run_worker(node, interval_seconds=args.interval_seconds, once=args.once))
    except KeyboardInterrupt:
        print(json.dumps({"stopped": True}, sort_keys=True), flush=True)
        return 0
    except Exception as exc:
        # Configuration errors are intentionally summarized without echoing
        # config contents, key material, or bearer tokens.
        print(f"Node sync worker could not start ({type(exc).__name__})", flush=True)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
