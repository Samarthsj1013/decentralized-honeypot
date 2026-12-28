"""Shared safe cursor recovery for append-only sensor log snapshots."""

from __future__ import annotations

import json
import shutil
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable


def _archive_cursor(path: Path) -> Path:
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    archived = path.with_name(f"{path.name}.rotation-{timestamp}-{uuid.uuid4().hex[:8]}")
    shutil.copy2(path, archived)
    return archived


def _write_cursor(path: Path, value: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f"{path.name}.{uuid.uuid4().hex}.tmp")
    temporary.write_text(json.dumps(value, sort_keys=True), encoding="utf-8")
    temporary.replace(path)


def prepare_cursor(
    cursor_path: Path,
    initial: dict[str, Any],
    *,
    file_size: int,
    prefix_length: int,
    prefix_sha256: str,
    prefix_reader: Callable[[int], str],
    identity_fields: tuple[str, ...],
    dry_run: bool = False,
    prior_snapshot_recovered: bool = False,
) -> tuple[dict[str, Any], dict[str, Any] | None]:
    """Validate a cursor or start a visible new generation after rotation.

    Configuration mismatches and malformed cursors remain hard failures. A
    valid cursor whose source was replaced/truncated is copied intact to a
    uniquely named sibling, then a fresh cursor begins at byte zero. The
    returned recovery report explicitly marks whether an old-data gap may
    exist; no measurements are inferred from the prior byte offset.
    """
    fresh = dict(initial)
    fresh["prefix_length"] = prefix_length
    fresh["prefix_sha256"] = prefix_sha256
    if not cursor_path.exists():
        return fresh, None

    try:
        stored = json.loads(cursor_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        raise ValueError("cursor file is unreadable; inspect it before continuing") from None
    if not isinstance(stored, dict) or any(stored.get(key) != initial.get(key) for key in identity_fields):
        raise ValueError("cursor belongs to a different log file, API, or sensor; inspect configuration before continuing")

    offset = stored.get("offset")
    stored_prefix_length = stored.get("prefix_length")
    if type(offset) is not int or offset < 0:
        raise ValueError("cursor offset is invalid; inspect the cursor before continuing")
    if type(stored_prefix_length) is not int or not 0 <= stored_prefix_length <= 4096:
        raise ValueError("cursor log identity is invalid; inspect the cursor before continuing")

    reason = None
    if file_size < offset:
        reason = "source_shorter_than_confirmed_cursor"
    elif file_size < stored_prefix_length:
        reason = "source_shorter_than_identity_prefix"
    elif stored.get("prefix_sha256") != prefix_reader(stored_prefix_length):
        reason = "source_prefix_changed"

    if reason is None:
        resumed = dict(initial)
        resumed.update(stored)
        return resumed, None

    archived_name = None
    if not dry_run:
        archived_name = str(_archive_cursor(cursor_path))
    recovery = {
        "reason": reason,
        "previous_confirmed_offset": offset,
        "new_offset": 0,
        "cursor_archive": archived_name,
        "prior_snapshot_recovered": bool(prior_snapshot_recovered),
        "potential_unrecovered_gap": offset > 0 and not prior_snapshot_recovered,
        "gap_size_bytes": None if offset > 0 and not prior_snapshot_recovered else 0,
    }
    fresh["rotation_recovery"] = recovery
    if not dry_run:
        _write_cursor(cursor_path, fresh)
    return fresh, recovery
