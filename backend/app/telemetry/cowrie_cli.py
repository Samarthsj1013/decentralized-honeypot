"""Incrementally forward Cowrie JSON logs to one explicitly configured API."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import time
import urllib.error
import urllib.request
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from app.telemetry.cowrie import MAX_COWRIE_LINE_BYTES, CowrieRecordError, parse_cowrie_record
from app.telemetry.log_cursor import prepare_cursor


@dataclass
class CowrieRunSummary:
    dry_run: bool = False
    records_read: int = 0
    accepted: int = 0
    duplicates: int = 0
    event_type_counts: Counter = field(default_factory=Counter)
    failed_offset: int | None = None
    error: str | None = None
    retryable: bool = False
    rotation_recovery: dict[str, Any] | None = None


class ForwardingError(RuntimeError):
    """Safe API forwarding error with a retry hint for the local follower."""

    def __init__(self, message: str, *, retryable: bool) -> None:
        super().__init__(message)
        self.retryable = retryable


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, message, headers, new_url):
        return None


def _validated_api_url(value: str) -> str:
    parsed = urlparse(value)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password:
        raise ValueError("API URL must be an explicit HTTP(S) base URL without user information")
    if parsed.path not in {"", "/"} or parsed.query or parsed.fragment:
        raise ValueError("API URL must be a base origin, without path, query, or fragment")
    return value.rstrip("/")


def _file_prefix(path: Path, length: int) -> str:
    with path.open("rb") as handle:
        return hashlib.sha256(handle.read(length)).hexdigest()


def _save_cursor(path: Path, value: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(json.dumps(value, sort_keys=True), encoding="utf-8")
    temporary.replace(path)


def _post_event(api_url: str, token: str, event) -> bool:
    request = urllib.request.Request(
        api_url + "/api/v1/telemetry/ingest",
        data=event.model_dump_json().encode("utf-8"),
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
        method="POST",
    )
    opener = urllib.request.build_opener(_NoRedirect())
    try:
        with opener.open(request, timeout=15) as response:
            if response.status == 201:
                return False
            if response.status == 200:
                try:
                    payload = json.loads(response.read(4096).decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    payload = None
                if isinstance(payload, dict) and payload.get("duplicate") is True:
                    return True
            raise ForwardingError(
                f"telemetry API returned unexpected HTTP {response.status}",
                retryable=response.status == 429 or response.status >= 500,
            )
    except urllib.error.HTTPError as exc:
        raise ForwardingError(
            f"telemetry API responded with HTTP {exc.code}; cursor was not advanced",
            retryable=exc.code == 429 or exc.code >= 500,
        ) from None
    except urllib.error.URLError as exc:
        raise ForwardingError(
            f"could not reach the configured telemetry API ({type(exc.reason).__name__}); cursor was not advanced",
            retryable=True,
        ) from None


def _post_sensor_heartbeat(api_url: str, token: str, sensor_id: str) -> bool:
    request = urllib.request.Request(
        api_url + "/api/v1/telemetry/sensors/heartbeat",
        data=json.dumps({"source_system": "cowrie", "sensor_id": sensor_id}).encode("utf-8"),
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
        method="POST",
    )
    opener = urllib.request.build_opener(_NoRedirect())
    try:
        with opener.open(request, timeout=10) as response:
            if response.status == 200:
                return True
            raise ForwardingError(
                f"sensor heartbeat returned unexpected HTTP {response.status}",
                retryable=response.status == 429 or response.status >= 500,
            )
    except urllib.error.HTTPError as exc:
        raise ForwardingError(
            f"sensor heartbeat responded with HTTP {exc.code}",
            retryable=exc.code == 429 or exc.code >= 500,
        ) from None
    except urllib.error.URLError as exc:
        raise ForwardingError(
            f"sensor heartbeat could not reach the configured API ({type(exc.reason).__name__})",
            retryable=True,
        ) from None


def process_file(
    log_path: Path,
    *,
    api_url: str,
    sensor_id: str,
    token: str | None,
    cursor_path: Path,
    dry_run: bool = False,
    start_at_end: bool = False,
    prior_snapshot_recovered: bool = False,
    post_event=_post_event,
) -> CowrieRunSummary:
    api_url = _validated_api_url(api_url)
    if not sensor_id or len(sensor_id) > 64 or any(char not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.:-" for char in sensor_id):
        raise ValueError("sensor ID must contain 1 to 64 characters")
    if not dry_run and (token is None or len(token.encode("utf-8")) < 32):
        raise ValueError("a telemetry bearer token of at least 32 bytes is required")

    resolved = log_path.resolve(strict=True)
    if not resolved.is_file():
        raise ValueError("Cowrie log path must be a regular file")
    file_size = resolved.stat().st_size
    cursor: dict[str, Any] = {
        "version": 1, "path": str(resolved), "api_url": api_url,
        "sensor_id": sensor_id, "offset": 0,
    }
    if start_at_end and cursor_path.exists():
        raise ValueError("--start-at-end is only valid when creating a new cursor")
    if start_at_end and dry_run:
        raise ValueError("--start-at-end cannot be combined with dry-run")
    prefix_length = min(file_size, 4096)
    cursor, recovery = prepare_cursor(
        cursor_path,
        cursor,
        file_size=file_size,
        prefix_length=prefix_length,
        prefix_sha256=_file_prefix(resolved, prefix_length),
        prefix_reader=lambda length: _file_prefix(resolved, length),
        identity_fields=("version", "path", "api_url", "sensor_id"),
        dry_run=dry_run,
        prior_snapshot_recovered=prior_snapshot_recovered,
    )
    if start_at_end:
        cursor["offset"] = file_size
        _save_cursor(cursor_path, cursor)
    offset = cursor.get("offset")
    if type(offset) is not int or offset < 0 or offset > file_size:
        raise ValueError("log is shorter than its saved cursor or the cursor offset is invalid; use a new cursor after verifying rotation")

    summary = CowrieRunSummary(dry_run=dry_run, rotation_recovery=recovery)
    with resolved.open("rb") as handle:
        handle.seek(offset)
        while True:
            record_offset = handle.tell()
            raw = handle.readline(MAX_COWRIE_LINE_BYTES + 2)
            if not raw:
                break
            if len(raw) > MAX_COWRIE_LINE_BYTES + 1 or (len(raw) == MAX_COWRIE_LINE_BYTES + 1 and not raw.endswith(b"\n")):
                summary.failed_offset = record_offset
                summary.error = "Cowrie record exceeds the maximum line size"
                break
            if not raw.endswith(b"\n"):
                # The producer may still be writing the final JSON object.
                break
            next_offset = handle.tell()
            if not raw.strip():
                if not dry_run:
                    cursor["offset"] = next_offset
                    _save_cursor(cursor_path, cursor)
                continue
            try:
                event = parse_cowrie_record(raw.rstrip(b"\r\n"), sensor_id=sensor_id)
            except CowrieRecordError as exc:
                summary.failed_offset = record_offset
                summary.error = str(exc)
                break
            summary.records_read += 1
            summary.event_type_counts[event.event_type] += 1
            if dry_run:
                continue
            try:
                duplicate = post_event(api_url, token or "", event)
            except Exception as exc:
                summary.failed_offset = record_offset
                summary.error = str(exc)
                summary.retryable = isinstance(exc, ForwardingError) and exc.retryable
                break
            if duplicate:
                summary.duplicates += 1
            else:
                summary.accepted += 1
            cursor["offset"] = next_offset
            _save_cursor(cursor_path, cursor)
    return summary


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Safely ingest Cowrie JSON logs into the configured telemetry API")
    parser.add_argument("--log-file", type=Path, required=True)
    parser.add_argument("--api-url", required=True, help="Explicit telemetry API base origin")
    parser.add_argument("--sensor-id", required=True)
    parser.add_argument("--token-env", default="HONEYPOT_TELEMETRY_INGEST_TOKEN", help="Environment variable containing the bearer token")
    parser.add_argument("--cursor-file", type=Path, required=True)
    parser.add_argument(
        "--rotated-log-file", action="append", type=Path, default=[],
        help="Available immutable rotated Cowrie log; can be supplied more than once and is replayed before the active log",
    )
    parser.add_argument(
        "--prior-snapshot-recovered", action="store_true",
        help="The archived previous active snapshot was successfully replayed before this replacement log",
    )
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--skip-heartbeat", action="store_true", help="Heartbeat is managed by an enclosing sensor orchestrator")
    parser.add_argument(
        "--follow",
        action="store_true",
        help="Poll an append-only local log file and forward new complete lines until interrupted",
    )
    parser.add_argument("--poll-interval", type=float, default=2.0)
    parser.add_argument("--start-at-end", action="store_true", help="Create a fresh cursor at EOF and leave earlier log records unprocessed")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    token = os.getenv(args.token_env) if args.token_env else None
    if args.poll_interval < 0.25 or args.poll_interval > 60:
        print("Cowrie ingestion stopped: poll interval must be 0.25 to 60 seconds", file=sys.stderr)
        return 2
    if args.follow and args.dry_run:
        print("Cowrie ingestion stopped: --dry-run cannot be combined with --follow", file=sys.stderr)
        return 2
    if args.start_at_end and args.dry_run:
        print("Cowrie ingestion stopped: --start-at-end cannot be combined with --dry-run", file=sys.stderr)
        return 2

    totals = CowrieRunSummary(dry_run=args.dry_run)
    retry_delay = args.poll_interval
    start_at_end = args.start_at_end
    try:
        while True:
            try:
                cycle = CowrieRunSummary(dry_run=args.dry_run)
                source_files = [*args.rotated_log_file, args.log_file]
                for source_path in source_files:
                    if source_path.resolve() == args.log_file.resolve():
                        source_cursor = args.cursor_file
                        source_start_at_end = start_at_end
                        recovered_flag = args.prior_snapshot_recovered
                    else:
                        source_digest = hashlib.sha256(str(source_path.resolve()).encode("utf-8")).hexdigest()[:16]
                        source_cursor = args.cursor_file.with_name(
                            f"{args.cursor_file.name}.rotated-{source_digest}"
                        )
                        source_start_at_end = False
                        recovered_flag = False
                    current = process_file(
                        source_path, api_url=args.api_url, sensor_id=args.sensor_id,
                        token=token, cursor_path=source_cursor, dry_run=args.dry_run,
                        start_at_end=source_start_at_end,
                        prior_snapshot_recovered=recovered_flag,
                    )
                    cycle.records_read += current.records_read
                    cycle.accepted += current.accepted
                    cycle.duplicates += current.duplicates
                    cycle.event_type_counts.update(current.event_type_counts)
                    cycle.failed_offset = current.failed_offset
                    cycle.error = current.error
                    cycle.retryable = current.retryable
                    if current.rotation_recovery:
                        cycle.rotation_recovery = current.rotation_recovery
                        print(json.dumps({"rotation_recovery": current.rotation_recovery}, sort_keys=True), flush=True)
                    if current.error:
                        break
                summary = cycle
                start_at_end = False
            except Exception as exc:
                print(f"Cowrie ingestion stopped: {exc}", file=sys.stderr)
                return 2
            totals.records_read += summary.records_read
            totals.accepted += summary.accepted
            totals.duplicates += summary.duplicates
            totals.event_type_counts.update(summary.event_type_counts)
            totals.failed_offset = summary.failed_offset
            totals.error = summary.error
            totals.retryable = summary.retryable
            if summary.rotation_recovery:
                totals.rotation_recovery = summary.rotation_recovery
            if summary.error:
                print(json.dumps({
                    "records_read": summary.records_read,
                    "accepted": summary.accepted,
                    "duplicates": summary.duplicates,
                    "failed_offset": summary.failed_offset,
                    "error": summary.error,
                    "retryable": summary.retryable,
                }, sort_keys=True), flush=True)
                if not args.follow or not summary.retryable:
                    return 3 if summary.retryable else 1
                time.sleep(retry_delay)
                retry_delay = min(max(retry_delay * 2, args.poll_interval), 30.0)
                continue
            heartbeat_status = "not_sent" if args.dry_run else "unavailable"
            if args.skip_heartbeat and not args.dry_run:
                heartbeat_status = "managed_by_orchestrator"
            elif not args.dry_run:
                try:
                    _post_sensor_heartbeat(api_url=args.api_url, token=token or "", sensor_id=args.sensor_id)
                    heartbeat_status = "accepted"
                except ForwardingError as exc:
                    print(f"Cowrie sensor heartbeat unavailable: {exc}", file=sys.stderr)
            retry_delay = args.poll_interval
            print(json.dumps({
                "follow": args.follow,
                "dry_run": totals.dry_run,
                "sensor_heartbeat": heartbeat_status,
                "records_read": totals.records_read,
                "accepted": totals.accepted,
                "duplicates": totals.duplicates,
                "event_type_counts": dict(sorted(totals.event_type_counts.items())),
                "failed_offset": None,
                "error": None,
            }, sort_keys=True), flush=True)
            if not args.follow:
                return 0
            time.sleep(args.poll_interval)
    except KeyboardInterrupt:
        print(json.dumps({
            "follow": True,
            "stopped": True,
            "records_read": totals.records_read,
            "accepted": totals.accepted,
            "duplicates": totals.duplicates,
            "event_type_counts": dict(sorted(totals.event_type_counts.items())),
        }, sort_keys=True), flush=True)
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
