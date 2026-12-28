"""Incrementally forward a Zeek conn.log to the configured telemetry API."""

from __future__ import annotations

import argparse
import codecs
import hashlib
import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from app.events.models import TelemetryIngestRequest
from app.telemetry.log_cursor import prepare_cursor
from app.telemetry.zeek_conn import iter_zeek_tsv, parse_json_record


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Prevent a configured collector from forwarding bearer credentials."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _validated_api_url(value: str) -> str:
    parsed = urlparse(value)
    if (
        parsed.scheme not in {"http", "https"}
        or not parsed.netloc
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError("API URL must be an explicit HTTP(S) URL without user info, query, or fragment")
    return value.rstrip("/")


def _save_cursor(path: Path, value: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(json.dumps(value, sort_keys=True), encoding="utf-8")
    temporary.replace(path)


def _prefix_sha256(path: Path, length: int) -> str:
    with path.open("rb") as handle:
        return hashlib.sha256(handle.read(length)).hexdigest()


def _post_event(api_url: str, token: str, event: TelemetryIngestRequest) -> bool:
    api_url = _validated_api_url(api_url)
    request = urllib.request.Request(
        api_url.rstrip("/") + "/api/v1/telemetry/ingest",
        data=event.model_dump_json().encode("utf-8"),
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
        method="POST",
    )
    try:
        opener = urllib.request.build_opener(_NoRedirectHandler())
        with opener.open(request, timeout=15) as response:
            if response.status not in {200, 201}:
                raise RuntimeError(f"telemetry API returned HTTP {response.status}")
            return response.status == 201
    except urllib.error.HTTPError as exc:
        raise RuntimeError(f"telemetry API rejected event (HTTP {exc.code})") from None
    except urllib.error.URLError as exc:
        raise RuntimeError(f"could not reach configured telemetry API: {exc.reason}") from None


def process_file(
    log_path: Path, *, api_url: str, token: str, sensor_id: str, cursor_path: Path,
    post_event=None, on_rotation=None, prior_snapshot_recovered: bool = False,
) -> tuple[int, int]:
    """Forward new records and persist a restart-safe byte cursor."""
    post = post_event or _post_event
    resolved = log_path.resolve()
    size = resolved.stat().st_size
    prefix_length = min(size, 4096)
    cursor: dict[str, Any] = {
        "path": str(resolved), "api_url": api_url.rstrip("/"),
        "sensor_id": sensor_id, "offset": 0, "format": None,
        "fields": None, "types": None, "separator": "\t",
        "unset_field": "-", "empty_field": "(empty)",
        "prefix_length": prefix_length,
        "prefix_sha256": _prefix_sha256(resolved, prefix_length),
    }
    cursor, recovery = prepare_cursor(
        cursor_path, cursor, file_size=size, prefix_length=prefix_length,
        prefix_sha256=_prefix_sha256(resolved, prefix_length),
        prefix_reader=lambda length: _prefix_sha256(resolved, length),
        identity_fields=("path", "api_url", "sensor_id"),
        prior_snapshot_recovered=prior_snapshot_recovered,
    )
    if recovery and on_rotation:
        on_rotation(recovery)
    offset = cursor["offset"]
    sent = duplicates = 0
    with resolved.open("r", encoding="utf-8", errors="strict", newline="") as handle:
        handle.seek(offset)
        while True:
            line_start = handle.tell()
            line = handle.readline()
            if not line:
                break
            line_end = handle.tell()
            if not line.endswith(("\n", "\r")):
                # The producer may still be writing this record. Retry it on
                # the next invocation instead of advancing beyond the tail.
                break
            stripped = line.rstrip("\r\n")
            if not stripped:
                cursor["offset"] = line_end
                _save_cursor(cursor_path, cursor)
                continue
            if cursor["format"] is None:
                cursor["format"] = "json" if stripped.lstrip().startswith("{") else "tsv"
            if cursor["format"] == "json":
                event = parse_json_record(stripped, sensor_id=sensor_id)
            elif stripped.startswith("#separator "):
                cursor["separator"] = codecs.decode(stripped[len("#separator "):], "unicode_escape")
                if len(cursor["separator"]) != 1:
                    raise ValueError("Zeek separator must decode to exactly one character")
                cursor["offset"] = line_end
                _save_cursor(cursor_path, cursor)
                continue
            elif stripped.startswith("#fields"):
                cursor["fields"] = stripped.split(cursor["separator"])[1:]
                cursor["offset"] = line_end
                _save_cursor(cursor_path, cursor)
                continue
            elif stripped.startswith("#types"):
                cursor["types"] = stripped.split(cursor["separator"])[1:]
                cursor["offset"] = line_end
                _save_cursor(cursor_path, cursor)
                continue
            elif stripped.startswith("#unset_field"):
                cursor["unset_field"] = stripped.split(cursor["separator"], 1)[1]
                cursor["offset"] = line_end
                _save_cursor(cursor_path, cursor)
                continue
            elif stripped.startswith("#empty_field"):
                cursor["empty_field"] = stripped.split(cursor["separator"], 1)[1]
                cursor["offset"] = line_end
                _save_cursor(cursor_path, cursor)
                continue
            elif stripped.startswith("#"):
                cursor["offset"] = line_end
                _save_cursor(cursor_path, cursor)
                continue
            else:
                parsed = list(
                    iter_zeek_tsv(
                        [line],
                        sensor_id=sensor_id,
                        fields=cursor["fields"],
                        types=cursor["types"],
                        separator=cursor["separator"],
                        unset_field=cursor["unset_field"],
                        empty_field=cursor["empty_field"],
                    )
                )
                if len(parsed) != 1:
                    raise ValueError(f"could not parse Zeek record at byte {line_start}")
                event = parsed[0]
            created = post(api_url, token, event)
            sent += int(created)
            duplicates += int(not created)
            cursor["offset"] = line_end
            _save_cursor(cursor_path, cursor)
    return sent, duplicates


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--log-file", required=True, type=Path)
    parser.add_argument("--api-url", required=True, help="Base URL of the telemetry API")
    parser.add_argument("--sensor-id", required=True)
    parser.add_argument("--token-env", required=True, help="Environment variable holding the bearer token")
    parser.add_argument("--cursor-file", type=Path, help="Restart cursor (defaults beside the log)")
    parser.add_argument("--rotated-log-file", action="append", type=Path, default=[], help="Immutable rotated log to replay before the active log")
    parser.add_argument("--prior-snapshot-recovered", action="store_true", help="A preserved previous snapshot is included for replay")
    args = parser.parse_args(argv)
    try:
        _validated_api_url(args.api_url)
    except ValueError as exc:
        parser.error(str(exc))
    token = os.environ.get(args.token_env)
    if not token:
        parser.error(f"environment variable {args.token_env!r} is not set")
    cursor = args.cursor_file or args.log_file.with_name(args.log_file.name + ".cursor.json")
    sent = duplicates = 0
    try:
        for source in [*args.rotated_log_file, args.log_file]:
            if source.resolve() == args.log_file.resolve():
                source_cursor = cursor
                recovered = args.prior_snapshot_recovered
            else:
                digest = hashlib.sha256(str(source.resolve()).encode("utf-8")).hexdigest()[:16]
                source_cursor = cursor.with_name(f"{cursor.name}.rotated-{digest}")
                recovered = False
            current_sent, current_duplicates = process_file(
                source, api_url=args.api_url, token=token,
                sensor_id=args.sensor_id, cursor_path=source_cursor,
                prior_snapshot_recovered=recovered,
                on_rotation=lambda item: print(
                    json.dumps({"rotation_recovery": item}, sort_keys=True), file=sys.stderr
                ),
            )
            sent += current_sent
            duplicates += current_duplicates
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"Zeek ingestion failed: {exc}", file=sys.stderr)
        return 1
    print(f"New events accepted: {sent}; confirmed duplicates: {duplicates}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
