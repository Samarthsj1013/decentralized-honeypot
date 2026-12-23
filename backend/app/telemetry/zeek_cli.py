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
    post_event=None,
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
    if cursor_path.exists():
        try:
            stored = json.loads(cursor_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            raise ValueError("cursor file is unreadable; inspect it before continuing") from None
        if (
            not isinstance(stored, dict)
            or stored.get("path") != str(resolved)
            or stored.get("api_url") != api_url.rstrip("/")
            or stored.get("sensor_id") != sensor_id
        ):
            raise ValueError("cursor belongs to a different log file, API, or sensor")
        cursor.update(stored)
    try:
        offset = int(cursor["offset"])
    except (KeyError, TypeError, ValueError):
        raise ValueError("cursor offset is invalid") from None
    if offset < 0 or offset > size:
        raise ValueError("log is shorter than the saved cursor; use a new cursor after verifying rotation")
    stored_prefix_length = cursor.get("prefix_length")
    if type(stored_prefix_length) is not int or not 0 <= stored_prefix_length <= 4096:
        raise ValueError("cursor log identity is invalid; inspect the cursor before continuing")
    if cursor.get("prefix_sha256") != _prefix_sha256(resolved, stored_prefix_length):
        raise ValueError("log identity changed; inspect rotation and use a new cursor")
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
    args = parser.parse_args(argv)
    try:
        _validated_api_url(args.api_url)
    except ValueError as exc:
        parser.error(str(exc))
    token = os.environ.get(args.token_env)
    if not token:
        parser.error(f"environment variable {args.token_env!r} is not set")
    cursor = args.cursor_file or args.log_file.with_name(args.log_file.name + ".cursor.json")
    try:
        sent, duplicates = process_file(
            args.log_file, api_url=args.api_url, token=token,
            sensor_id=args.sensor_id, cursor_path=cursor,
        )
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"Zeek ingestion failed: {exc}", file=sys.stderr)
        return 1
    print(f"New events accepted: {sent}; confirmed duplicates: {duplicates}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
