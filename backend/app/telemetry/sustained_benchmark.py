"""Sustained cursor-based telemetry benchmark for an already running sensor.

The module does not generate traffic or label a log genuine. The operator must
identify the authorized sensor/log and describe its provenance in the report.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import statistics
import time
from pathlib import Path
from typing import Callable

from app.telemetry.benchmark import _percentiles, run_benchmark


def _seed_cursor_at_end(source: str, log_path: Path, api_url: str, sensor_id: str, cursor_path: Path) -> None:
    """Create a source-compatible fresh cursor at the current log tail.

    This lets a live benchmark measure only records generated during its
    controlled workload instead of replaying historical sensor output.
    Existing cursors are never replaced.
    """
    resolved = log_path.resolve(strict=True)
    size = resolved.stat().st_size
    prefix_length = min(size, 4096)
    with resolved.open("rb") as handle:
        prefix_sha256 = hashlib.sha256(handle.read(prefix_length)).hexdigest()
    if source == "cowrie":
        cursor = {
            "version": 1, "path": str(resolved), "api_url": api_url.rstrip("/"),
            "sensor_id": sensor_id, "offset": size,
            "prefix_length": prefix_length, "prefix_sha256": prefix_sha256,
        }
    elif source == "zeek":
        cursor = {
            "path": str(resolved), "api_url": api_url.rstrip("/"),
            "sensor_id": sensor_id, "offset": size, "format": None,
            "fields": None, "types": None, "separator": "\t",
            "unset_field": "-", "empty_field": "(empty)",
            "prefix_length": prefix_length, "prefix_sha256": prefix_sha256,
        }
    else:
        cursor = {
            "version": 1, "path": str(resolved), "api_url": api_url.rstrip("/"),
            "sensor_id": sensor_id, "offset": size,
            "prefix_length": prefix_length, "prefix_sha256": prefix_sha256,
        }
    cursor_path.parent.mkdir(parents=True, exist_ok=True)
    temporary = cursor_path.with_name(cursor_path.name + ".tmp")
    temporary.write_text(json.dumps(cursor, sort_keys=True), encoding="utf-8")
    temporary.replace(cursor_path)


def run_sustained(
    source: str,
    log_path: Path,
    *,
    api_url: str,
    ingest_token: str,
    sensor_id: str,
    cursor_path: Path,
    duration_seconds: int,
    repetitions: int = 1,
    poll_seconds: float = 1.0,
    reader_token: str | None = None,
    backend_pid: int | None = None,
    max_events: int | None = None,
    start_at_end: bool = False,
    benchmark_runner: Callable = run_benchmark,
    clock: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
) -> dict:
    if not 1 <= duration_seconds <= 86_400:
        raise ValueError("duration_seconds must be between 1 and 86400")
    if not 1 <= repetitions <= 100:
        raise ValueError("repetitions must be between 1 and 100")
    if not 0.1 <= poll_seconds <= 60:
        raise ValueError("poll_seconds must be between 0.1 and 60")
    if max_events is not None and not 1 <= max_events <= 1_000_000:
        raise ValueError("max_events must be between 1 and 1000000")
    if not log_path.is_file():
        raise FileNotFoundError("sensor log path is not a regular file")
    if start_at_end:
        if cursor_path.exists():
            raise ValueError("start_at_end requires a new cursor and will not replace an existing checkpoint")
        _seed_cursor_at_end(source, log_path, api_url, sensor_id, cursor_path)

    windows: list[dict] = []
    ingestion: list[float] = []
    api_visibility: list[float] = []
    sse_delivery: list[float] = []
    wall_started = clock()
    for repetition in range(repetitions):
        rep_started = clock()
        deadline = rep_started + duration_seconds
        while clock() < deadline:
            current = benchmark_runner(
                source,
                log_path,
                api_url=api_url,
                ingest_token=ingest_token,
                sensor_id=sensor_id,
                cursor_path=cursor_path,
                reader_token=reader_token,
                backend_pid=backend_pid,
                include_samples=True,
            )
            samples = current.pop("_samples_seconds", {})
            for key, values in (
                ("ingestion", ingestion),
                ("api_visibility", api_visibility),
                ("sse_delivery", sse_delivery),
            ):
                values.extend(float(value) for value in samples.get(key, []))
            windows.append({"repetition": repetition + 1, **current})
            attempted = sum(item["records_attempted"] for item in windows)
            if current["error"] is not None:
                break
            if max_events is not None and attempted >= max_events:
                break
            remaining = deadline - clock()
            if remaining <= 0:
                break
            sleep(min(poll_seconds, remaining))
        if windows[-1]["error"] is not None:
            break

    elapsed = max(0.0, clock() - wall_started)
    attempted = sum(item["records_attempted"] for item in windows)
    accepted = sum(item["accepted"] for item in windows)
    duplicates = sum(item["confirmed_duplicates"] for item in windows)
    missing = sum(item["failed_or_unaccounted"] for item in windows)
    rates = [item["backend_resource_samples"]["mean_cpu_percent"] for item in windows
             if item["backend_resource_samples"]["mean_cpu_percent"] is not None]
    rss = [item["backend_resource_samples"]["peak_rss_bytes"] for item in windows
           if item["backend_resource_samples"]["peak_rss_bytes"] is not None]
    return {
        "schema_version": 1,
        "source_system": source,
        "sensor_id": sensor_id,
        "input_log": str(log_path.resolve()),
        "cursor_file": str(cursor_path.resolve()),
        "workload": {"requested_duration_seconds_per_repetition": duration_seconds,
                     "repetitions_requested": repetitions, "repetitions_completed": len({w["repetition"] for w in windows}),
                     "poll_interval_seconds": poll_seconds, "max_events": max_events},
        "counts": {"sensor_records_seen": attempted, "forwarded_attempts": attempted,
                   "accepted": accepted, "confirmed_duplicates": duplicates,
                   "missing_or_failed": missing,
                   "event_loss_rate": round(missing / attempted, 6) if attempted else None},
        "wall_duration_seconds": round(elapsed, 3),
        "sustained_records_per_second": round(attempted / elapsed, 3) if elapsed else None,
        "ingestion_latency": _percentiles(ingestion),
        "dashboard_api_visibility_latency": _percentiles(api_visibility),
        "dashboard_sse_delivery_latency": _percentiles(sse_delivery),
        "dashboard_render_latency": None,
        "backend_resources": {"cpu_mean_percent_across_windows": round(statistics.mean(rates), 3) if rates else None,
                              "peak_rss_bytes": max(rss) if rss else None,
                              "samples_available": len(rates)},
        "recovery_time_seconds": None,
        "windows": windows,
        "error": next((item["error"] for item in windows if item["error"]), None),
        "limitations": ["Only records observed in the selected sensor log are counted.",
                        "Sensor authenticity/provenance is operator supplied and not cryptographically attested.",
                        "UI render latency is unavailable; API and SSE latency are not browser render timing.",
                        "Empty windows do not imply sensor failure or zero loss without an independent source denominator."],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, choices=("cowrie", "zeek", "suricata"))
    parser.add_argument("--log-file", required=True, type=Path)
    parser.add_argument("--api-url", required=True)
    parser.add_argument("--sensor-id", required=True)
    parser.add_argument("--cursor-file", required=True, type=Path)
    parser.add_argument("--duration-seconds", type=int, default=60)
    parser.add_argument("--repetitions", type=int, default=1)
    parser.add_argument("--poll-seconds", type=float, default=1.0)
    parser.add_argument("--max-events", type=int)
    parser.add_argument("--start-at-end", action="store_true", help="Start a new cursor at the current log tail; only later sensor records are measured")
    parser.add_argument("--token-env", default="HONEYPOT_TELEMETRY_INGEST_TOKEN")
    parser.add_argument("--read-token-env", default="HONEYPOT_API_READ_TOKEN")
    parser.add_argument("--backend-pid", type=int)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    try:
        report = run_sustained(
            args.source, args.log_file, api_url=args.api_url,
            ingest_token=os.getenv(args.token_env, ""), sensor_id=args.sensor_id,
            cursor_path=args.cursor_file, duration_seconds=args.duration_seconds,
            repetitions=args.repetitions, poll_seconds=args.poll_seconds,
            reader_token=os.getenv(args.read_token_env) or None,
            backend_pid=args.backend_pid, max_events=args.max_events,
            start_at_end=args.start_at_end,
        )
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    rendered = json.dumps(report, indent=2, sort_keys=True)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered + "\n", encoding="utf-8")
    print(rendered)
    return 0 if report["error"] is None else 1


if __name__ == "__main__":
    raise SystemExit(main())
