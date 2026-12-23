"""Measure an adapter's actual ingestion run from a sensor log.

The tool consumes one cursor-delimited log batch through the existing adapter
and API. It reports measured API request and persisted-event visibility times;
it does not describe those as browser-render latency or real-world throughput.
"""

from __future__ import annotations

import argparse
import json
import os
import queue
import statistics
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import urlsplit

from app.telemetry import cowrie_cli, suricata_cli, zeek_cli


def _percentiles(values: list[float]) -> dict:
    ordered = sorted(values)
    if not ordered:
        return {"sample_count": 0, "median_ms": None, "p95_ms": None}
    # Nearest-rank p95; median is the conventional sample median.
    rank = max(1, int((0.95 * len(ordered) + 0.999999)))
    return {
        "sample_count": len(ordered),
        "median_ms": round(statistics.median(ordered) * 1000, 3),
        "p95_ms": round(ordered[rank - 1] * 1000, 3),
    }


def _validate_origin(value: str) -> str:
    parsed = urlsplit(value)
    if (parsed.scheme not in {"http", "https"} or not parsed.hostname
            or parsed.username or parsed.password or parsed.query or parsed.fragment):
        raise ValueError("API URL must be an explicit HTTP(S) origin without credentials or query")
    if parsed.path not in {"", "/"}:
        raise ValueError("API URL must be the API origin, without a path")
    return value.rstrip("/")


def _visible(api_url: str, token: str, event_id: str) -> bool:
    request = urllib.request.Request(
        f"{api_url}/api/v1/events/{event_id}",
        headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
    )
    try:
        with urllib.request.urlopen(request, timeout=3) as response:
            return response.status == 200
    except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError):
        return False


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, message, headers, new_url):
        return None


class _SSEMonitor:
    """Observe event IDs from the existing stream without storing payloads."""

    def __init__(self, api_url: str, token: str):
        self.api_url = api_url
        self.token = token
        self.stop_event = threading.Event()
        self.connected = threading.Event()
        self.observed: queue.Queue[tuple[str, float]] = queue.Queue(maxsize=10_000)
        self._response = None
        self.thread = threading.Thread(target=self._run, name="dahin-benchmark-sse", daemon=True)

    def start(self) -> None:
        self.thread.start()
        self.connected.wait(timeout=4)

    def _run(self) -> None:
        request = urllib.request.Request(
            self.api_url + "/api/v1/telemetry/stream",
            headers={"Authorization": f"Bearer {self.token}", "Accept": "text/event-stream"},
        )
        try:
            self._response = urllib.request.urlopen(request, timeout=30)
            self.connected.set()
            current_id = None
            while not self.stop_event.is_set():
                line = self._response.readline()
                if not line:
                    break
                if line.startswith(b"id: "):
                    current_id = line[4:].strip().decode("utf-8", "ignore")[:100]
                elif line in {b"\n", b"\r\n"} and current_id:
                    try:
                        self.observed.put_nowait((current_id, time.perf_counter()))
                    except queue.Full:
                        pass
                    current_id = None
        except Exception:
            pass
        finally:
            self.connected.set()

    def latency_for(self, event_id: str, started: float, timeout: float = 2.0) -> float | None:
        deadline = time.perf_counter() + timeout
        while time.perf_counter() < deadline:
            try:
                observed_id, observed_at = self.observed.get(timeout=min(0.05, deadline - time.perf_counter()))
            except queue.Empty:
                continue
            if observed_id == event_id:
                # The stream can replay an already-persisted event when it
                # connects. That is not delivery caused by this request.
                if observed_at < started:
                    continue
                return observed_at - started
        return None

    def close(self) -> None:
        self.stop_event.set()
        if self._response is not None:
            self._response.close()
        self.thread.join(timeout=1)


def run_benchmark(
    source: str, log_path: Path, *, api_url: str, ingest_token: str,
    sensor_id: str, cursor_path: Path, reader_token: str | None = None,
    backend_pid: int | None = None, include_samples: bool = False,
) -> dict:
    api_url = _validate_origin(api_url)
    if len(ingest_token.encode("utf-8")) < 32:
        raise ValueError("ingestion token must contain at least 32 bytes")
    if source not in {"cowrie", "zeek", "suricata"}:
        raise ValueError("source must be cowrie, zeek, or suricata")

    module = {"cowrie": cowrie_cli, "zeek": zeek_cli, "suricata": suricata_cli}[source]
    latencies: list[float] = []
    visibility_latencies: list[float] = []
    sse_latencies: list[float] = []
    accepted = duplicates = attempts = failed = 0
    resource_sampler = None
    if backend_pid is not None:
        try:
            import psutil
            resource_sampler = psutil.Process(backend_pid)
            resource_sampler.cpu_percent(interval=None)
        except (ImportError, OSError, ValueError):
            resource_sampler = None
    cpu_samples: list[float] = []
    rss_samples: list[int] = []
    started = time.perf_counter()
    sse_monitor = None
    if reader_token:
        sse_monitor = _SSEMonitor(api_url, reader_token)
        sse_monitor.start()

    opener = urllib.request.build_opener(_NoRedirect())

    def post_as_created(url: str, token: str, event, *, cowrie_contract: bool = False):
        nonlocal accepted, duplicates, attempts, failed
        request_started = time.perf_counter()
        attempts += 1
        try:
            request = urllib.request.Request(
                url.rstrip("/") + "/api/v1/telemetry/ingest",
                data=event.model_dump_json().encode("utf-8"),
                headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
                method="POST",
            )
            with opener.open(request, timeout=15) as response:
                status = response.status
                payload = json.loads(response.read(32769).decode("utf-8"))
            created = status == 201 and payload.get("accepted") is True
            duplicate = status == 200 and payload.get("duplicate") is True
            if not created and not duplicate:
                raise RuntimeError(f"telemetry API returned unexpected HTTP {status}")
        except Exception:
            failed += 1
            latencies.append(time.perf_counter() - request_started)
            raise
        elapsed = time.perf_counter() - request_started
        latencies.append(elapsed)
        if created:
            accepted += 1
        else:
            duplicates += 1
        event_id = payload.get("event", {}).get("event_id")
        # Duplicate responses do not represent a new event broadcast. Only
        # measure SSE delivery for an event accepted during this request.
        if created and sse_monitor is not None and isinstance(event_id, str):
            delivery = sse_monitor.latency_for(event_id, request_started)
            if delivery is not None:
                sse_latencies.append(delivery)
        if reader_token and isinstance(event_id, str):
            visible_started = request_started
            deadline = time.perf_counter() + 2.0
            while time.perf_counter() < deadline:
                if _visible(url, reader_token, event_id):
                    visibility_latencies.append(time.perf_counter() - visible_started)
                    break
                time.sleep(0.025)
        if resource_sampler is not None:
            try:
                cpu_samples.append(float(resource_sampler.cpu_percent(interval=None)))
                rss_samples.append(int(resource_sampler.memory_info().rss))
            except (OSError, ValueError):
                pass
        return duplicate if cowrie_contract else created

    try:
        if source == "cowrie":
            def cowrie_post(url, token, event):
                return post_as_created(url, token, event, cowrie_contract=True)
            result = module.process_file(
                log_path, api_url=api_url, token=ingest_token, sensor_id=sensor_id,
                cursor_path=cursor_path, post_event=cowrie_post,
            )
            accepted, duplicates = result.accepted, result.duplicates
            attempted_records = result.records_read
            post_failures = failed
            failed = int(result.error is not None)
            error = result.error
            if error is not None and post_failures == 0 and result.failed_offset is not None:
                attempted_records += int(result.failed_offset is not None)
        elif source == "zeek":
            new_count, duplicate_count = module.process_file(
                log_path, api_url=api_url, token=ingest_token,
                sensor_id=sensor_id, cursor_path=cursor_path,
                post_event=post_as_created,
            )
            accepted, duplicates = new_count, duplicate_count
            attempted_records = accepted + duplicates
            error = None
        else:
            result = module.process_file(
                log_path, api_url=api_url, token=ingest_token,
                sensor_id=sensor_id, cursor_path=cursor_path,
                post_event=post_as_created,
            )
            accepted, duplicates = result.accepted, result.duplicates
            attempted_records = result.records_read
            error = result.error
            post_failures = failed
            failed = int(error is not None)
            if error is not None and post_failures == 0 and result.failed_offset is not None:
                attempted_records += int(result.failed_offset is not None)
    except Exception as exc:
        error = f"{type(exc).__name__}: {str(exc)[:240]}"
        failed = max(failed, 1)
        attempted_records = attempts
    finally:
        if sse_monitor is not None:
            sse_monitor.close()
    elapsed = time.perf_counter() - started
    total_attempted = max(attempted_records, accepted + duplicates + failed)
    missing = max(failed, attempted_records - accepted - duplicates)
    # Avoid reporting CPU percent as server usage if the PID was not supplied.
    report = {
        "source_system": source,
        "sensor_id": sensor_id,
        "input_log": str(log_path.resolve()),
        "cursor_file": str(cursor_path.resolve()),
        "records_attempted": total_attempted,
        "accepted": accepted,
        "confirmed_duplicates": duplicates,
        "failed_or_unaccounted": missing,
        "event_loss_rate": (
            round(missing / total_attempted, 6) if total_attempted else None
        ),
        "elapsed_seconds": round(elapsed, 6),
        "throughput_records_per_second": round(attempted_records / elapsed, 3) if elapsed else None,
        "ingestion_latency": _percentiles(latencies),
        "dashboard_api_visibility_latency": _percentiles(visibility_latencies),
        "dashboard_sse_delivery_latency": _percentiles(sse_latencies),
        "dashboard_render_latency": None,
        "backend_resource_samples": {
            "pid": backend_pid,
            "cpu_percent_samples": len(cpu_samples),
            "mean_cpu_percent": round(statistics.mean(cpu_samples), 3) if cpu_samples else None,
            "peak_rss_bytes": max(rss_samples) if rss_samples else None,
            "unavailable_reason": None if cpu_samples or rss_samples else "psutil/backend PID unavailable or no samples",
        },
        "visibility_unavailable_reason": None if visibility_latencies else (
            "read token omitted or event API visibility was not observed"
        ),
        "error": error,
        "measurements_note": "One cursor-delimited input batch; throughput is not a sustained-load result. Visibility is not browser rendering.",
    }
    if include_samples:
        report["_samples_seconds"] = {
            "ingestion": latencies,
            "api_visibility": visibility_latencies,
            "sse_delivery": sse_latencies,
        }
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, choices=("cowrie", "zeek", "suricata"))
    parser.add_argument("--log-file", required=True, type=Path)
    parser.add_argument("--api-url", required=True, help="API origin; no path")
    parser.add_argument("--sensor-id", required=True)
    parser.add_argument("--cursor-file", required=True, type=Path)
    parser.add_argument("--token-env", default="HONEYPOT_TELEMETRY_INGEST_TOKEN")
    parser.add_argument("--read-token-env", default="HONEYPOT_API_READ_TOKEN")
    parser.add_argument("--backend-pid", type=int)
    args = parser.parse_args(argv)
    try:
        report = run_benchmark(
            args.source, args.log_file, api_url=args.api_url,
            ingest_token=os.getenv(args.token_env, ""), sensor_id=args.sensor_id,
            cursor_path=args.cursor_file,
            reader_token=os.getenv(args.read_token_env) or None,
            backend_pid=args.backend_pid,
        )
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report["error"] is None else 1


if __name__ == "__main__":
    raise SystemExit(main())
