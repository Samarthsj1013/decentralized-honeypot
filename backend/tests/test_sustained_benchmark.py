import json
from pathlib import Path

import pytest

from app.telemetry.sustained_benchmark import run_sustained


class Clock:
    def __init__(self):
        self.value = 0.0

    def now(self):
        return self.value

    def sleep(self, duration):
        self.value += duration


def make_window(*, accepted=1, duplicates=0, missing=0, error=None):
    attempted = accepted + duplicates + missing
    return {
        "records_attempted": attempted,
        "accepted": accepted,
        "confirmed_duplicates": duplicates,
        "failed_or_unaccounted": missing,
        "error": error,
        "backend_resource_samples": {
            "mean_cpu_percent": 2.0,
            "peak_rss_bytes": 123456,
        },
        "_samples_seconds": {
            "ingestion": [0.01, 0.03],
            "api_visibility": [0.02],
            "sse_delivery": [],
        },
    }


def test_sustained_benchmark_aggregates_actual_counts_latency_and_resources(tmp_path):
    log_path = tmp_path / "sensor.log"
    log_path.write_text("live sensor output is supplied by the operator\n", encoding="utf-8")
    clock = Clock()
    calls = []

    def run(*_args, **kwargs):
        assert kwargs["include_samples"] is True
        calls.append(1)
        return make_window(accepted=2, duplicates=1)

    report = run_sustained(
        "cowrie", log_path, api_url="http://127.0.0.1:8000", ingest_token="x" * 32,
        sensor_id="cowrie-test", cursor_path=tmp_path / "cursor.json",
        duration_seconds=1, repetitions=2, poll_seconds=1,
        benchmark_runner=run, clock=clock.now, sleep=clock.sleep,
    )

    assert len(calls) == 2
    assert report["workload"]["repetitions_completed"] == 2
    assert report["counts"] == {
        "sensor_records_seen": 6,
        "forwarded_attempts": 6,
        "accepted": 4,
        "confirmed_duplicates": 2,
        "missing_or_failed": 0,
        "event_loss_rate": 0.0,
    }
    assert report["sustained_records_per_second"] == 3.0
    assert report["ingestion_latency"] == {"sample_count": 4, "median_ms": 20.0, "p95_ms": 30.0}
    assert report["dashboard_api_visibility_latency"]["sample_count"] == 2
    assert report["dashboard_sse_delivery_latency"]["sample_count"] == 0
    assert report["backend_resources"]["peak_rss_bytes"] == 123456
    assert report["dashboard_render_latency"] is None
    assert report["recovery_time_seconds"] is None


def test_sustained_benchmark_reports_unaccounted_events_and_stops_on_adapter_error(tmp_path):
    log_path = tmp_path / "sensor.log"
    log_path.write_text("record\n", encoding="utf-8")
    clock = Clock()
    report = run_sustained(
        "zeek", log_path, api_url="http://127.0.0.1:8000", ingest_token="x" * 32,
        sensor_id="zeek-test", cursor_path=tmp_path / "cursor.json",
        duration_seconds=30, repetitions=3, benchmark_runner=lambda *_a, **_k: make_window(accepted=0, missing=2, error="adapter failed"),
        clock=clock.now, sleep=clock.sleep,
    )
    assert len(report["windows"]) == 1
    assert report["counts"]["sensor_records_seen"] == 2
    assert report["counts"]["missing_or_failed"] == 2
    assert report["counts"]["event_loss_rate"] == 1.0
    assert report["error"] == "adapter failed"


@pytest.mark.parametrize("source", ["cowrie", "zeek", "suricata"])
def test_start_at_end_seeds_a_source_compatible_cursor_without_replaying_history(tmp_path, source):
    log_path = tmp_path / f"{source}.log"
    log_path.write_text("historical sensor record\n", encoding="utf-8")
    cursor_path = tmp_path / f"{source}.cursor.json"
    clock = Clock()

    def run(*_args, **_kwargs):
        cursor = json.loads(cursor_path.read_text(encoding="utf-8"))
        assert cursor["offset"] == log_path.stat().st_size
        assert cursor["sensor_id"] == f"{source}-test"
        assert cursor["prefix_length"] == log_path.stat().st_size
        return make_window(accepted=0, duplicates=0)

    result = run_sustained(
        source, log_path, api_url="http://127.0.0.1:8000", ingest_token="x" * 32,
        sensor_id=f"{source}-test", cursor_path=cursor_path, duration_seconds=1,
        benchmark_runner=run, clock=clock.now, sleep=clock.sleep, start_at_end=True,
    )
    assert result["counts"]["sensor_records_seen"] == 0
    if source == "zeek":
        assert json.loads(cursor_path.read_text(encoding="utf-8"))["separator"] == "\t"


def test_start_at_end_never_overwrites_an_existing_cursor(tmp_path):
    log_path = tmp_path / "sensor.log"
    log_path.write_text("live output\n", encoding="utf-8")
    cursor_path = tmp_path / "cursor.json"
    cursor_path.write_text('{"offset": 1}', encoding="utf-8")
    with pytest.raises(ValueError, match="will not replace an existing checkpoint"):
        run_sustained(
            "cowrie", log_path, api_url="http://127.0.0.1:8000", ingest_token="x" * 32,
            sensor_id="cowrie-test", cursor_path=cursor_path, duration_seconds=1,
            benchmark_runner=lambda *_a, **_k: make_window(), start_at_end=True,
        )


@pytest.mark.parametrize(
    "options",
    [
        {"duration_seconds": 0},
        {"duration_seconds": 1, "repetitions": 101},
        {"duration_seconds": 1, "poll_seconds": 0.01},
        {"duration_seconds": 1, "max_events": 0},
    ],
)
def test_sustained_benchmark_rejects_out_of_range_workloads(tmp_path, options):
    log_path = tmp_path / "sensor.log"
    log_path.write_text("x", encoding="utf-8")
    with pytest.raises(ValueError):
        run_sustained(
            "cowrie", log_path, api_url="http://127.0.0.1:8000", ingest_token="x" * 32,
            sensor_id="cowrie-test", cursor_path=tmp_path / "cursor.json",
            benchmark_runner=lambda *_a, **_k: make_window(), **options,
        )
