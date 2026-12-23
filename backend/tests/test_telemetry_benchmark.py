from datetime import datetime, timezone
from pathlib import Path

import pytest

from app.events.models import TelemetryIngestRequest
from app.telemetry import benchmark, cowrie_cli
from app.telemetry.cowrie_cli import CowrieRunSummary
from app.telemetry.benchmark import _percentiles, _validate_origin


def test_percentile_summary_reports_sample_support_and_nearest_rank_p95():
    assert _percentiles([]) == {"sample_count": 0, "median_ms": None, "p95_ms": None}
    result = _percentiles([0.001, 0.002, 0.003, 0.004, 0.005])
    assert result == {"sample_count": 5, "median_ms": 3.0, "p95_ms": 5.0}


@pytest.mark.parametrize(
    "url",
    ["http://user:password@127.0.0.1", "https://api.example/path", "http://api.example/?forward=1"],
)
def test_benchmark_requires_explicit_api_origin_without_credentials_or_paths(url):
    with pytest.raises(ValueError):
        _validate_origin(url)


def test_benchmark_accepts_local_api_origin():
    assert _validate_origin("http://127.0.0.1:8000/") == "http://127.0.0.1:8000"


def test_sse_latency_ignores_replayed_event_observed_before_request():
    monitor = benchmark._SSEMonitor("http://127.0.0.1:8000", "r" * 32)
    started = benchmark.time.perf_counter()
    monitor.observed.put(("event-1", started - 1.0))
    monitor.observed.put(("event-1", started + 0.01))

    latency = monitor.latency_for("event-1", started)

    assert latency is not None
    assert latency >= 0
    assert latency < 0.1


def test_benchmark_records_actual_ingestion_and_api_visibility_samples(tmp_path, monkeypatch):
    event = TelemetryIngestRequest(
        source_system="cowrie", sensor_id="sensor-test", external_event_id="evt-1",
        occurred_at=datetime.now(timezone.utc), event_type="cowrie_session_connected",
    )

    def fake_process(_path, *, post_event, **_kwargs):
        duplicate = post_event("http://127.0.0.1:8000", "x" * 32, event)
        assert duplicate is False
        return CowrieRunSummary(records_read=1, accepted=1)

    class Response:
        status = 201

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def read(self, _limit):
            return b'{"accepted":true,"duplicate":false,"event":{"event_id":"ledger-event-1"}}'

    class FakeOpener:
        def open(self, _request, timeout):
            assert timeout == 15
            return Response()

    monkeypatch.setattr(cowrie_cli, "process_file", fake_process)
    monkeypatch.setattr(benchmark.urllib.request, "build_opener", lambda *_args: FakeOpener())
    monkeypatch.setattr(benchmark, "_visible", lambda *_args: True)

    result = benchmark.run_benchmark(
        "cowrie", tmp_path / "cowrie.json", api_url="http://127.0.0.1:8000",
        ingest_token="i" * 32, reader_token="r" * 32,
        sensor_id="sensor-test", cursor_path=tmp_path / "cursor.json",
    )
    assert result["records_attempted"] == 1
    assert result["accepted"] == 1
    assert result["confirmed_duplicates"] == 0
    assert result["failed_or_unaccounted"] == 0
    assert result["ingestion_latency"]["sample_count"] == 1
    assert result["dashboard_api_visibility_latency"]["sample_count"] == 1
    assert result["dashboard_render_latency"] is None


@pytest.mark.parametrize(
    "source,fixture",
    [
        ("zeek", "zeek_conn.log"),
        ("suricata", "suricata_eve.jsonl"),
    ],
)
def test_benchmark_instruments_zeek_and_suricata_post_callbacks(
    tmp_path, monkeypatch, source, fixture
):
    fixture_path = Path(__file__).parent / "fixtures" / fixture
    assert fixture_path.is_file()

    class Response:
        status = 201

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def read(self, _limit):
            return b'{"accepted":true,"duplicate":false,"event":{"event_id":"evt-live"}}'

    class FakeOpener:
        calls = 0

        def open(self, _request, timeout):
            assert timeout == 15
            self.calls += 1
            return Response()

    opener = FakeOpener()
    monkeypatch.setattr(benchmark.urllib.request, "build_opener", lambda *_args: opener)
    monkeypatch.setattr(benchmark, "_visible", lambda *_args: True)

    result = benchmark.run_benchmark(
        source,
        fixture_path,
        api_url="http://127.0.0.1:8000",
        ingest_token="i" * 32,
        reader_token="r" * 32,
        sensor_id=f"sensor-{source}",
        cursor_path=tmp_path / f"{source}.cursor.json",
    )

    assert opener.calls > 0
    assert result["error"] is None
    assert result["accepted"] == opener.calls
    assert result["records_attempted"] == opener.calls
    assert result["failed_or_unaccounted"] == 0
    assert result["ingestion_latency"]["sample_count"] == opener.calls
    assert result["dashboard_api_visibility_latency"]["sample_count"] == opener.calls
