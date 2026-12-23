"""Opt-in event-triggered profile recomputation with privacy-minimized audit."""

from __future__ import annotations

import hashlib
import os
import time
from datetime import timedelta
from threading import Lock
from typing import Callable

from fastapi import HTTPException

from app.events.models import HoneypotEvent
from app.events.store import EventStore
from app.profiling.service import AttackerProfileService
from app.profiling.storage import SQLiteProfileStorage

DEFAULT_ANALYSIS_COOLDOWN_SECONDS = 10


def _enabled() -> bool:
    return os.getenv("HONEYPOT_AUTO_PROFILE_ENABLED", "false").strip().casefold() == "true"


def _bounded_int(name: str, default: int, low: int, high: int) -> int:
    value = os.getenv(name)
    if value is None or not value.strip():
        return default
    try:
        parsed = int(value)
    except ValueError:
        return default
    return parsed if low <= parsed <= high else default


class TelemetryProfileAutomation:
    """Recompute pseudonymous profiles only for opted-in, sufficiently observed sources.

    The task never executes telemetry or activates a recommendation. It records
    status codes and aggregate counts only; source addresses and raw event data
    are not added to its audit table.
    """

    def __init__(
        self,
        event_store: EventStore,
        profiles: AttackerProfileService,
        storage: SQLiteProfileStorage,
        *,
        on_complete: Callable[[dict], None] | None = None,
    ) -> None:
        self._events = event_store
        self._profiles = profiles
        self._storage = storage
        self._on_complete = on_complete
        self._lock = Lock()
        self._last_processed: dict[str, float] = {}

    @property
    def enabled(self) -> bool:
        return _enabled()

    def status(self) -> dict:
        return {
            "enabled": self.enabled,
            "trigger": "new accepted external telemetry event" if self.enabled else "manual operator action",
            "minimum_source_observations": _bounded_int("HONEYPOT_AUTO_PROFILE_MIN_EVENTS", 3, 3, 100),
            "minimum_source_interval_seconds": _bounded_int(
                "HONEYPOT_AUTO_PROFILE_COOLDOWN_SECONDS",
                DEFAULT_ANALYSIS_COOLDOWN_SECONDS,
                0,
                300,
            ),
            "last_run": self._storage.latest_telemetry_analysis(),
            "limitations": [
                "A configured synthetic-trained profile model is required.",
                "Analysis produces advisory profiles and pending recommendations only.",
                "Evaluation, approval, and synthetic catalog activation remain separate operator actions.",
            ],
        }

    def process_event(self, event: HoneypotEvent) -> dict | None:
        if not self.enabled or event.source != "external" or event.source_ip is None:
            return None
        event_ref = hashlib.sha256(event.event_id.encode("utf-8")).hexdigest()[:24]
        minimum = _bounded_int("HONEYPOT_AUTO_PROFILE_MIN_EVENTS", 3, 3, 100)
        window = _bounded_int("HONEYPOT_AUTO_PROFILE_WINDOW_SECONDS", 3600, 60, 86400)
        as_of = event.timestamp
        since = as_of - timedelta(seconds=window)
        matching = [
            candidate for candidate in self._events.list_events()
            if candidate.source == "external"
            and candidate.source_ip == event.source_ip
            and candidate.timestamp.tzinfo is not None
            and since <= candidate.timestamp <= as_of
        ]
        if len(matching) < minimum:
            return self._record(
                event_ref, "skipped", "minimum_observations_not_met", 0, 0, len(matching)
            )

        with self._lock:
            source_ref = hashlib.sha256(str(event.source_ip).encode("utf-8")).hexdigest()
            now = time.monotonic()
            cooldown = _bounded_int(
                "HONEYPOT_AUTO_PROFILE_COOLDOWN_SECONDS",
                DEFAULT_ANALYSIS_COOLDOWN_SECONDS,
                0,
                300,
            )
            previous_run = self._last_processed.get(source_ref)
            if cooldown and previous_run is not None and now - previous_run < cooldown:
                return self._record(
                    event_ref, "skipped", "source_cooldown_active", 0, 0, len(matching)
                )
            self._last_processed[source_ref] = now
            if len(self._last_processed) > 1000:
                oldest = sorted(self._last_processed.items(), key=lambda item: item[1])[:250]
                for old_ref, _old_time in oldest:
                    self._last_processed.pop(old_ref, None)
            try:
                profiles, recommendations = self._profiles.recompute(window)
            except HTTPException as exc:
                reason = "profile_model_unavailable" if exc.status_code == 503 else "profile_analysis_rejected"
                return self._record(event_ref, "unavailable", reason, 0, 0, len(matching))
            except Exception:
                return self._record(event_ref, "failed", "profile_analysis_failed", 0, 0, len(matching))
            return self._record(
                event_ref, "completed", None, len(profiles), recommendations, len(matching)
            )

    def _record(
        self,
        event_ref: str,
        state: str,
        reason: str | None,
        profiles_updated: int,
        recommendations_created: int,
        source_observations: int,
    ) -> dict:
        result = self._storage.record_telemetry_analysis(
            event_ref=event_ref,
            state=state,
            reason=reason,
            profiles_updated=profiles_updated,
            recommendations_created=recommendations_created,
            source_observations=source_observations,
        )
        if self._on_complete is not None:
            try:
                self._on_complete(result)
            except Exception:
                pass
        return result
