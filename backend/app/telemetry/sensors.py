"""Small persistent registry of authenticated sensor heartbeats."""

from __future__ import annotations

import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from threading import Lock
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, StrictStr


BACKEND_ROOT = Path(__file__).resolve().parents[2]
DATABASE_PATH = BACKEND_ROOT / "data" / "telemetry_sensors.sqlite3"
MAX_REGISTERED_SENSORS = 128
DEFAULT_STALE_AFTER_SECONDS = 30


class SensorHeartbeat(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    source_system: Literal["generic", "zeek", "suricata", "cowrie"]
    sensor_id: StrictStr = Field(
        min_length=1,
        max_length=64,
        pattern=r"^[A-Za-z0-9_.:-]+$",
    )


class SQLiteSensorHealthStorage:
    """Persist last authenticated report time, never raw telemetry or secrets."""

    def __init__(self, database_path: str | Path = DATABASE_PATH) -> None:
        self.database_path = Path(database_path)
        self.database_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = Lock()
        with self._connect() as connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS telemetry_sensor_health (
                    source_system TEXT NOT NULL,
                    sensor_id TEXT NOT NULL,
                    last_seen_at TEXT NOT NULL,
                    heartbeat_count INTEGER NOT NULL DEFAULT 1,
                    PRIMARY KEY (source_system, sensor_id)
                )
                """
            )

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(str(self.database_path), timeout=10)
        connection.row_factory = sqlite3.Row
        return connection

    def record_heartbeat(self, source_system: str, sensor_id: str) -> dict:
        now = datetime.now(timezone.utc)
        stamp = now.isoformat()
        with self._lock, self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            exists = connection.execute(
                "SELECT 1 FROM telemetry_sensor_health WHERE source_system=? AND sensor_id=?",
                (source_system, sensor_id),
            ).fetchone()
            if exists is None:
                count = connection.execute(
                    "SELECT COUNT(*) FROM telemetry_sensor_health"
                ).fetchone()[0]
                if count >= MAX_REGISTERED_SENSORS:
                    raise OverflowError("Sensor registry capacity reached")
                connection.execute(
                    "INSERT INTO telemetry_sensor_health(source_system,sensor_id,last_seen_at,heartbeat_count) VALUES(?,?,?,1)",
                    (source_system, sensor_id, stamp),
                )
            else:
                connection.execute(
                    "UPDATE telemetry_sensor_health SET last_seen_at=?,heartbeat_count=heartbeat_count+1 WHERE source_system=? AND sensor_id=?",
                    (stamp, source_system, sensor_id),
                )
        return {
            "source_system": source_system,
            "sensor_id": sensor_id,
            "last_seen_at": stamp,
            "status": "recent",
        }

    def list_sensors(
        self,
        *,
        stale_after_seconds: int = DEFAULT_STALE_AFTER_SECONDS,
    ) -> list[dict]:
        now = datetime.now(timezone.utc)
        cutoff = now - timedelta(seconds=stale_after_seconds)
        with self._lock, self._connect() as connection:
            rows = connection.execute(
                "SELECT source_system,sensor_id,last_seen_at,heartbeat_count FROM telemetry_sensor_health ORDER BY source_system,sensor_id"
            ).fetchall()
        result = []
        for row in rows:
            seen = datetime.fromisoformat(row["last_seen_at"])
            age = max(0.0, (now - seen).total_seconds())
            result.append({
                "source_system": row["source_system"],
                "sensor_id": row["sensor_id"],
                "last_seen_at": seen.isoformat(),
                "age_seconds": round(age, 3),
                "heartbeat_count": row["heartbeat_count"],
                "status": "recent" if seen >= cutoff else "stale",
            })
        return result
