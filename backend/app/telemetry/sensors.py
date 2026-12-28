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


class SensorIngestionFailure(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    source_system: Literal["generic", "zeek", "suricata", "cowrie"]
    sensor_id: StrictStr = Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9_.:-]+$")
    status: Literal["failed"]
    error_code: Literal[
        "backend_unavailable", "invalid_record", "source_snapshot_unavailable", "adapter_failure"
    ]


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
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS telemetry_sensor_ingestion_state (
                    source_system TEXT NOT NULL,
                    sensor_id TEXT NOT NULL,
                    last_ingestion_status TEXT NOT NULL,
                    last_ingestion_at TEXT NOT NULL,
                    last_failure_at TEXT,
                    last_failure_code TEXT,
                    failure_count INTEGER NOT NULL DEFAULT 0,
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
                    "SELECT COUNT(*) FROM (SELECT source_system,sensor_id FROM telemetry_sensor_health UNION SELECT source_system,sensor_id FROM telemetry_sensor_ingestion_state)"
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
            connection.execute(
                """
                INSERT INTO telemetry_sensor_ingestion_state(
                    source_system,sensor_id,last_ingestion_status,last_ingestion_at
                ) VALUES(?,?,'healthy',?)
                ON CONFLICT(source_system,sensor_id) DO UPDATE SET
                    last_ingestion_status='healthy',last_ingestion_at=?
                """,
                (source_system, sensor_id, stamp, stamp),
            )
        return {
            "source_system": source_system,
            "sensor_id": sensor_id,
            "last_seen_at": stamp,
            "status": "recent",
            "last_ingestion_status": "healthy",
            "last_ingestion_at": stamp,
        }

    def record_ingestion_failure(self, source_system: str, sensor_id: str, error_code: str) -> dict:
        now = datetime.now(timezone.utc).isoformat()
        with self._lock, self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            exists = connection.execute(
                "SELECT 1 FROM telemetry_sensor_ingestion_state WHERE source_system=? AND sensor_id=?",
                (source_system, sensor_id),
            ).fetchone()
            if exists is None:
                count = connection.execute(
                    "SELECT COUNT(*) FROM (SELECT source_system,sensor_id FROM telemetry_sensor_health UNION SELECT source_system,sensor_id FROM telemetry_sensor_ingestion_state)"
                ).fetchone()[0]
                if count >= MAX_REGISTERED_SENSORS:
                    raise OverflowError("Sensor registry capacity reached")
            connection.execute(
                """
                INSERT INTO telemetry_sensor_ingestion_state(
                    source_system,sensor_id,last_ingestion_status,last_ingestion_at,
                    last_failure_at,last_failure_code,failure_count
                ) VALUES(?,?,'failed',?,?,?,1)
                ON CONFLICT(source_system,sensor_id) DO UPDATE SET
                    last_ingestion_status='failed',last_ingestion_at=?,
                    last_failure_at=?,last_failure_code=?,failure_count=failure_count+1
                """,
                (source_system, sensor_id, now, now, error_code, now, now, error_code),
            )
        return {
            "source_system": source_system,
            "sensor_id": sensor_id,
            "last_ingestion_status": "failed",
            "last_ingestion_at": now,
            "last_failure_at": now,
            "last_failure_code": error_code,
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
            ingestion_rows = connection.execute(
                "SELECT source_system,sensor_id,last_ingestion_status,last_ingestion_at,last_failure_at,last_failure_code,failure_count FROM telemetry_sensor_ingestion_state"
            ).fetchall()
        ingestion = {(row["source_system"], row["sensor_id"]): row for row in ingestion_rows}
        result = []
        for row in rows:
            seen = datetime.fromisoformat(row["last_seen_at"])
            age = max(0.0, (now - seen).total_seconds())
            state = ingestion.pop((row["source_system"], row["sensor_id"]), None)
            result.append({
                "source_system": row["source_system"],
                "sensor_id": row["sensor_id"],
                "last_seen_at": seen.isoformat(),
                "age_seconds": round(age, 3),
                "heartbeat_count": row["heartbeat_count"],
                "status": "recent" if seen >= cutoff else "stale",
                "last_ingestion_status": state["last_ingestion_status"] if state else "unknown",
                "last_ingestion_at": state["last_ingestion_at"] if state else None,
                "last_failure_at": state["last_failure_at"] if state else None,
                "last_failure_code": state["last_failure_code"] if state else None,
                "failure_count": state["failure_count"] if state else 0,
            })
        for (source_system, sensor_id), state in ingestion.items():
            result.append({
                "source_system": source_system,
                "sensor_id": sensor_id,
                "last_seen_at": None,
                "age_seconds": None,
                "heartbeat_count": 0,
                "status": "unknown",
                "last_ingestion_status": state["last_ingestion_status"],
                "last_ingestion_at": state["last_ingestion_at"],
                "last_failure_at": state["last_failure_at"],
                "last_failure_code": state["last_failure_code"],
                "failure_count": state["failure_count"],
            })
        result.sort(key=lambda item: (item["source_system"], item["sensor_id"]))
        return result
