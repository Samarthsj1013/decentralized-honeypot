
import json
import sqlite3
from pathlib import Path
from threading import Lock
from datetime import datetime, timezone
from app.honeypot.generator import GeneratedDecoy
from app.honeypot.bundles import BundleConsistencyValidator, SyntheticDecoyBundle


PROJECT_ROOT = Path(__file__).resolve().parents[3]
DATABASE_PATH = PROJECT_ROOT / "data" / "generated_decoys.sqlite3"


class GeneratedDecoyRegistry:
    """Persist generated synthetic decoys in a local SQLite database."""

    def __init__(self, database_path: Path | str = DATABASE_PATH) -> None:
        self.database_path = Path(database_path)
        self.database_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = Lock()
        self._initialize()

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.database_path, timeout=10)
        connection.row_factory = sqlite3.Row
        return connection

    def _initialize(self) -> None:
        with self._lock:
            with self._connect() as connection:
                connection.execute(
                    """
                    CREATE TABLE IF NOT EXISTS generated_decoys (
                        decoy_id TEXT PRIMARY KEY,
                        actor_id TEXT NOT NULL,
                        decoy_type TEXT NOT NULL,
                        payload TEXT NOT NULL,
                        created_at TEXT NOT NULL
                    )
                    """
                )
                connection.execute(
                    """
                    CREATE TABLE IF NOT EXISTS generated_bundles (
                        bundle_id TEXT PRIMARY KEY,
                        actor_id TEXT NOT NULL,
                        payload TEXT NOT NULL,
                        created_at TEXT NOT NULL
                    )
                    """
                )
                connection.execute(
                    """CREATE INDEX IF NOT EXISTS idx_generated_bundle_actor
                       ON generated_bundles(actor_id, created_at)"""
                )
                connection.execute(
                    """CREATE TABLE IF NOT EXISTS synthetic_decoy_deployments (
                        deployment_id TEXT PRIMARY KEY,
                        recommendation_id TEXT NOT NULL UNIQUE,
                        bundle_id TEXT NOT NULL,
                        state TEXT NOT NULL CHECK(state IN ('active','rolled_back')),
                        created_at TEXT NOT NULL,
                        updated_at TEXT NOT NULL
                    )"""
                )
                connection.execute(
                    """CREATE TABLE IF NOT EXISTS synthetic_decoy_deployment_assets (
                        deployment_id TEXT NOT NULL,
                        decoy_id TEXT NOT NULL,
                        PRIMARY KEY(deployment_id, decoy_id)
                    )"""
                )
                connection.execute(
                    """CREATE TABLE IF NOT EXISTS synthetic_decoy_deployment_audit (
                        audit_id INTEGER PRIMARY KEY AUTOINCREMENT,
                        deployment_id TEXT NOT NULL,
                        action TEXT NOT NULL,
                        actor TEXT NOT NULL,
                        created_at TEXT NOT NULL
                    )"""
                )


    def save_many(
        self,
        decoys: list[GeneratedDecoy],
    ) -> list[GeneratedDecoy]:
        now = datetime.now(timezone.utc).isoformat()

        with self._lock:
            with self._connect() as connection:
                for decoy in decoys:
                    connection.execute(
                        """
                        INSERT INTO generated_decoys (
                            decoy_id,
                            actor_id,
                            decoy_type,
                            payload,
                            created_at
                        )
                        VALUES (?, ?, ?, ?, ?)
                        ON CONFLICT(decoy_id) DO UPDATE SET
                            actor_id = excluded.actor_id,
                            decoy_type = excluded.decoy_type,
                            payload = excluded.payload
                        """,
                        (
                            decoy.decoy_id,
                            decoy.actor_id,
                            decoy.decoy_type,
                            json.dumps(decoy.model_dump()),
                            now,
                        ),
                    )

        return decoys

    def save_bundle(
        self,
        bundle: SyntheticDecoyBundle,
        decoys: list[GeneratedDecoy],
    ) -> bool:
        """Atomically persist a validated bundle and its listable decoys.

        Returns False for an identical already stored bundle. ID collisions
        with different content are rejected rather than overwriting records.
        """
        validation = BundleConsistencyValidator().validate(bundle)
        if not validation.valid:
            raise ValueError(
                "Invalid synthetic bundle: "
                + ", ".join(issue.code for issue in validation.issues)
            )
        if any(decoy.actor_id != bundle.actor_id for decoy in decoys):
            raise ValueError("Bundle decoys must belong to the bundle actor")

        payload = bundle.model_dump_json()
        now = datetime.now(timezone.utc).isoformat()
        with self._lock, self._connect() as connection:
            existing = connection.execute(
                "SELECT payload FROM generated_bundles WHERE bundle_id = ?",
                (bundle.bundle_id,),
            ).fetchone()
            if existing is not None:
                stored = SyntheticDecoyBundle.model_validate_json(existing["payload"])
                if stored.model_dump(mode="json") != bundle.model_dump(mode="json"):
                    raise ValueError("Bundle ID already exists with different content")
                for decoy in decoys:
                    row = connection.execute(
                        "SELECT payload FROM generated_decoys WHERE decoy_id = ?",
                        (decoy.decoy_id,),
                    ).fetchone()
                    candidate_payload = json.dumps(decoy.model_dump())
                    if row is None:
                        connection.execute(
                            """INSERT INTO generated_decoys
                               (decoy_id, actor_id, decoy_type, payload, created_at)
                               VALUES (?, ?, ?, ?, ?)""",
                            (decoy.decoy_id, decoy.actor_id, decoy.decoy_type,
                             candidate_payload, now),
                        )
                    elif json.loads(row["payload"]) != decoy.model_dump():
                        raise ValueError(
                            "Bundle asset ID already exists with different content"
                        )
                return False

            connection.execute(
                "INSERT INTO generated_bundles(bundle_id, actor_id, payload, created_at) "
                "VALUES (?, ?, ?, ?)",
                (bundle.bundle_id, bundle.actor_id, payload, now),
            )
            for decoy in decoys:
                connection.execute(
                    """INSERT INTO generated_decoys
                       (decoy_id, actor_id, decoy_type, payload, created_at)
                       VALUES (?, ?, ?, ?, ?)""",
                    (decoy.decoy_id, decoy.actor_id, decoy.decoy_type,
                     json.dumps(decoy.model_dump()), now),
                )
        return True

    def activate_synthetic_deployment(
        self,
        *,
        deployment_id: str,
        recommendation_id: str,
        bundle: SyntheticDecoyBundle,
        decoys: list[GeneratedDecoy],
    ) -> tuple[dict, bool]:
        """Atomically add validated assets to the local synthetic decoy catalog."""
        validation = BundleConsistencyValidator().validate(bundle)
        if not validation.valid or any(item.actor_id != bundle.actor_id for item in decoys):
            raise ValueError("Deployment requires a valid synthetic bundle and matching assets")
        now = datetime.now(timezone.utc).isoformat()
        with self._lock, self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT deployment_id,bundle_id,state,created_at,updated_at "
                "FROM synthetic_decoy_deployments WHERE recommendation_id=?",
                (recommendation_id,),
            ).fetchone()
            if row is not None:
                deployment = self._deployment_dict(connection, row["deployment_id"])
                if row["state"] != "active":
                    raise ValueError("A rolled-back recommendation cannot be reactivated")
                return deployment, False

            existing_bundle = connection.execute(
                "SELECT payload FROM generated_bundles WHERE bundle_id=?", (bundle.bundle_id,)
            ).fetchone()
            if existing_bundle is None:
                connection.execute(
                    "INSERT INTO generated_bundles(bundle_id,actor_id,payload,created_at) VALUES(?,?,?,?)",
                    (bundle.bundle_id, bundle.actor_id, bundle.model_dump_json(), now),
                )
            elif SyntheticDecoyBundle.model_validate_json(existing_bundle["payload"]).model_dump(mode="json") != bundle.model_dump(mode="json"):
                raise ValueError("Bundle ID already exists with different content")

            for decoy in decoys:
                payload = json.dumps(decoy.model_dump())
                old = connection.execute(
                    "SELECT payload FROM generated_decoys WHERE decoy_id=?", (decoy.decoy_id,)
                ).fetchone()
                if old is not None and json.loads(old["payload"]) != decoy.model_dump():
                    raise ValueError("Generated asset ID already exists with different content")
                if old is None:
                    connection.execute(
                        "INSERT INTO generated_decoys(decoy_id,actor_id,decoy_type,payload,created_at) VALUES(?,?,?,?,?)",
                        (decoy.decoy_id, decoy.actor_id, decoy.decoy_type, payload, now),
                    )

            connection.execute(
                "INSERT INTO synthetic_decoy_deployments VALUES(?,?,?,?,?,?)",
                (deployment_id, recommendation_id, bundle.bundle_id, "active", now, now),
            )
            connection.executemany(
                "INSERT INTO synthetic_decoy_deployment_assets(deployment_id,decoy_id) VALUES(?,?)",
                [(deployment_id, decoy.decoy_id) for decoy in decoys],
            )
            connection.execute(
                "INSERT INTO synthetic_decoy_deployment_audit(deployment_id,action,actor,created_at) VALUES(?,?,?,?)",
                (deployment_id, "activated_in_local_synthetic_catalog", "local_admin", now),
            )
            return self._deployment_dict(connection, deployment_id), True

    @staticmethod
    def _deployment_dict(connection: sqlite3.Connection, deployment_id: str) -> dict:
        row = connection.execute(
            "SELECT deployment_id,recommendation_id,bundle_id,state,created_at,updated_at "
            "FROM synthetic_decoy_deployments WHERE deployment_id=?",
            (deployment_id,),
        ).fetchone()
        if row is None:
            raise ValueError("Synthetic deployment was not found")
        assets = connection.execute(
            "SELECT decoy_id FROM synthetic_decoy_deployment_assets WHERE deployment_id=? ORDER BY decoy_id",
            (deployment_id,),
        ).fetchall()
        audit = connection.execute(
            "SELECT action,actor,created_at FROM synthetic_decoy_deployment_audit WHERE deployment_id=? ORDER BY audit_id",
            (deployment_id,),
        ).fetchall()
        return {
            **dict(row),
            "decoy_ids": [asset[0] for asset in assets],
            "audit": [dict(item) for item in audit],
            "activation_scope": "local synthetic decoy catalog only; no listener or network service is started",
        }

    def rollback_synthetic_deployment(self, deployment_id: str) -> dict:
        now = datetime.now(timezone.utc).isoformat()
        with self._lock, self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT state FROM synthetic_decoy_deployments WHERE deployment_id=?",
                (deployment_id,),
            ).fetchone()
            if row is None:
                raise KeyError("Synthetic deployment not found")
            if row["state"] == "active":
                connection.execute(
                    "UPDATE synthetic_decoy_deployments SET state='rolled_back',updated_at=? WHERE deployment_id=?",
                    (now, deployment_id),
                )
                connection.execute(
                    "INSERT INTO synthetic_decoy_deployment_audit(deployment_id,action,actor,created_at) VALUES(?,?,?,?)",
                    (deployment_id, "rolled_back_from_local_synthetic_catalog", "local_admin", now),
                )
            return self._deployment_dict(connection, deployment_id)

    def list_synthetic_deployments(self, limit: int = 100) -> list[dict]:
        with self._lock, self._connect() as connection:
            rows = connection.execute(
                "SELECT deployment_id FROM synthetic_decoy_deployments ORDER BY created_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
            return [self._deployment_dict(connection, row[0]) for row in rows]

    def record_deployment_runtime_action(
        self, deployment_id: str, action: str, *, actor: str = "local_admin"
    ) -> dict:
        """Append an allowlisted lifecycle audit entry for an existing deployment."""
        allowed_actions = {
            "loopback_service_started", "loopback_service_stopped",
            "loopback_interaction_collected", "loopback_emergency_shutdown",
        }
        if action not in allowed_actions or actor not in {"local_admin", "loopback_client"}:
            raise ValueError("Invalid deployment audit action")
        now = datetime.now(timezone.utc).isoformat()
        with self._lock, self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            exists = connection.execute(
                "SELECT 1 FROM synthetic_decoy_deployments WHERE deployment_id=? AND state='active'",
                (deployment_id,),
            ).fetchone()
            if exists is None:
                raise KeyError("Active deployment not found")
            connection.execute(
                "INSERT INTO synthetic_decoy_deployment_audit(deployment_id,action,actor,created_at) VALUES(?,?,?,?)",
                (deployment_id, action, actor, now),
            )
            return self._deployment_dict(connection, deployment_id)

    def get_bundle(self, bundle_id: str) -> SyntheticDecoyBundle | None:
        with self._lock, self._connect() as connection:
            row = connection.execute(
                "SELECT payload FROM generated_bundles WHERE bundle_id = ?",
                (bundle_id,),
            ).fetchone()
        return None if row is None else SyntheticDecoyBundle.model_validate_json(row["payload"])

    def list_bundles(self, actor_id: str | None = None) -> list[SyntheticDecoyBundle]:
        with self._lock, self._connect() as connection:
            if actor_id is None:
                rows = connection.execute(
                    "SELECT payload FROM generated_bundles ORDER BY rowid"
                ).fetchall()
            else:
                rows = connection.execute(
                    "SELECT payload FROM generated_bundles WHERE actor_id = ? ORDER BY rowid",
                    (actor_id,),
                ).fetchall()
        return [SyntheticDecoyBundle.model_validate_json(row["payload"]) for row in rows]


    def list_all(self) -> list[GeneratedDecoy]:
        with self._lock:
            with self._connect() as connection:
                rows = connection.execute(
                    """
                    SELECT d.payload
                    FROM generated_decoys d
                    WHERE NOT EXISTS (
                        SELECT 1 FROM synthetic_decoy_deployment_assets a
                        JOIN synthetic_decoy_deployments x ON x.deployment_id=a.deployment_id
                        WHERE a.decoy_id=d.decoy_id AND x.state='rolled_back'
                    )
                    ORDER BY d.rowid
                    """
                ).fetchall()

        return [
            GeneratedDecoy.model_validate(json.loads(row["payload"]))
            for row in rows
        ]

    def get(self, decoy_id: str) -> GeneratedDecoy | None:
        with self._lock:
            with self._connect() as connection:
                row = connection.execute(
                    """
                    SELECT payload
                    FROM generated_decoys
                    WHERE decoy_id = ?
                      AND NOT EXISTS (
                        SELECT 1 FROM synthetic_decoy_deployment_assets a
                        JOIN synthetic_decoy_deployments x ON x.deployment_id=a.deployment_id
                        WHERE a.decoy_id=generated_decoys.decoy_id AND x.state='rolled_back'
                      )
                    """,
                    (decoy_id,),
                ).fetchone()

        if row is None:
            return None

        return GeneratedDecoy.model_validate(json.loads(row["payload"]))


generated_decoy_registry = GeneratedDecoyRegistry()
