import socket
from datetime import datetime, timezone
from http.client import HTTPConnection

from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.api import routes
from app.events.models import InteractionRequest
from app.events.store import EventStore
from app.honeypot.deployment import SyntheticDeceptionActivationService
from app.honeypot.registry import GeneratedDecoyRegistry
from app.honeypot.service import HoneypotService
from app.ledger.service import EventLedger
from app.ledger.storage import SQLiteLedgerStorage
from app.profiling.models import (
    AttackerBehaviorProfile,
    RecommendationEvaluation,
    SafetyChecks,
)
from app.profiling.service import AttackerProfileService
from app.profiling.storage import SQLiteProfileStorage
from app.security import authorize_api_request


class _Workflow:
    def __init__(self, honeypot):
        self.honeypot = honeypot

    def record_interaction(self, decoy_id, interaction):
        return self.honeypot.record_interaction(decoy_id, interaction)


def _approved_recommendation(profile_storage):
    now = datetime.now(timezone.utc)
    profile = AttackerBehaviorProfile(
        profile_id="profile-runtime-api-001", source_ref="b" * 64,
        first_observed=now, last_observed=now, observation_count=3,
        observation_window_seconds=3600,
        feature_schema_name="decentralized_honeypot.attacker_behavior_features",
        feature_schema_version=1, features={"event_count": 3, "failed_auth_count": 3},
        classification="authentication_probing", model_vote_fraction=0.8,
        anomaly_index=0.7, anomaly_index_method="synthetic_baseline_percentile",
        cluster=1, evidence_indicators=["failed authentication events observed"],
        influential_features={}, model_version="attacker-profile-synthetic-v1",
    )
    profile_storage.upsert_profile(profile)
    evaluation = RecommendationEvaluation(
        outcome="passed", evaluated_at=now,
        evaluation_kind="isolated_synthetic_workflow_validation",
        measured_scenarios=["credential_probing"], expected_scenario="credential_probing",
        expected_scenario_covered=True, runs_requested=1, completed_runs=1,
        failed_runs=0, incomplete_runs=0, interactions_attempted=1,
        interactions_recorded=1, event_recording_rate=1.0, generated_decoys=1,
        bundle_validation_failures=0, elapsed_seconds=0.1,
        synthetic_interaction_opportunities=1, telemetry_coverage="Synthetic workflow only",
        false_positive_risk="Unavailable",
        safety_checks=SafetyChecks(
            synthetic_assets_only=True, no_command_execution=True,
            no_public_deployment=True, no_automatic_blocking=True,
            bundle_validation_passed=True, simulation_runs_complete=True,
            event_recording_complete=True, evidence_sufficient=True,
            expected_scenario_covered=True,
        ), limitations=["Test-only evaluation."],
    )
    recommendation = AttackerProfileService._recommendation(profile).model_copy(
        update={"status": "approved", "evaluation": evaluation}
    )
    profile_storage.add_recommendation(recommendation)
    return recommendation


def _free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def test_api_requires_admin_and_passed_approved_deployment_for_loopback_service(tmp_path, monkeypatch):
    monkeypatch.setenv("HONEYPOT_ENV", "development")
    monkeypatch.setenv("HONEYPOT_API_READ_TOKEN", "read-token-runtime-test-0000000000000001")
    monkeypatch.setenv("HONEYPOT_API_ADMIN_TOKEN", "admin-token-runtime-test-0000000000000002")
    monkeypatch.setenv("HONEYPOT_LOCAL_DECOY_ENABLED", "true")
    monkeypatch.setenv("HONEYPOT_LOOPBACK_DECOY_PORT", str(_free_port()))

    profile_storage = SQLiteProfileStorage(tmp_path / "profiles.sqlite3")
    recommendation = _approved_recommendation(profile_storage)
    registry = GeneratedDecoyRegistry(tmp_path / "decoys.sqlite3")
    events = EventStore()
    honeypot = HoneypotService(
        events, EventLedger(SQLiteLedgerStorage(tmp_path / "ledger.sqlite3")), registry
    )
    activation = SyntheticDeceptionActivationService(profile_storage, registry, honeypot)
    deployment = activation.activate(recommendation.recommendation_id)

    monkeypatch.setattr(routes, "generated_decoy_registry", registry)
    monkeypatch.setattr(routes, "honeypot_service", honeypot)
    monkeypatch.setattr(routes, "deception_activation_service", activation)
    monkeypatch.setattr(routes, "event_store", events)
    monkeypatch.setattr(routes, "interaction_workflow", _Workflow(honeypot))
    monkeypatch.setattr(routes, "loopback_decoy_runtime", None)

    app = FastAPI()
    app.middleware("http")(authorize_api_request)
    app.include_router(routes.router)
    with TestClient(app) as client:
        service_path = f"/api/v1/decoys/deployments/{deployment['deployment_id']}/service/activate"
        assert client.post(service_path).status_code == 401
        assert client.post(
            service_path,
            headers={"Authorization": "Bearer read-token-runtime-test-0000000000000001"},
        ).status_code == 403
        activated = client.post(
            service_path,
            headers={"Authorization": "Bearer admin-token-runtime-test-0000000000000002"},
        )
        assert activated.status_code == 200
        listener = activated.json()
        assert listener["bind_host"] == "127.0.0.1"
        assert listener["state"] == "active"
        assert listener["health"] == "healthy"
        assert listener["catalog_state"] == "active"

        deployments_response = client.get(
            "/api/v1/decoys/deployments",
            headers={"Authorization": "Bearer admin-token-runtime-test-0000000000000002"},
        )
        assert deployments_response.status_code == 200
        actual_service = deployments_response.json()["items"][0]["actual_service"]
        assert actual_service["state"] == "active"
        assert actual_service["bind_host"] == "127.0.0.1"

        listed = client.get(
            "/api/v1/decoys/services",
            headers={"Authorization": "Bearer admin-token-runtime-test-0000000000000002"},
        )
        assert listed.status_code == 200
        assert listed.json()["items"][0]["deployment_id"] == deployment["deployment_id"]

        connection = HTTPConnection("127.0.0.1", listener["port"], timeout=3)
        connection.request("GET", "/healthz")
        health = connection.getresponse()
        assert health.status == 200
        assert health.read() == b"ok\n"
        connection.close()

        connection = HTTPConnection("127.0.0.1", listener["port"], timeout=3)
        connection.request("GET", "/")
        response = connection.getresponse()
        page = response.read()
        connection.close()
        assert response.status == 200
        assert b"Simulation-only synthetic asset." in page
        assert b"DISABLED_SYNTHETIC" in page
        assert b"Synthetic Employee" in page

        events_response = client.get(
            "/api/v1/events",
            headers={"Authorization": "Bearer read-token-runtime-test-0000000000000001"},
        )
        assert events_response.status_code == 200
        assert len(events_response.json()) == 1
        assert events_response.json()[0]["action"] == "read"

        stopped = client.post(
            "/api/v1/decoys/services/emergency-shutdown",
            headers={"Authorization": "Bearer admin-token-runtime-test-0000000000000002"},
        )
        assert stopped.json() == {"stopped": 1}
        deployments_after_shutdown = client.get(
            "/api/v1/decoys/deployments",
            headers={"Authorization": "Bearer admin-token-runtime-test-0000000000000002"},
        )
        assert deployments_after_shutdown.json()["items"][0]["state"] == "active"
        assert deployments_after_shutdown.json()["items"][0]["actual_service"]["state"] == "stopped"
        rolled_back = client.post(
            f"/api/v1/decoys/deployments/{deployment['deployment_id']}/rollback",
            headers={"Authorization": "Bearer admin-token-runtime-test-0000000000000002"},
        )
        assert rolled_back.status_code == 200
        assert rolled_back.json()["state"] == "rolled_back"

    actions = [item["action"] for item in registry.list_synthetic_deployments()[0]["audit"]]
    assert "loopback_service_started" in actions
    assert "loopback_interaction_collected" in actions
    assert "loopback_emergency_shutdown" in actions
