from datetime import datetime, timezone

import pytest
from fastapi import HTTPException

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


def _profile():
    now = datetime.now(timezone.utc)
    return AttackerBehaviorProfile(
        profile_id="profile-test-001",
        source_ref="a" * 64,
        first_observed=now,
        last_observed=now,
        observation_count=3,
        observation_window_seconds=3600,
        feature_schema_name="decentralized_honeypot.attacker_behavior_features",
        feature_schema_version=1,
        features={"event_count": 3, "failed_auth_count": 3},
        classification="authentication_probing",
        model_vote_fraction=0.8,
        anomaly_index=0.7,
        anomaly_index_method="synthetic_baseline_percentile",
        cluster=1,
        evidence_indicators=["failed authentication events observed"],
        influential_features={},
        model_version="attacker-profile-synthetic-v1",
    )


def _passing_evaluation():
    return RecommendationEvaluation(
        outcome="passed",
        evaluated_at=datetime.now(timezone.utc),
        evaluation_kind="isolated_synthetic_workflow_validation",
        measured_scenarios=["credential_probing"],
        expected_scenario="credential_probing",
        expected_scenario_covered=True,
        runs_requested=5,
        completed_runs=5,
        failed_runs=0,
        incomplete_runs=0,
        interactions_attempted=8,
        interactions_recorded=8,
        event_recording_rate=1.0,
        generated_decoys=4,
        bundle_validation_failures=0,
        elapsed_seconds=0.5,
        synthetic_interaction_opportunities=8,
        telemetry_coverage="Synthetic workflow only",
        false_positive_risk="Unavailable",
        safety_checks=SafetyChecks(
            synthetic_assets_only=True,
            no_command_execution=True,
            no_public_deployment=True,
            no_automatic_blocking=True,
            bundle_validation_passed=True,
            simulation_runs_complete=True,
            event_recording_complete=True,
            evidence_sufficient=True,
            expected_scenario_covered=True,
        ),
        limitations=["Synthetic workflow validation only."],
    )


def _setup(tmp_path, *, approved):
    profile_storage = SQLiteProfileStorage(tmp_path / "profiles.sqlite3")
    profile = _profile()
    profile_storage.upsert_profile(profile)
    recommendation = AttackerProfileService._recommendation(profile).model_copy(
        update={
            "status": "approved" if approved else "pending",
            "evaluation": _passing_evaluation(),
        }
    )
    profile_storage.add_recommendation(recommendation)
    registry = GeneratedDecoyRegistry(tmp_path / "decoys.sqlite3")
    events = EventStore()
    honeypot = HoneypotService(
        events,
        EventLedger(SQLiteLedgerStorage(tmp_path / "ledger.sqlite3")),
        registry,
    )
    service = SyntheticDeceptionActivationService(profile_storage, registry, honeypot)
    return service, registry, honeypot, recommendation


def test_synthetic_catalog_activation_requires_approval_and_passed_evaluation(tmp_path):
    service, _registry, _honeypot, recommendation = _setup(tmp_path, approved=False)

    with pytest.raises(HTTPException, match="explicit approval") as error:
        service.activate(recommendation.recommendation_id)
    assert error.value.status_code == 409


def test_activation_is_idempotent_audited_and_rollback_survives_restart(tmp_path):
    service, registry, honeypot, recommendation = _setup(tmp_path, approved=True)

    activated = service.activate(recommendation.recommendation_id)
    repeated = service.activate(recommendation.recommendation_id)
    assert activated["state"] == "active"
    assert activated["created"] is True
    assert repeated["created"] is False
    assert repeated["deployment_id"] == activated["deployment_id"]
    assert activated["bundle_valid"] is True
    assert "no listener" in activated["activation_scope"]
    assert len(activated["decoy_ids"]) >= 1
    assert all(honeypot.get_decoy(decoy_id) for decoy_id in activated["decoy_ids"])
    assert len(registry.list_synthetic_deployments()) == 1

    rolled_back = service.rollback(activated["deployment_id"])
    assert rolled_back["state"] == "rolled_back"
    assert [entry["action"] for entry in rolled_back["audit"]] == [
        "activated_in_local_synthetic_catalog",
        "rolled_back_from_local_synthetic_catalog",
    ]
    for decoy_id in activated["decoy_ids"]:
        with pytest.raises(HTTPException) as error:
            honeypot.get_decoy(decoy_id)
        assert error.value.status_code == 404
    assert len(registry.list_all()) == 0

    restarted_registry = GeneratedDecoyRegistry(registry.database_path)
    restarted_honeypot = HoneypotService(EventStore(), registry=restarted_registry)
    assert len(restarted_registry.list_synthetic_deployments()) == 1
    active_ids = {item.decoy_id for item in restarted_honeypot.list_decoys()}
    assert not set(activated["decoy_ids"]) & active_ids
    assert restarted_registry.list_all() == []
