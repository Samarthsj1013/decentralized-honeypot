"""Operator-gated activation of synthetic decoys in the local API catalog.

This service does not start listeners, deploy infrastructure, or enforce a
network policy. The API may separately expose an explicitly activated,
fixed-content loopback demonstration listener; that runtime has its own
lifecycle controls and remains bound to 127.0.0.1.
"""

from __future__ import annotations

import hashlib
from fastapi import HTTPException

from app.honeypot.bundle_generator import BehaviorConditionedBundleGenerator
from app.honeypot.bundles import BundleConsistencyValidator
from app.honeypot.registry import GeneratedDecoyRegistry
from app.honeypot.service import HoneypotService
from app.intelligence.service import BehavioralFingerprint
from app.profiling.models import AttackerBehaviorProfile
from app.profiling.storage import SQLiteProfileStorage


class SyntheticDeceptionActivationService:
    def __init__(
        self,
        profiles: SQLiteProfileStorage,
        registry: GeneratedDecoyRegistry,
        honeypot: HoneypotService,
        *,
        generator: BehaviorConditionedBundleGenerator | None = None,
        validator: BundleConsistencyValidator | None = None,
    ) -> None:
        self._profiles = profiles
        self._registry = registry
        self._honeypot = honeypot
        self._generator = generator or BehaviorConditionedBundleGenerator()
        self._validator = validator or BundleConsistencyValidator()

    @staticmethod
    def _fingerprint(profile: AttackerBehaviorProfile) -> BehavioralFingerprint:
        features = profile.features
        event_count = max(1, profile.observation_count)
        action_sequence = ["external_telemetry_profile"]
        action_frequencies = {"external_telemetry_profile": event_count}
        decoy_types = []
        if features.get("failed_auth_count", 0) or features.get("successful_auth_count", 0):
            decoy_types.append("credential")
        if features.get("connection_count", 0):
            decoy_types.append("database_record")
        if features.get("command_attempt_count", 0) or not decoy_types:
            decoy_types.append("file")
        risk_score = round(profile.anomaly_index * 100)
        return BehavioralFingerprint(
            actor_id=profile.profile_id,
            event_count=event_count,
            unique_decoys_accessed=min(event_count, len(decoy_types)),
            unique_actions=1,
            action_sequence=action_sequence,
            action_frequencies=action_frequencies,
            decoy_types_accessed=sorted(set(decoy_types)),
            decoy_type_frequencies={name: 1 for name in sorted(set(decoy_types))},
            credential_probing=features.get("failed_auth_count", 0) > 0,
            database_probing=False,
            file_probing=features.get("command_attempt_count", 0) > 0,
            repeated_access=event_count > len(decoy_types),
            elapsed_seconds=None,
            interactions_per_minute=None,
            timing_reliable=False,
            first_seen=profile.first_observed,
            last_seen=profile.last_observed,
            risk_score=risk_score,
            risk_level="high" if risk_score >= 70 else "medium" if risk_score >= 30 else "low",
            reasons=["Approved pseudonymous telemetry profile; synthetic catalog activation only."],
        )

    def activate(self, recommendation_id: str) -> dict:
        recommendation = self._profiles.get_recommendation(recommendation_id)
        if recommendation is None:
            raise HTTPException(404, "Deception recommendation not found")
        if (
            recommendation.status != "approved"
            or recommendation.evaluation is None
            or recommendation.evaluation.outcome != "passed"
        ):
            raise HTTPException(409, "Recommendation requires a passing evaluation and explicit approval")
        profile = self._profiles.get_profile(recommendation.profile_id)
        if profile is None:
            raise HTTPException(409, "Recommendation profile is unavailable")
        try:
            fingerprint = self._fingerprint(profile)
            bundle = self._generator.generate_bundle(
                fingerprint,
                recommendation.proposed_strategy,
                "Approved synthetic recommendation; local catalog only.",
            )
            validation = self._validator.validate(bundle)
            if not validation.valid:
                raise HTTPException(422, "Generated synthetic bundle failed validation")
            assets = self._generator.to_generated_decoys(bundle)
            deployment_id = "deployment-" + hashlib.sha256(
                recommendation_id.encode("utf-8")
            ).hexdigest()[:24]
            result, created = self._registry.activate_synthetic_deployment(
                deployment_id=deployment_id,
                recommendation_id=recommendation_id,
                bundle=bundle,
                decoys=assets,
            )
        except HTTPException:
            raise
        except ValueError as exc:
            if "rolled-back" in str(exc):
                raise HTTPException(409, "This recommendation was already rolled back") from None
            raise HTTPException(409, "Synthetic catalog activation conflicted with existing data") from None
        self._honeypot.register_generated_decoys(assets)
        return {**result, "created": created, "bundle_valid": True}

    def rollback(self, deployment_id: str) -> dict:
        try:
            result = self._registry.rollback_synthetic_deployment(deployment_id)
        except KeyError:
            raise HTTPException(404, "Synthetic deployment not found") from None
        self._honeypot.unregister_generated_decoys(result["decoy_ids"])
        return result

    def list(self, limit: int = 100) -> dict:
        return {
            "items": self._registry.list_synthetic_deployments(limit),
            "scope": "local synthetic decoy catalog; not a network service deployment",
        }
