from __future__ import annotations

import time
from datetime import datetime, timezone

from mal_core.models import (
    CodeArtifactResult,
    GateDecisionResult,
    ProductionSignalResult,
    TriageSummaryJSON,
)


def build_production_signal(
    gate: GateDecisionResult,
    triage: TriageSummaryJSON,
    artifact: CodeArtifactResult,
    service_domain: str,
) -> ProductionSignalResult:
    t0 = time.perf_counter()
    branch = artifact.simulated_pr.get("branch", "agent/feature")

    if gate.decision == "BLOCK":
        deployment_state = "HALTED_AT_MERGE_GATE"
        blast_radius = "0% — Vulnerable artifact quarantined prior to merge; zero production exposure."
        pentest_dispatch = {
            "status": "QUEUED_FOR_REMEDIATION_RETEST",
            "target_environment": "ephemeral-pr-sandbox",
            "focus_hypotheses": triage.cwe_references[:4],
            "note": "Autonomous AI Pentesting Agent will verify exploit elimination as soon as the patched commit arrives.",
        }
        monitors = [
            {"control": "PR Merge Lock", "state": "ENFORCED", "detail": f"Branch '{branch}' blocked by {gate.policy_id}"},
            {"control": "Agent Self-Heal Webhook", "state": "DISPATCHED", "detail": "Structured remediation brief returned to coding agent"},
            {"control": "CBUAE WORM Audit Sink", "state": "LOGGED", "detail": f"Receipt SHA-256 {gate.audit_receipt_sha256[:16]}..."},
            {"control": "Prompt Classifier Feedback", "state": "UPDATED", "detail": "Block telemetry fed back into Stage 1 prompt risk corpus"},
        ]
        next_action = "Apply the plain-English remediation patch (or click 'Apply Secure Patch & Re-Run') to re-verify and unblock merge."
    elif gate.decision == "WARN":
        deployment_state = "CANARY_DEPLOYED_5_PCT"
        blast_radius = "5% progressive UAE canary slice with heightened telemetry & AppSec advisory ticket."
        pentest_dispatch = {
            "status": "TRIGGERED_STAGING_VALIDATION",
            "target_environment": "staging-uae-central-sandbox",
            "focus_hypotheses": triage.cwe_references[:4] or ["OWASP API1:2023 BOLA", "Timeout Resilience"],
            "note": "Diff-scoped Autonomous Pentest scheduled in staging to confirm zero exploitable regression.",
        }
        monitors = [
            {"control": "API Gateway Canary Guard", "state": "ACTIVE (5%)", "detail": f"Monitoring '{service_domain}' latency & 5xx SLO"},
            {"control": "Shariah Ledger Invariant Watch", "state": "WATCHING", "detail": "Checking Decimal reconciliation & zero Riba leakage"},
            {"control": "Autonomous Pentest Recon", "state": "ARMED", "detail": "OpenAPI diff pushed to Recon Agent"},
            {"control": "CBUAE WORM Audit Sink", "state": "LOGGED", "detail": f"Receipt SHA-256 {gate.audit_receipt_sha256[:16]}..."},
        ]
        next_action = "Monitor 5% canary telemetry and resolve Medium precision/timeout advisories within sprint SLA."
    else:
        deployment_state = "RELEASED_MONITORED"
        blast_radius = "Cleared for progressive production rollout with continuous runtime & pentest guardrails."
        pentest_dispatch = {
            "status": "CONTINUOUS_DRIFT_WATCH",
            "target_environment": "ephemeral-pr-sandbox + staging-uae",
            "focus_hypotheses": ["OWASP API1:2023 BOLA", "OWASP API5:2023 BFLA", "Shariah State-Sequence Check"],
            "note": "Autonomous AI Pentesting Agent subscribed to OpenAPI schema & deployment signal.",
        }
        monitors = [
            {"control": "eBPF / WAF Runtime Shield", "state": "HEALTHY", "detail": f"Zero anomalous egress or PII leakage in '{service_domain}'"},
            {"control": "Shariah Ledger Invariant Watch", "state": "PASS", "detail": "Halal pool segregation & Decimal invariants verified"},
            {"control": "Banking PII Egress DLP", "state": "ACTIVE", "detail": "0 unmasked IBAN / Emirates ID / Zakat tokens in log stream (CBUAE Consumer Protection)"},
            {"control": "CBUAE WORM Audit Sink", "state": "LOGGED", "detail": f"Receipt SHA-256 {gate.audit_receipt_sha256[:16]}..."},
        ]
        next_action = "Artifact cleared all machine-speed gates; continuous runtime telemetry and nightly autonomous pentesting active."

    cbuae_audit_event = {
        "event_type": f"MAL_SDLC_GATE_{gate.decision}",
        "policy_id": gate.policy_id,
        "artifact_sha256": artifact.sha256,
        "audit_receipt_sha256": gate.audit_receipt_sha256,
        "uae_data_residency_zone": "me-central-1 (UAE Sovereign Region)",
        "retention_class": "WORM-10Y-TARGET (CBUAE & UAE CSC/NESA IA Aligned)",
        "recorded_at_utc": datetime.now(timezone.utc).isoformat(),
    }

    latency_ms = max(1, int((time.perf_counter() - t0) * 1000))
    return ProductionSignalResult(
        deployment_state=deployment_state,  # type: ignore[arg-type]
        production_blast_radius=blast_radius,
        autonomous_pentest_dispatch=pentest_dispatch,
        runtime_monitors=monitors,
        cbuae_audit_event=cbuae_audit_event,
        next_action=next_action,
        latency_ms=latency_ms,
    )
