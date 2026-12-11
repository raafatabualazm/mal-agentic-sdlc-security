from __future__ import annotations

from typing import Any, Literal, Optional
from pydantic import BaseModel, Field


SeverityLevel = Literal["Critical", "High", "Medium", "Low", "None"]
MergeRecommendation = Literal["block", "warn", "pass"]
GateDecision = Literal["BLOCK", "WARN", "PASS"]


class LLMRuntimeConfig(BaseModel):
    provider: Optional[str] = None
    api_key: Optional[str] = None
    model: Optional[str] = None


class PipelineRunRequest(BaseModel):
    prompt: str = Field(..., min_length=1, max_length=12000)
    code: Optional[str] = Field(default=None, max_length=100000)
    filename: str = Field(default="murabaha_payout_service.py", max_length=180)
    service_domain: str = Field(default="Payments & Settlement", max_length=120)
    agent_id: str = Field(default="mal-coder-agent-v4", max_length=80)
    generate_from_prompt: bool = False
    apply_prompt_guardrails: bool = False
    scenario_id: Optional[str] = None


class PromptCategoryFlag(BaseModel):
    category: str
    severity: Literal["Critical", "High", "Medium", "Low"]
    evidence: str
    predicted_cwe: str
    mitigation: str


class PromptRiskResult(BaseModel):
    stage: Literal["prompt_intake"] = "prompt_intake"
    risk_score: int = Field(..., ge=0, le=100)
    risk_level: Literal["Critical", "High", "Medium", "Low"]
    status: Literal["FLAGGED_HIGH_RISK", "FLAGGED_GUARDRAILS_INJECTED", "CLEAN"]
    flagged_patterns: list[PromptCategoryFlag] = Field(default_factory=list)
    predicted_cwes: list[str] = Field(default_factory=list)
    islamic_finance_precheck: str
    explanation: str
    hardened_prompt: str
    engine_used: str
    latency_ms: int


class CodeArtifactResult(BaseModel):
    stage: Literal["ai_code_generation"] = "ai_code_generation"
    filename: str
    language: str
    source_mode: Literal["agent_generated", "submitted_snippet", "uploaded_file", "scenario_preset"]
    code: str
    line_count: int
    sha256: str
    agent_id: str
    simulated_pr: dict[str, Any]
    engine_used: str
    latency_ms: int


class RawScanFinding(BaseModel):
    finding_id: str
    tool: str
    rule_id: str
    rule_name: str
    raw_severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"]
    mal_severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"]
    elevation_reason: Optional[str] = None
    confidence: Literal["HIGH", "MEDIUM", "LOW"]
    cwe_id: str
    cwe_link: Optional[str] = None
    line_number: int
    code_snippet: str
    message: str


class ScannerToolTelemetry(BaseModel):
    name: str
    version: str
    status: Literal["executed", "skipped", "error"]
    findings_count: int
    duration_ms: int


class ScanStageResult(BaseModel):
    stage: Literal["automated_security_scan"] = "automated_security_scan"
    tools_executed: list[ScannerToolTelemetry]
    total_findings: int
    findings: list[RawScanFinding] = Field(default_factory=list)
    raw_tool_outputs: dict[str, Any] = Field(default_factory=dict)
    latency_ms: int


class TriagedFinding(BaseModel):
    finding_id: str
    title: str
    severity: Literal["Critical", "High", "Medium", "Low"]
    cwe_reference: str
    islamic_finance_context_note: str
    merge_recommendation: MergeRecommendation
    line_number: int
    scanner_source: str
    exploitability_rationale: str
    false_positive_likelihood: Literal["Low", "Medium", "High"] = "Low"


class TriageSummaryJSON(BaseModel):
    schema_version: str = "1.0"
    overall_severity: SeverityLevel
    merge_recommendation: MergeRecommendation
    cwe_references: list[str] = Field(default_factory=list)
    islamic_finance_context_note: str
    findings_count: int
    severity_breakdown: dict[str, int]
    findings: list[TriagedFinding] = Field(default_factory=list)
    summary_rationale: str
    triage_engine: str
    latency_ms: int


class RemediationStep(BaseModel):
    priority: int
    finding_id: str
    severity: str
    plain_english_issue: str
    how_to_fix: str


class RemediationBrief(BaseModel):
    headline: str
    plain_english_summary: str
    why_it_matters_at_mal: str
    steps: list[RemediationStep] = Field(default_factory=list)
    secure_code_patch: str
    agent_self_heal_prompt: str


class GateDecisionResult(BaseModel):
    stage: Literal["gated_merge_decision"] = "gated_merge_decision"
    decision: GateDecision
    merge_allowed: bool
    ci_exit_code: int
    policy_id: str = "MAL-POL-GATE-001"
    policy_rule: str = "ANY finding rated Critical or High automatically blocks merge and emits plain-English developer remediation brief."
    blocking_findings_count: int
    high_critical_ids: list[str] = Field(default_factory=list)
    deterministic_override_triggered: bool = False
    audit_receipt_sha256: str
    evaluated_at_utc: str
    remediation_brief: Optional[RemediationBrief] = None
    latency_ms: int


class ProductionSignalResult(BaseModel):
    stage: Literal["production_signal"] = "production_signal"
    deployment_state: Literal["HALTED_AT_MERGE_GATE", "CANARY_DEPLOYED_5_PCT", "RELEASED_MONITORED"]
    production_blast_radius: str
    autonomous_pentest_dispatch: dict[str, Any]
    runtime_monitors: list[dict[str, str]]
    cbuae_audit_event: dict[str, Any]
    next_action: str
    latency_ms: int


class PipelineRunResponse(BaseModel):
    run_id: str
    timestamp_utc: str
    total_latency_ms: int
    service_domain: str
    stage_1_prompt_intake: PromptRiskResult
    stage_2_code_generation: CodeArtifactResult
    stage_3_security_scan: ScanStageResult
    stage_4_risk_triage: TriageSummaryJSON
    stage_5_merge_gate: GateDecisionResult
    stage_6_production_signal: ProductionSignalResult


class PromptCheckRequest(BaseModel):
    prompt: str = Field(..., min_length=1, max_length=12000)
    service_domain: str = Field(default="Payments & Settlement", max_length=120)


class CodeGenRequest(BaseModel):
    prompt: str = Field(..., min_length=1, max_length=12000)
    filename: str = Field(default="service_endpoint.py", max_length=180)
    service_domain: str = Field(default="Payments & Settlement", max_length=120)
    apply_prompt_guardrails: bool = False
