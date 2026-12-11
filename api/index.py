from __future__ import annotations

import os
import sys
import time
import uuid
from datetime import datetime, timezone
from typing import Optional

from fastapi import FastAPI, File, Form, Header, HTTPException, Request, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles

# Ensure imports work reliably both locally and in Vercel Python serverless runtime
_ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT_DIR not in sys.path:
    sys.path.insert(0, _ROOT_DIR)

from mal_core.codegen import prepare_code_artifact
from mal_core.llm_router import active_router_status
from mal_core.models import (
    CodeGenRequest,
    LLMRuntimeConfig,
    PipelineRunRequest,
    PipelineRunResponse,
    PromptCheckRequest,
)
from mal_core.policy_gate import evaluate_merge_gate
from mal_core.prod_signal import build_production_signal
from mal_core.prompt_guard import classify_prompt
from mal_core.scanner import get_scanner_versions, run_security_scan
from mal_core.scenarios import list_scenarios
from mal_core.triage_agent import run_triage_agent

app = FastAPI(
    title="Mal AI-Native Secure SDLC Pipeline",
    description="Autonomous Security at Machine Speed — Prompt Intake, AI CodeGen, Real SAST & Secrets Scan, Islamic Finance AI Triage, Deterministic Merge Gate, and Production Signal.",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


def _extract_llm_override(
    x_llm_provider: Optional[str],
    x_llm_key: Optional[str],
    x_llm_model: Optional[str],
) -> Optional[LLMRuntimeConfig]:
    if not x_llm_provider and not x_llm_key and not x_llm_model:
        return None
    return LLMRuntimeConfig(provider=x_llm_provider, api_key=x_llm_key, model=x_llm_model)


def _client_ip(request: Request) -> str:
    # Prefer platform-trusted Vercel client header; avoid blindly trusting client-spoofable leftmost X-Forwarded-For.
    vercel_ip = request.headers.get("x-vercel-forwarded-for")
    if vercel_ip:
        return vercel_ip.split(",")[0].strip()
    return request.client.host if request.client else "127.0.0.1"


@app.get("/api/health")
async def health_check(
    x_llm_provider: Optional[str] = Header(default=None),
    x_llm_key: Optional[str] = Header(default=None),
    x_llm_model: Optional[str] = Header(default=None),
):
    override = _extract_llm_override(x_llm_provider, x_llm_key, x_llm_model)
    return {
        "status": "ok",
        "service": "mal-agentic-sdlc-security",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "scanners": get_scanner_versions(),
        "llm_router": active_router_status(override),
        "policy_gate": "MAL-POL-GATE-001 (Critical/High => Automatic BLOCK)",
    }


@app.get("/api/scenarios")
async def get_scenarios():
    return {"scenarios": list_scenarios()}


@app.post("/api/stage/prompt-intake")
async def stage_prompt_intake(
    payload: PromptCheckRequest,
    request: Request,
    x_llm_provider: Optional[str] = Header(default=None),
    x_llm_key: Optional[str] = Header(default=None),
    x_llm_model: Optional[str] = Header(default=None),
):
    override = _extract_llm_override(x_llm_provider, x_llm_key, x_llm_model)
    return await classify_prompt(
        prompt=payload.prompt,
        service_domain=payload.service_domain,
        llm_config=override,
        client_ip=_client_ip(request),
    )


@app.post("/api/stage/codegen")
async def stage_codegen(
    payload: CodeGenRequest,
    request: Request,
    x_llm_provider: Optional[str] = Header(default=None),
    x_llm_key: Optional[str] = Header(default=None),
    x_llm_model: Optional[str] = Header(default=None),
):
    override = _extract_llm_override(x_llm_provider, x_llm_key, x_llm_model)
    ip = _client_ip(request)
    prompt_res = await classify_prompt(
        prompt=payload.prompt,
        service_domain=payload.service_domain,
        apply_guardrails=payload.apply_prompt_guardrails,
        llm_config=override,
        client_ip=ip,
    )
    return await prepare_code_artifact(
        prompt=payload.prompt,
        prompt_risk=prompt_res,
        submitted_code=None,
        filename=payload.filename,
        service_domain=payload.service_domain,
        agent_id="mal-coder-agent-v4",
        generate_from_prompt=True,
        apply_prompt_guardrails=payload.apply_prompt_guardrails,
        scenario_id=None,
        llm_config=override,
        client_ip=ip,
    )


async def _execute_full_pipeline(
    payload: PipelineRunRequest,
    override: Optional[LLMRuntimeConfig],
    client_ip: str,
) -> PipelineRunResponse:
    t0 = time.perf_counter()
    run_id = f"mal-run-{uuid.uuid4().hex[:10]}"

    # Stage 1: Prompt Intake Risk Classifier
    stage_1 = await classify_prompt(
        prompt=payload.prompt,
        service_domain=payload.service_domain,
        apply_guardrails=payload.apply_prompt_guardrails,
        llm_config=override,
        client_ip=client_ip,
    )

    # Stage 2: AI Code Generation / Code Artifact Intake
    stage_2 = await prepare_code_artifact(
        prompt=payload.prompt,
        prompt_risk=stage_1,
        submitted_code=payload.code,
        filename=payload.filename,
        service_domain=payload.service_domain,
        agent_id=payload.agent_id,
        generate_from_prompt=payload.generate_from_prompt,
        apply_prompt_guardrails=payload.apply_prompt_guardrails,
        scenario_id=payload.scenario_id,
        llm_config=override,
        client_ip=client_ip,
    )

    # Stage 3: Automated Security Scan (Real Bandit SAST + Real detect-secrets + Mal Policy Rules)
    stage_3 = run_security_scan(code=stage_2.code, filename=stage_2.filename)

    # Stage 4: AI-Powered Risk Triage (Structured JSON with Severity, CWE, Islamic Finance Note, Merge Rec)
    stage_4 = await run_triage_agent(
        scan_result=stage_3,
        prompt_risk=stage_1,
        code=stage_2.code,
        service_domain=payload.service_domain,
        llm_config=override,
        client_ip=client_ip,
    )

    # Stage 5: Deterministic Gated Merge Decision + Plain-English Remediation Brief
    stage_5 = evaluate_merge_gate(
        triage=stage_4,
        artifact=stage_2,
        service_domain=payload.service_domain,
        scenario_id=payload.scenario_id,
        scan_result=stage_3,
    )

    # Stage 6: Production Signal & Autonomous Pentest Telemetry
    stage_6 = build_production_signal(
        gate=stage_5,
        triage=stage_4,
        artifact=stage_2,
        service_domain=payload.service_domain,
    )

    total_ms = max(1, int((time.perf_counter() - t0) * 1000))
    return PipelineRunResponse(
        run_id=run_id,
        timestamp_utc=datetime.now(timezone.utc).isoformat(),
        total_latency_ms=total_ms,
        service_domain=payload.service_domain,
        stage_1_prompt_intake=stage_1,
        stage_2_code_generation=stage_2,
        stage_3_security_scan=stage_3,
        stage_4_risk_triage=stage_4,
        stage_5_merge_gate=stage_5,
        stage_6_production_signal=stage_6,
    )


@app.post("/api/pipeline/run", response_model=PipelineRunResponse)
async def run_pipeline(
    payload: PipelineRunRequest,
    request: Request,
    x_llm_provider: Optional[str] = Header(default=None),
    x_llm_key: Optional[str] = Header(default=None),
    x_llm_model: Optional[str] = Header(default=None),
):
    override = _extract_llm_override(x_llm_provider, x_llm_key, x_llm_model)
    return await _execute_full_pipeline(payload, override, _client_ip(request))


@app.post("/api/pipeline/upload", response_model=PipelineRunResponse)
async def upload_and_run_pipeline(
    request: Request,
    file: UploadFile = File(...),
    prompt: str = Form(default="Audit uploaded source file for Mal CBUAE & Shariah security compliance."),
    service_domain: str = Form(default="Core Banking Upload Audit"),
    x_llm_provider: Optional[str] = Header(default=None),
    x_llm_key: Optional[str] = Header(default=None),
    x_llm_model: Optional[str] = Header(default=None),
):
    raw_bytes = await file.read()
    if len(raw_bytes) > 100_000:
        raise HTTPException(status_code=413, detail="Uploaded code file exceeds 100KB prototype limit.")
    try:
        decoded = raw_bytes.decode("utf-8", errors="replace")
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Unable to decode uploaded file: {exc}") from exc

    payload = PipelineRunRequest(
        prompt=prompt,
        code=decoded,
        filename=file.filename or "uploaded_snippet.py",
        service_domain=service_domain,
        generate_from_prompt=False,
    )
    override = _extract_llm_override(x_llm_provider, x_llm_key, x_llm_model)
    res = await _execute_full_pipeline(payload, override, _client_ip(request))
    res.stage_2_code_generation.source_mode = "uploaded_file"
    return res


# Mount static dashboard at "/" AFTER registering all /api/* routes (for local uvicorn, Docker, Render, and fallback)
_PUBLIC_DIR = os.path.join(_ROOT_DIR, "public")
if os.path.isdir(_PUBLIC_DIR):
    app.mount("/", StaticFiles(directory=_PUBLIC_DIR, html=True), name="public")
