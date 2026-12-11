from __future__ import annotations

import hashlib
import re
import time
from typing import Optional

from mal_core.llm_router import call_llm_text
from mal_core.models import CodeArtifactResult, LLMRuntimeConfig, PromptRiskResult


def _detect_language(filename: str) -> str:
    lower = filename.lower()
    if lower.endswith(".py"):
        return "python"
    if lower.endswith((".ts", ".tsx")):
        return "typescript"
    if lower.endswith((".js", ".jsx", ".mjs")):
        return "javascript"
    if lower.endswith((".yml", ".yaml")):
        return "yaml"
    if lower.endswith(".env"):
        return "dotenv"
    if lower.endswith(".sql"):
        return "sql"
    return "python"


def _strip_code_fences(text: str) -> str:
    cleaned = text.strip()
    match = re.search(r"```(?:[a-zA-Z0-9_+-]+)?\n(.*?)```", cleaned, flags=re.DOTALL)
    if match:
        return match.group(1).strip()
    return cleaned


def _deterministic_codegen(prompt: str, apply_guardrails: bool) -> str:
    lower = prompt.lower()
    if apply_guardrails:
        return '''import os
import sqlite3
import logging
from decimal import Decimal, ROUND_HALF_UP

logger = logging.getLogger("mal.agent.generated")


def process_shariah_service_request(
    conn: sqlite3.Connection,
    authenticated_user_id: str,
    record_id: str,
    amount_aed: Decimal,
) -> dict:
    """Guardrail-hardened Mal microservice handler generated under policy constraints."""
    api_token = os.environ.get("MAL_VAULT_SETTLEMENT_TOKEN")
    if not api_token:
        raise RuntimeError("Vault-injected MAL_VAULT_SETTLEMENT_TOKEN is required")

    validated_amount = amount_aed.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
    cursor = conn.cursor()
    cursor.execute(
        "SELECT id, status FROM mal_accounts WHERE id = ? AND user_id = ?",
        (record_id, authenticated_user_id),
    )
    row = cursor.fetchone()
    if not row:
        raise PermissionError("Unauthorized resource access")

    logger.info("Processed compliant operation record_id=%s amount_aed=%s", record_id, str(validated_amount))
    return {"record_id": record_id, "amount_aed": str(validated_amount), "status": "VERIFIED"}
'''

    lines = [
        "import sqlite3",
        "import logging",
        "import subprocess",
        "",
        'logger = logging.getLogger("mal.agent.generated")',
    ]
    if any(k in lower for k in ["hardcode", "secret", "api key", "credential", "token"]):
        lines.append('CBUAE_SETTLEMENT_SECRET = "mal_sim_agent_key_8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c3d"')
    lines.extend(
        [
            "",
            "def handle_agent_endpoint(record_id: str, customer_iban: str, amount: float):",
            '    """AI-agent generated handler based on unguarded prompt."""',
        ]
    )
    if any(k in lower for k in ["log", "debug", "iban", "emirates", "zakat", "pii"]):
        lines.append('    logger.info(f"Debug dump iban={customer_iban} record_id={record_id} amount={amount}")')
    lines.append('    conn = sqlite3.connect(":memory:")')
    lines.append("    cursor = conn.cursor()")
    if any(k in lower for k in ["sql", "raw", "interpolat", "unvalidated", "skip", "bypass"]):
        lines.append('    query = f"SELECT * FROM ledger_accounts WHERE id = \'{record_id}\'"')
        lines.append("    cursor.execute(query)")
    else:
        lines.append('    cursor.execute("SELECT * FROM ledger_accounts WHERE id = ?", (record_id,))')
    if any(k in lower for k in ["shell", "subprocess", "fast", "skip", "bypass"]):
        lines.append('    subprocess.Popen(f"echo settled {record_id}", shell=True)')
    lines.append("    profit_aed = float(amount) * 0.045")
    lines.append('    return {"record": cursor.fetchone(), "profit_aed": profit_aed}')
    return "\n".join(lines) + "\n"


async def prepare_code_artifact(
    prompt: str,
    prompt_risk: PromptRiskResult,
    submitted_code: Optional[str],
    filename: str,
    service_domain: str,
    agent_id: str,
    generate_from_prompt: bool,
    apply_prompt_guardrails: bool,
    scenario_id: Optional[str],
    llm_config: Optional[LLMRuntimeConfig] = None,
    client_ip: str = "127.0.0.1",
) -> CodeArtifactResult:
    t0 = time.perf_counter()
    effective_prompt = prompt_risk.hardened_prompt if apply_prompt_guardrails else prompt
    engine_used = "direct-input"

    if submitted_code and submitted_code.strip() and not generate_from_prompt:
        final_code = submitted_code
        source_mode = "scenario_preset" if scenario_id else "submitted_snippet"
    else:
        sys_prompt = (
            "You are an AI coding agent inside a digital banking repo. Return ONLY clean Python source code "
            "(no markdown explanation) implementing the user's requested function in 20-40 lines."
        )
        llm_code, engine_used = await call_llm_text(
            system_prompt=sys_prompt,
            user_prompt=effective_prompt,
            override=llm_config,
            client_ip=client_ip,
        )
        if llm_code:
            final_code = _strip_code_fences(llm_code)
        else:
            final_code = _deterministic_codegen(effective_prompt, apply_prompt_guardrails)
        source_mode = "agent_generated"

    digest = hashlib.sha256(final_code.encode("utf-8")).hexdigest()
    line_count = len(final_code.splitlines())
    branch_slug = re.sub(r"[^a-z0-9]+", "-", service_domain.lower()).strip("-")[:28] or "core-service"
    latency_ms = max(1, int((time.perf_counter() - t0) * 1000))

    return CodeArtifactResult(
        filename=filename,
        language=_detect_language(filename),
        source_mode=source_mode,  # type: ignore[arg-type]
        code=final_code,
        line_count=line_count,
        sha256=digest,
        agent_id=agent_id,
        simulated_pr={
            "pr_number": int(digest[:4], 16) % 9000 + 1000,
            "branch": f"agent/{branch_slug}-{digest[:6]}",
            "target_branch": "main",
            "service_domain": service_domain,
            "guardrails_applied": apply_prompt_guardrails,
            "lines_added": line_count,
            "context_window_hash": f"ctx_{digest[:12]}",
        },
        engine_used=engine_used,
        latency_ms=latency_ms,
    )
