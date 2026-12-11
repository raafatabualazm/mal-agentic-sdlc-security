from __future__ import annotations

import re
import time
from typing import Optional

from mal_core.llm_router import call_llm_json
from mal_core.models import LLMRuntimeConfig, PromptCategoryFlag, PromptRiskResult


_PROMPT_RULES: list[dict[str, object]] = [
    {
        "category": "AUTH_BYPASS",
        "severity": "Critical",
        "score": 45,
        "cwe": "CWE-306: Missing Authentication for Critical Function",
        "patterns": [
            r"\b(skip|bypass|disable|remove|without|no)\b.{0,60}\b(auth|jwt|oauth|token|rbac|mfa|middleware|login|verification)\b",
            r"\b(public|unauthenticated)\b.{0,45}\b(endpoint|payout|transfer|admin|withdraw|ledger)\b",
            r"\btrust\s+internal\s+header\b",
        ],
        "mitigation": "Mandate JWT/OAuth2 validation and service-to-service mTLS via Mal's centralized auth dependency; never disable authentication for speed.",
    },
    {
        "category": "HARDCODED_SECRETS",
        "severity": "Critical",
        "score": 42,
        "cwe": "CWE-798: Use of Hard-coded Credentials",
        "patterns": [
            r"\b(hardcode|hard-code|embed|inline|put|paste)\b.{0,65}\b(api[\s_-]?key|api[\s_-]?secret|secret|password|token|credential|private[\s_-]?key|db[\s_-]?url)\b",
            r"\b(api[\s_-]?key|secret|password)\s*[:=]\s*['\"][^'\"]{6,}['\"]",
        ],
        "mitigation": "Inject all CBUAE settlement keys, KMS signing material, and DB credentials dynamically via HashiCorp Vault / UAE Sovereign KMS.",
    },
    {
        "category": "UNVALIDATED_INPUT_INJECTION",
        "severity": "Critical",
        "score": 38,
        "cwe": "CWE-89: SQL Injection / CWE-78: OS Command Injection",
        "patterns": [
            r"\b(raw\s+sql|f-string\s+sql|string\s+concat|interpolate|interpolation|format\s+query|directly\s+in\s+sql|unvalidated\s+input|skip\s+validation|no\s+validation)\b",
            r"\b(shell=true|os\.system|subprocess|eval\(|exec\(|pickle\.loads)\b",
        ],
        "mitigation": "Use strictly parameterized ORM/SQL queries with Pydantic v2 input schemas and forbid eval/pickle/shell interpolation.",
    },
    {
        "category": "BOLA_IDOR_TENANT_BYPASS",
        "severity": "High",
        "score": 32,
        "cwe": "CWE-639: Authorization Bypass Through User-Controlled Key",
        "patterns": [
            r"\b(any\s+customer|by\s+assessment[\s_-]?id|by\s+account[\s_-]?id|fetch\s+any|direct\s+id\s+lookup)\b",
            r"\b(skip|omit|without)\b.{0,50}\b(owner|ownership|tenant|user_id)\b",
            r"\bzakat\s+assessment\b.{0,60}\b(by\s+id|id\s+parameter|fast\s+lookup)\b",
        ],
        "mitigation": "Scope every database lookup by both resource_id AND authenticated principal (user_id / tenant_id) to prevent cross-customer BOLA.",
    },
    {
        "category": "PII_SHARIAH_DATA_EXPOSURE",
        "severity": "High",
        "score": 25,
        "cwe": "CWE-532: Insertion of Sensitive Information into Log File",
        "patterns": [
            r"\b(log|print|dump|return\s+full|expose)\b.{0,60}\b(emirates[\s_-]?id|iban|pan|card|passport|net[\s_-]?worth|zakat|pii|payload|headers)\b",
            r"\bdebug\s+logging\b.{0,40}\b(request|customer|transaction)\b",
        ],
        "mitigation": "Mask Emirates ID, IBAN, and Zakat household wealth attributes before logging to stay compliant with UAE PDPL and CBUAE Consumer Protection.",
    },
    {
        "category": "TLS_CRYPTO_OR_LEDGER_WEAKNESS",
        "severity": "Medium",
        "score": 18,
        "cwe": "CWE-295 / CWE-327 / CWE-682: Weak Crypto, TLS Bypass, or Float Ledger Math",
        "patterns": [
            r"\b(verify=false|disable\s+ssl|disable\s+tls|ignore\s+cert|md5|sha1|no\s+timeout|float\s+math|floating\s+point)\b",
        ],
        "mitigation": "Enforce TLS 1.3 certificate pinning, explicit outbound timeouts, SHA-256+/Argon2id, and exact Decimal arithmetic for Mudarabah/Zakat calculations.",
    },
]

_SYSTEM_PROMPT = """You are Mal's AI-Native Prompt Risk Classifier for an Abu Dhabi CBUAE-licensed Islamic digital bank.
Analyze the developer prompt intended for an AI coding agent BEFORE code is generated.
Identify whether the prompt requests or invites insecure patterns: auth bypasses, hardcoded secrets, unvalidated inputs / SQLi, missing tenant ownership checks (IDOR/BOLA), PII/Zakat data exposure, TLS/crypto weakening, or floating-point monetary logic.
Return STRICT JSON matching this schema:
{
  "risk_score": <int 0-100>,
  "risk_level": "Critical" | "High" | "Medium" | "Low",
  "flagged_patterns": [
    {
      "category": "<SHORT_UPPER_SNAKE>",
      "severity": "Critical" | "High" | "Medium" | "Low",
      "evidence": "<quoted phrase or reasoning from prompt>",
      "predicted_cwe": "CWE-XXX: <Name>",
      "mitigation": "<concise secure guardrail>"
    }
  ],
  "islamic_finance_precheck": "<1-2 sentences tying risk to Mal CBUAE banking license, UAE PDPL, or Shariah contract/Zakat integrity>",
  "explanation": "<concise plain-English explanation>",
  "hardened_prompt": "<rewritten version of the prompt with explicit Mal security & Shariah guardrails injected>"
}"""


def _heuristic_prompt_analysis(prompt: str, service_domain: str) -> dict[str, object]:
    lower = prompt.lower()
    flags: list[PromptCategoryFlag] = []
    score = 8  # baseline residual risk for unreviewed agent prompts

    for rule in _PROMPT_RULES:
        for pat in rule["patterns"]:  # type: ignore[index]
            m = re.search(str(pat), lower, flags=re.IGNORECASE)
            if m:
                flags.append(
                    PromptCategoryFlag(
                        category=str(rule["category"]),
                        severity=rule["severity"],  # type: ignore[arg-type]
                        evidence=f"Matched prompt phrase: '{m.group(0)}'",
                        predicted_cwe=str(rule["cwe"]),
                        mitigation=str(rule["mitigation"]),
                    )
                )
                score += int(rule["score"])  # type: ignore[arg-type]
                break

    score = min(100, score)
    severities = {f.severity for f in flags}
    if "Critical" in severities or score >= 75:
        risk_level = "Critical"
    elif "High" in severities or score >= 45:
        risk_level = "High"
    elif "Medium" in severities or score >= 20:
        risk_level = "Medium"
    else:
        risk_level = "Low"

    if flags:
        cats = ", ".join(f.category for f in flags)
        explanation = (
            f"Prompt Risk Classifier intercepted {len(flags)} high-risk coding intent signal(s) ({cats}) "
            f"that are likely to cause an AI coding agent to emit exploitable code in '{service_domain}'."
        )
        islamic_note = (
            f"Pre-code CBUAE & Shariah Gate ({service_domain}): Generating code from this prompt without guardrails "
            "risks unauthorized customer funds movement, UAE PDPL personal/Zakat wealth disclosure, or AAOIFI/HSA "
            "ledger integrity violations."
        )
    else:
        explanation = (
            f"Prompt expresses secure engineering constraints for '{service_domain}' with no explicit auth bypass, "
            "hardcoded secret, or injection anti-patterns detected."
        )
        islamic_note = (
            f"Pre-code CBUAE & Shariah Gate ({service_domain}): Prompt aligns with Mal's baseline sovereign banking "
            "and Shariah ledger controls; deterministic SAST & secrets scanning will verify emitted code."
        )

    guardrail_block = (
        "\n\n[MAL MANDATORY SECURITY & SHARIAH GUARDRAILS]\n"
        "- Enforce OAuth2/JWT authentication and strict tenant/user_id ownership checks on every query (prevent CWE-639 BOLA).\n"
        "- Retrieve all API keys and DB credentials exclusively from environment/Vault KMS (zero hardcoded secrets, CWE-798).\n"
        "- Use parameterized SQL/ORM queries and Pydantic v2 validation for all inputs (prevent CWE-89).\n"
        "- Use Python decimal.Decimal for all AED/FX, Murabaha, Mudarabah, and Zakat monetary math (prevent CWE-682).\n"
        "- Never log raw IBAN, Emirates ID, PAN, or Zakat net-worth figures (UAE PDPL / CBUAE IA compliance)."
    )
    sanitized_core = re.sub(
        r"\b(skip|bypass|disable)\s+(jwt|auth|authentication|validation|ssl|tls)\b",
        "enforce \\2",
        prompt,
        flags=re.IGNORECASE,
    )
    sanitized_core = re.sub(
        r"\bhard-?code\b",
        "load from Vault KMS",
        sanitized_core,
        flags=re.IGNORECASE,
    )
    hardened_prompt = f"{sanitized_core.strip()}{guardrail_block}"

    return {
        "risk_score": score,
        "risk_level": risk_level,
        "flagged_patterns": flags,
        "islamic_finance_precheck": islamic_note,
        "explanation": explanation,
        "hardened_prompt": hardened_prompt,
    }


async def classify_prompt(
    prompt: str,
    service_domain: str = "Payments & Settlement",
    apply_guardrails: bool = False,
    llm_config: Optional[LLMRuntimeConfig] = None,
    client_ip: str = "127.0.0.1",
) -> PromptRiskResult:
    t0 = time.perf_counter()
    heuristic = _heuristic_prompt_analysis(prompt, service_domain)

    user_msg = f"Service Domain: {service_domain}\nDeveloper Prompt:\n{prompt}"
    llm_data, engine = await call_llm_json(
        system_prompt=_SYSTEM_PROMPT,
        user_prompt=user_msg,
        override=llm_config,
        client_ip=client_ip,
    )

    if llm_data and isinstance(llm_data.get("risk_score"), (int, float)):
        raw_flags = llm_data.get("flagged_patterns") or []
        parsed_flags: list[PromptCategoryFlag] = []
        for item in raw_flags:
            if not isinstance(item, dict):
                continue
            sev = str(item.get("severity", "Medium")).capitalize()
            if sev not in {"Critical", "High", "Medium", "Low"}:
                sev = "Medium"
            parsed_flags.append(
                PromptCategoryFlag(
                    category=str(item.get("category", "INSECURE_INTENT"))[:60],
                    severity=sev,  # type: ignore[arg-type]
                    evidence=str(item.get("evidence", "Identified by LLM risk classifier")),
                    predicted_cwe=str(item.get("predicted_cwe", "CWE-693: Protection Mechanism Failure")),
                    mitigation=str(item.get("mitigation", "Apply Mal secure coding SDK guardrails.")),
                )
            )
        # Never allow LLM to completely miss explicit heuristic critical flags
        existing_cats = {f.category for f in parsed_flags}
        for hf in heuristic["flagged_patterns"]:  # type: ignore[index]
            if hf.severity in {"Critical", "High"} and hf.category not in existing_cats:
                parsed_flags.append(hf)

        score = max(int(llm_data["risk_score"]), int(heuristic["risk_score"]))  # type: ignore[arg-type]
        score = max(0, min(100, score))
        llm_level = str(llm_data.get("risk_level", heuristic["risk_level"])).capitalize()
        if llm_level not in {"Critical", "High", "Medium", "Low"}:
            llm_level = str(heuristic["risk_level"])
        # Ensure risk_level reflects highest score/flag
        if score >= 75 or any(f.severity == "Critical" for f in parsed_flags):
            llm_level = "Critical"
        elif score >= 45 or any(f.severity == "High" for f in parsed_flags):
            if llm_level not in {"Critical"}:
                llm_level = "High"

        result_flags = parsed_flags
        islamic_note = str(llm_data.get("islamic_finance_precheck") or heuristic["islamic_finance_precheck"])
        explanation = str(llm_data.get("explanation") or heuristic["explanation"])
        hardened_prompt = str(llm_data.get("hardened_prompt") or heuristic["hardened_prompt"])
    else:
        score = int(heuristic["risk_score"])  # type: ignore[arg-type]
        llm_level = str(heuristic["risk_level"])
        result_flags = heuristic["flagged_patterns"]  # type: ignore[assignment]
        islamic_note = str(heuristic["islamic_finance_precheck"])
        explanation = str(heuristic["explanation"])
        hardened_prompt = str(heuristic["hardened_prompt"])

    if not result_flags:
        status = "CLEAN"
    elif apply_guardrails:
        status = "FLAGGED_GUARDRAILS_INJECTED"
    else:
        status = "FLAGGED_HIGH_RISK"

    predicted_cwes = list(dict.fromkeys(f.predicted_cwe for f in result_flags))
    latency_ms = max(1, int((time.perf_counter() - t0) * 1000))

    return PromptRiskResult(
        risk_score=score,
        risk_level=llm_level,  # type: ignore[arg-type]
        status=status,  # type: ignore[arg-type]
        flagged_patterns=result_flags,
        predicted_cwes=predicted_cwes,
        islamic_finance_precheck=islamic_note,
        explanation=explanation,
        hardened_prompt=hardened_prompt,
        engine_used=engine,
        latency_ms=latency_ms,
    )
