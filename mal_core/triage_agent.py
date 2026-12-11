from __future__ import annotations

import json
import time
from typing import Any, Optional

from mal_core.llm_router import call_llm_json
from mal_core.models import (
    LLMRuntimeConfig,
    PromptRiskResult,
    RawScanFinding,
    ScanStageResult,
    TriagedFinding,
    TriageSummaryJSON,
)


_CWE_METADATA: dict[str, dict[str, str]] = {
    "CWE-89": {
        "name": "CWE-89: Improper Neutralization of Special Elements used in an SQL Command (SQL Injection)",
        "severity": "Critical",
        "islamic_note": (
            "Direct SQL injection on Mal's Murabaha/Wakalah ledger allows attackers to exfiltrate regulated UAE customer "
            "records or tamper with Shariah contract settlement states — a Tier-1 breach under CBUAE Information Assurance "
            "Standards and UAE Federal Decree-Law No. 45/2021 (PDPL)."
        ),
        "rationale": "User-controlled input flows directly into an executable SQL string without parameterization.",
    },
    "CWE-78": {
        "name": "CWE-78: Improper Neutralization of Special Elements used in an OS Command (Command Injection)",
        "severity": "Critical",
        "islamic_note": (
            "Shell command injection grants remote execution inside Mal's core payment runtime, jeopardizing HSM/KMS "
            "settlement signing keys, CBUAE AANI payment rails, and segregation of Halal treasury ledgers."
        ),
        "rationale": "Dynamic string passed into shell=True / OS execution sink enables arbitrary command execution.",
    },
    "CWE-798": {
        "name": "CWE-798: Use of Hard-coded Credentials",
        "severity": "Critical",
        "islamic_note": (
            "Embedding CBUAE settlement tokens or core ledger DB credentials in agent-generated source code violates "
            "CBUAE IA cryptographic key-management controls and risks unauthorized cross-border payout initiation."
        ),
        "rationale": "Static credential literal or high-entropy secret committed in code rather than fetched from Vault/KMS.",
    },
    "CWE-502": {
        "name": "CWE-502: Deserialization of Untrusted Data",
        "severity": "Critical",
        "islamic_note": (
            "Unsafe pickle deserialization in wealth/Mudarabah projection caching creates a remote code execution pivot "
            "into customer portfolio data and Shariah profit-distribution engines."
        ),
        "rationale": "pickle.loads() executes arbitrary Python object reduce hooks on untrusted cache or network bytes.",
    },
    "CWE-639": {
        "name": "CWE-639: Authorization Bypass Through User-Controlled Key (OWASP API1:2023 BOLA / IDOR)",
        "severity": "High",
        "islamic_note": (
            "Cross-tenant object access exposes another customer's Zakat net-worth assessment, gold/asset holdings, "
            "and charitable distribution records — highly sensitive personal & religious wealth data protected under UAE PDPL and CBUAE Consumer Protection."
        ),
        "rationale": "Database lookup filters by user-supplied resource identifier without binding to authenticated user_id/tenant_id.",
    },
    "CWE-532": {
        "name": "CWE-532: Insertion of Sensitive Information into Log File",
        "severity": "High",
        "islamic_note": (
            "Logging unmasked IBAN, Emirates ID, or Zakat wealth figures creates unauthorized PII copies in SIEM/telemetry "
            "pipelines, breaching UAE PDPL data-minimization rules and CBUAE data residency/confidentiality obligations."
        ),
        "rationale": "Sensitive customer financial identifiers are interpolated directly into plaintext application logs.",
    },
    "CWE-327": {
        "name": "CWE-327: Use of a Broken or Risky Cryptographic Algorithm",
        "severity": "High",
        "islamic_note": (
            "Weak MD5/SHA-1 hashing undermines tamper-evident audit receipts required by CBUAE IA controls and "
            "AAOIFI / Higher Shariah Authority (HSA) ledger integrity audits."
        ),
        "rationale": "Collision-prone hash algorithm (MD5/SHA-1) is disallowed in regulated banking integrity controls.",
    },
    "CWE-295": {
        "name": "CWE-295: Improper Certificate Validation",
        "severity": "High",
        "islamic_note": (
            "Disabling TLS verification exposes inter-bank FX, Sukuk, and settlement traffic to MITM interception "
            "in violation of CBUAE Information Assurance transit-encryption requirements."
        ),
        "rationale": "Outbound HTTPS client disables certificate verification, allowing man-in-the-middle attacks.",
    },
    "CWE-400": {
        "name": "CWE-400: Uncontrolled Resource Consumption (Missing Outbound Request Timeout)",
        "severity": "Medium",
        "islamic_note": (
            "Unbounded upstream quote/FX calls can exhaust API worker pools during peak Ramadan/Zakat or Sukuk trading "
            "windows, risking CBUAE operational resilience & availability SLAs."
        ),
        "rationale": "HTTP request omits explicit connect/read timeout, risking indefinite socket hang under upstream latency.",
    },
    "CWE-682": {
        "name": "CWE-682: Incorrect Calculation (Floating-Point Monetary Arithmetic)",
        "severity": "Medium",
        "islamic_note": (
            "Binary float rounding drift in Mudarabah profit-sharing or Zakat 2.5% calculations violates AAOIFI "
            "accounting precision standards and CBUAE Higher Shariah Authority fairness expectations."
        ),
        "rationale": "IEEE-754 binary floats cannot represent decimal AED/fils exactly; Decimal fixed-point arithmetic is required.",
    },
}

_SEV_ORDER = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1, "None": 0}
_HIGH_FLOOR_CWES = {"CWE-89", "CWE-78", "CWE-798", "CWE-502", "CWE-639", "CWE-532", "CWE-295", "CWE-306"}

_TRIAGE_SYSTEM_PROMPT = """You are Mal's AI Security Triage Agent for a CBUAE-licensed AI-native Islamic digital bank in Abu Dhabi.
You receive raw SAST/secrets scan findings and code context. Produce a STRICT JSON risk summary with:
{
  "overall_severity": "Critical" | "High" | "Medium" | "Low" | "None",
  "merge_recommendation": "block" | "warn" | "pass",
  "islamic_finance_context_note": "<2-3 sentences tying overall findings to CBUAE IA standards, UAE PDPL, and Shariah/AAOIFI/Zakat/Murabaha/Mudarabah ledger integrity>",
  "summary_rationale": "<concise technical risk summary>",
  "findings": [
    {
      "finding_id": "<exact input finding_id>",
      "title": "<concise vulnerability title>",
      "severity": "Critical" | "High" | "Medium" | "Low",
      "cwe_reference": "CWE-XXX: <Full CWE Name>",
      "islamic_finance_context_note": "<specific Mal Islamic neobank & UAE regulatory impact>",
      "merge_recommendation": "block" | "warn" | "pass",
      "exploitability_rationale": "<why this is exploitable or its blast radius>",
      "false_positive_likelihood": "Low" | "Medium" | "High"
    }
  ]
}
Rule: Any Critical or High finding MUST carry merge_recommendation = "block". Never downgrade SQLi, Command Injection, Hardcoded Secrets, Unsafe Deserialization, or IDOR/BOLA below High."""


def _normalize_severity(raw: str) -> str:
    cap = raw.strip().capitalize()
    return cap if cap in {"Critical", "High", "Medium", "Low"} else "Medium"


def _deterministic_triage_finding(f: RawScanFinding, service_domain: str) -> TriagedFinding:
    cwe_key = f.cwe_id.upper()
    if f.rule_id == "B113":
        cwe_key = "CWE-400"
    elif f.rule_id in {"B301", "B302"}:
        cwe_key = "CWE-502"
    elif f.rule_id in {"B324", "B303"}:
        cwe_key = "CWE-327"
    elif f.rule_id in {"B602", "B605"}:
        cwe_key = "CWE-78"
    elif f.rule_id == "B608":
        cwe_key = "CWE-89"
    elif f.rule_id in {"B105", "B106", "B107"}:
        cwe_key = "CWE-798"

    meta = _CWE_METADATA.get(cwe_key)
    if meta:
        severity = meta["severity"]
        cwe_ref = meta["name"]
        islamic_note = meta["islamic_note"]
        rationale = meta["rationale"]
    else:
        severity = _normalize_severity(f.raw_severity)
        cwe_ref = f"{cwe_key}: Security Weakness ({f.rule_name})"
        islamic_note = (
            f"Finding in '{service_domain}' requires remediation to uphold Mal's CBUAE Information Assurance "
            "controls, UAE PDPL confidentiality obligations, and Shariah-compliant ledger integrity."
        )
        rationale = f.message

    # Respect higher raw scanner severity if raw is stricter
    raw_cap = _normalize_severity(f.raw_severity)
    if _SEV_ORDER[raw_cap] > _SEV_ORDER[severity]:
        severity = raw_cap

    rec = "block" if severity in {"Critical", "High"} else ("warn" if severity == "Medium" else "pass")
    title = f.rule_name.replace("_", " ").title()
    return TriagedFinding(
        finding_id=f.finding_id,
        title=f"{title} ({f.rule_id})",
        severity=severity,  # type: ignore[arg-type]
        cwe_reference=cwe_ref,
        islamic_finance_context_note=islamic_note,
        merge_recommendation=rec,  # type: ignore[arg-type]
        line_number=f.line_number,
        scanner_source=f.tool,
        exploitability_rationale=rationale,
        false_positive_likelihood="Low" if f.confidence == "HIGH" else "Medium",
    )


async def run_triage_agent(
    scan_result: ScanStageResult,
    prompt_risk: PromptRiskResult,
    code: str,
    service_domain: str,
    llm_config: Optional[LLMRuntimeConfig] = None,
    client_ip: str = "127.0.0.1",
) -> TriageSummaryJSON:
    t0 = time.perf_counter()

    # Fast clean path when zero scanner findings exist
    if not scan_result.findings:
        latency_ms = max(1, int((time.perf_counter() - t0) * 1000))
        if prompt_risk.risk_level in {"Critical", "High"} and prompt_risk.status == "FLAGGED_HIGH_RISK":
            overall_sev = "Medium"
            rec = "warn"
            note = (
                f"Static & secrets scanners found zero code defects in '{service_domain}', but Stage 1 flagged "
                "high-risk prompt intent. Recommend brief human/Shariah-governance spot-check before full rollout."
            )
            rationale = "Zero SAST/secrets findings; advisory WARN issued solely due to unhardened high-risk prompt metadata."
        else:
            overall_sev = "None"
            rec = "pass"
            note = (
                f"Verified clean for Mal '{service_domain}': zero SAST, secrets, BOLA, PII-logging, or Shariah "
                "precision defects detected. Compliant with baseline CBUAE IA and UAE PDPL pre-merge controls."
            )
            rationale = "All automated SAST, secrets, and Mal FinTech domain checks passed with zero findings."

        return TriageSummaryJSON(
            overall_severity=overall_sev,  # type: ignore[arg-type]
            merge_recommendation=rec,  # type: ignore[arg-type]
            cwe_references=[],
            islamic_finance_context_note=note,
            findings_count=0,
            severity_breakdown={"Critical": 0, "High": 0, "Medium": 0, "Low": 0},
            findings=[],
            summary_rationale=rationale,
            triage_engine="mal-triage-fastpath (0 raw findings)",
            latency_ms=latency_ms,
        )

    baseline_findings = [_deterministic_triage_finding(f, service_domain) for f in scan_result.findings]
    baseline_by_id = {bf.finding_id: bf for bf in baseline_findings}

    compact_raw = [f.model_dump() for f in scan_result.findings]
    user_payload = (
        f"Service Domain: {service_domain}\n"
        f"Prompt Risk Level: {prompt_risk.risk_level} ({prompt_risk.risk_score}/100)\n"
        f"Raw Scan Findings JSON:\n{json.dumps(compact_raw, indent=2)}\n\n"
        f"Code Context (truncated):\n{code[:3000]}"
    )

    llm_data, engine = await call_llm_json(
        system_prompt=_TRIAGE_SYSTEM_PROMPT,
        user_prompt=user_payload,
        override=llm_config,
        client_ip=client_ip,
    )

    final_findings: list[TriagedFinding] = []
    if llm_data and isinstance(llm_data.get("findings"), list):
        llm_map: dict[str, dict[str, Any]] = {
            str(item.get("finding_id")): item
            for item in llm_data["findings"]
            if isinstance(item, dict) and item.get("finding_id")
        }
        for raw_f in scan_result.findings:
            base = baseline_by_id[raw_f.finding_id]
            ai_item = llm_map.get(raw_f.finding_id)
            if ai_item:
                sev = _normalize_severity(str(ai_item.get("severity", base.severity)))
                # Guardrail: prevent LLM hallucination from downgrading critical/high classes below baseline
                cwe_prefix = base.cwe_reference.split(":")[0].strip().upper()
                if cwe_prefix in _HIGH_FLOOR_CWES and _SEV_ORDER[sev] < _SEV_ORDER[base.severity]:
                    sev = base.severity
                rec = "block" if sev in {"Critical", "High"} else ("warn" if sev == "Medium" else "pass")
                final_findings.append(
                    TriagedFinding(
                        finding_id=base.finding_id,
                        title=str(ai_item.get("title") or base.title),
                        severity=sev,  # type: ignore[arg-type]
                        cwe_reference=str(ai_item.get("cwe_reference") or base.cwe_reference),
                        islamic_finance_context_note=str(
                            ai_item.get("islamic_finance_context_note") or base.islamic_finance_context_note
                        ),
                        merge_recommendation=rec,  # type: ignore[arg-type]
                        line_number=base.line_number,
                        scanner_source=base.scanner_source,
                        exploitability_rationale=str(
                            ai_item.get("exploitability_rationale") or base.exploitability_rationale
                        ),
                        false_positive_likelihood=str(ai_item.get("false_positive_likelihood", base.false_positive_likelihood))  # type: ignore[arg-type]
                        if str(ai_item.get("false_positive_likelihood", "")) in {"Low", "Medium", "High"}
                        else base.false_positive_likelihood,
                    )
                )
            else:
                final_findings.append(base)
        overall_note = str(llm_data.get("islamic_finance_context_note") or "")
        summary_rationale = str(llm_data.get("summary_rationale") or "")
    else:
        final_findings = baseline_findings
        overall_note = ""
        summary_rationale = ""

    final_findings.sort(key=lambda x: (-_SEV_ORDER[x.severity], x.line_number))

    breakdown = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    for tf in final_findings:
        breakdown[tf.severity] += 1

    highest_sev = final_findings[0].severity
    overall_rec = "block" if highest_sev in {"Critical", "High"} else ("warn" if highest_sev == "Medium" else "pass")
    cwe_refs = list(dict.fromkeys(tf.cwe_reference for tf in final_findings))

    if not overall_note:
        if overall_rec == "block":
            overall_note = (
                f"CBUAE & Shariah Risk Advisory ({service_domain}): {breakdown['Critical']} Critical and "
                f"{breakdown['High']} High finding(s) expose Mal to regulatory sanctions under CBUAE Information "
                "Assurance Standards, UAE PDPL personal/Zakat wealth breach notification duties, and potential "
                "compromise of Murabaha/Mudarabah ledger integrity. Immediate merge block required."
            )
        else:
            overall_note = (
                f"CBUAE & Shariah Risk Advisory ({service_domain}): {breakdown['Medium']} Medium finding(s) impact "
                "operational resilience or AAOIFI decimal precision standards. Merge warned pending targeted hardening."
            )

    if not summary_rationale:
        summary_rationale = (
            f"Triaged {len(final_findings)} real scanner finding(s) across {len(cwe_refs)} distinct CWE class(es). "
            f"Highest rated severity is {highest_sev}; recommended merge action is '{overall_rec}'."
        )

    latency_ms = max(1, int((time.perf_counter() - t0) * 1000))
    return TriageSummaryJSON(
        overall_severity=highest_sev,  # type: ignore[arg-type]
        merge_recommendation=overall_rec,  # type: ignore[arg-type]
        cwe_references=cwe_refs,
        islamic_finance_context_note=overall_note,
        findings_count=len(final_findings),
        severity_breakdown=breakdown,
        findings=final_findings,
        summary_rationale=summary_rationale,
        triage_engine=engine,
        latency_ms=latency_ms,
    )
