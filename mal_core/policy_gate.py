from __future__ import annotations

import hashlib
import time
from datetime import datetime, timezone
from typing import Optional

from mal_core.models import (
    CodeArtifactResult,
    GateDecisionResult,
    RemediationBrief,
    RemediationStep,
    ScanStageResult,
    TriagedFinding,
    TriageSummaryJSON,
)
from mal_core.scenarios import SCENARIOS


_PLAIN_ENGLISH_GUIDES: dict[str, tuple[str, str]] = {
    "CWE-89": (
        "Customer input is pasted straight into a database SQL query, letting an attacker rewrite the query.",
        "Replace string interpolation/f-strings with parameterized placeholders (`?` or `%s`) and pass user values as a tuple.",
    ),
    "CWE-78": (
        "The code launches a system shell command containing dynamic input, allowing arbitrary server command execution.",
        "Remove `shell=True` and shell invocations completely; use native Python APIs or an explicit argument list without a shell.",
    ),
    "CWE-798": (
        "A real API secret or database password is written directly inside source code where anyone with repo access can steal it.",
        "Rotate the credential immediately, delete it from code, and load it at runtime via `os.environ.get(...)` backed by Mal's UAE Vault KMS.",
    ),
    "CWE-502": (
        "Using `pickle.loads()` on cached or external bytes lets a tampered payload run arbitrary Python code on the server.",
        "Switch cache serialization to strict `json.loads()` paired with a Pydantic v2 schema validator.",
    ),
    "CWE-639": (
        "The endpoint fetches a customer's Zakat or account record by ID without checking whether the signed-in user owns it (IDOR/BOLA).",
        "Bind every query to the authenticated principal (`filter_by(id=record_id, user_id=authenticated_user_id)`) and return 404 if missing.",
    ),
    "CWE-532": (
        "Sensitive banking PII (IBAN, Emirates ID, or Zakat wealth figures) is printed directly to plaintext logs.",
        "Mask identifiers to their last 4 characters before logging and strip PII fields from debug telemetry.",
    ),
    "CWE-327": (
        "Weak MD5/SHA-1 hashing is easily forged and fails UAE CSC/NESA IA cryptographic integrity standards.",
        "Replace `hashlib.md5` with `hashlib.sha256` (or `hmac.new(..., hashlib.sha256)` for tamper-evident receipts).",
    ),
    "CWE-400": (
        "An outbound HTTP call has no timeout, so a slow external server can freeze Mal API workers indefinitely.",
        "Pass an explicit `timeout=(3.0, 5.0)` tuple to every `requests`/`httpx` call and handle `TimeoutException`.",
    ),
    "CWE-682": (
        "Binary `float` math introduces tiny rounding errors in AED currency and Shariah Mudarabah/Zakat calculations.",
        "Use `decimal.Decimal` with explicit `ROUND_HALF_UP` quantization (`Decimal('0.01')`) for all financial calculations.",
    ),
}


def _build_remediation_step(priority: int, f: TriagedFinding) -> RemediationStep:
    cwe_prefix = f.cwe_reference.split(":")[0].strip().upper()
    issue, fix = _PLAIN_ENGLISH_GUIDES.get(
        cwe_prefix,
        (
            f"Security issue '{f.title}' was detected on line {f.line_number} ({f.cwe_reference}).",
            "Refactor the affected line following Mal's Secure Coding SDK and re-run the automated pipeline.",
        ),
    )
    return RemediationStep(
        priority=priority,
        finding_id=f.finding_id,
        severity=f.severity,
        plain_english_issue=f"Line {f.line_number}: {issue}",
        how_to_fix=fix,
    )


def _generate_generic_secure_patch(findings: list[TriagedFinding]) -> str:
    cwes = {f.cwe_reference.split(":")[0].strip().upper() for f in findings}
    blocks = [
        "# Recommended Mal Secure Coding Pattern (Drop-In Remediation)",
        "import os, logging, hashlib, json",
        "from decimal import Decimal, ROUND_HALF_UP",
        "",
        "logger = logging.getLogger('mal.secure.service')",
    ]
    if "CWE-798" in cwes:
        blocks.append("API_TOKEN = os.environ['MAL_VAULT_SECRET_TOKEN']  # Injected via UAE Sovereign KMS")
    if "CWE-89" in cwes or "CWE-639" in cwes:
        blocks.extend(
            [
                "",
                "# Enforce parameterized SQL + authenticated tenant ownership scope:",
                "cursor.execute(",
                "    'SELECT id, status FROM contracts WHERE id = ? AND user_id = ?',",
                "    (record_id, authenticated_user_id),",
                ")",
            ]
        )
    if "CWE-502" in cwes:
        blocks.append("cached_obj = json.loads(raw_bytes.decode('utf-8'))  # Never use pickle.loads")
    if "CWE-327" in cwes:
        blocks.append("cache_key = hashlib.sha256(f'{authenticated_user_id}:{record_id}'.encode()).hexdigest()")
    if "CWE-532" in cwes:
        blocks.append("logger.info('Operation completed masked_iban=****%s', iban[-4:])")
    if "CWE-400" in cwes:
        blocks.append("resp = requests.get(url, timeout=(3.0, 5.0))")
    if "CWE-682" in cwes:
        blocks.append("profit_aed = (principal_aed * profit_rate).quantize(Decimal('0.01'), rounding=ROUND_HALF_UP)")
    return "\n".join(blocks)


def evaluate_merge_gate(
    triage: TriageSummaryJSON,
    artifact: CodeArtifactResult,
    service_domain: str,
    scenario_id: Optional[str] = None,
    scan_result: Optional[ScanStageResult] = None,
) -> GateDecisionResult:
    """
    Deterministic Policy-as-Code Gate (MAL-POL-GATE-001).
    Rule: ANY finding rated Critical or High in EITHER the triaged summary OR the independent
    raw/Mal scanner output AUTOMATICALLY blocks the merge and generates a plain-English
    developer remediation brief — guaranteeing an LLM cannot bypass policy enforcement.
    """
    t0 = time.perf_counter()
    now_utc = datetime.now(timezone.utc).isoformat()

    triaged_blockers = [f for f in triage.findings if f.severity in {"Critical", "High"}]
    blocker_ids = [f.finding_id for f in triaged_blockers]
    blocker_id_set = set(blocker_ids)

    # Independent cross-check against raw/Mal scanner severities (defense-in-depth against tampered triage)
    scanner_override_findings: list[TriagedFinding] = []
    deterministic_override = False
    if scan_result is not None:
        for rf in scan_result.findings:
            if rf.raw_severity in {"CRITICAL", "HIGH"} or rf.mal_severity in {"CRITICAL", "HIGH"}:
                if rf.finding_id not in blocker_id_set:
                    deterministic_override = True
                    blocker_id_set.add(rf.finding_id)
                    blocker_ids.append(rf.finding_id)
                    eff = "Critical" if "CRITICAL" in {rf.raw_severity, rf.mal_severity} else "High"
                    scanner_override_findings.append(
                        TriagedFinding(
                            finding_id=rf.finding_id,
                            title=f"{rf.rule_name.replace('_', ' ').title()} ({rf.rule_id})",
                            severity=eff,  # type: ignore[arg-type]
                            cwe_reference=f"{rf.cwe_id}: {rf.rule_name}",
                            islamic_finance_context_note="Deterministic gate override: raw scanner Critical/High finding enforced regardless of triage summary.",
                            merge_recommendation="block",
                            line_number=rf.line_number,
                            scanner_source=rf.tool,
                            exploitability_rationale=rf.message,
                        )
                    )

    all_blocking = triaged_blockers + scanner_override_findings
    medium_findings = [f for f in triage.findings if f.severity == "Medium"]

    if all_blocking:
        decision = "BLOCK"
        merge_allowed = False
        ci_exit_code = 2
        if triage.merge_recommendation != "block":
            deterministic_override = True
    elif medium_findings or triage.merge_recommendation == "warn":
        decision = "WARN"
        merge_allowed = True
        ci_exit_code = 0
    else:
        decision = "PASS"
        merge_allowed = True
        ci_exit_code = 0

    receipt_material = (
        f"MAL-POL-GATE-001|{artifact.sha256}|{decision}|"
        f"{','.join(blocker_ids)}|{now_utc}"
    )
    audit_sha = hashlib.sha256(receipt_material.encode("utf-8")).hexdigest()

    remediation_brief: Optional[RemediationBrief] = None
    if decision in {"BLOCK", "WARN"}:
        target_findings = all_blocking if all_blocking else medium_findings
        steps = [_build_remediation_step(i, tf) for i, tf in enumerate(target_findings, start=1)]

        preset_patch = None
        if scenario_id and scenario_id in SCENARIOS:
            preset_patch = SCENARIOS[scenario_id].get("remediated_code")
        secure_patch = preset_patch or _generate_generic_secure_patch(target_findings)

        if decision == "BLOCK":
            headline = (
                f"Merge Automatically Blocked — {len(all_blocking)} Critical/High Security "
                f"Issue(s) Must Be Fixed Before Release"
            )
            plain_summary = (
                f"Your agent-generated change in '{artifact.filename}' cannot merge to main yet because "
                f"our deterministic policy gate found {len(all_blocking)} Critical or High risk issue(s). "
                "Follow the plain-English checklist below — or feed the self-healing prompt back to your coding "
                "agent — and push a fresh commit to clear the gate automatically."
            )
        else:
            headline = (
                f"Merge Allowed With Security Warning — {len(target_findings)} Medium Advisory Item(s) Flagged"
            )
            plain_summary = (
                f"No Critical or High blockers were found in '{artifact.filename}', so deployment can proceed "
                "to canary with an automated AppSec/Shariah advisory ticket attached for follow-up hardening."
            )

        agent_prompt = (
            f"Refactor {artifact.filename} in '{service_domain}' to eliminate these security gate findings: "
            + "; ".join(f"{s.finding_id} ({s.how_to_fix})" for s in steps)
            + ". Preserve business behavior and verify zero Bandit/detect-secrets/BOLA findings."
        )

        remediation_brief = RemediationBrief(
            headline=headline,
            plain_english_summary=plain_summary,
            why_it_matters_at_mal=triage.islamic_finance_context_note,
            steps=steps,
            secure_code_patch=secure_patch,
            agent_self_heal_prompt=agent_prompt,
        )

    latency_ms = max(1, int((time.perf_counter() - t0) * 1000))
    return GateDecisionResult(
        decision=decision,  # type: ignore[arg-type]
        merge_allowed=merge_allowed,
        ci_exit_code=ci_exit_code,
        blocking_findings_count=len(all_blocking),
        high_critical_ids=blocker_ids,
        deterministic_override_triggered=deterministic_override,
        audit_receipt_sha256=audit_sha,
        evaluated_at_utc=now_utc,
        remediation_brief=remediation_brief,
        latency_ms=latency_ms,
    )
