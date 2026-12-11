from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Any

from mal_core.models import RawScanFinding, ScannerToolTelemetry, ScanStageResult


_BANDIT_BANKING_ELEVATIONS: dict[str, tuple[str, str]] = {
    "B608": ("CRITICAL", "Mal FinTech Policy elevates SQL injection in banking/ledger services to CRITICAL."),
    "B602": ("CRITICAL", "Mal FinTech Policy elevates shell=True OS command execution to CRITICAL."),
    "B605": ("CRITICAL", "Mal FinTech Policy elevates os.system shell execution to CRITICAL."),
    "B301": ("CRITICAL", "Mal FinTech Policy elevates unsafe pickle deserialization (RCE) to CRITICAL."),
    "B105": ("HIGH", "Mal FinTech Policy elevates hardcoded credential strings in banking services to HIGH."),
    "B106": ("HIGH", "Mal FinTech Policy elevates hardcoded password arguments to HIGH."),
    "B107": ("HIGH", "Mal FinTech Policy elevates hardcoded password defaults to HIGH."),
}

_SEV_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}


def get_scanner_versions() -> dict[str, str]:
    versions: dict[str, str] = {}
    try:
        import bandit  # type: ignore

        versions["bandit"] = getattr(bandit, "__version__", "installed")
    except Exception:
        versions["bandit"] = "unavailable"

    try:
        import detect_secrets  # type: ignore

        versions["detect_secrets"] = getattr(detect_secrets, "__version__", "installed")
    except Exception:
        versions["detect_secrets"] = "unavailable"

    gitleaks_bin = shutil.which("gitleaks")
    if gitleaks_bin:
        try:
            proc = subprocess.run([gitleaks_bin, "version"], capture_output=True, text=True, timeout=5)
            versions["gitleaks"] = proc.stdout.strip() or "installed"
        except Exception:
            versions["gitleaks"] = "installed"
    else:
        versions["gitleaks"] = "optional (enabled in Docker/Render)"

    versions["mal_fintech_rules"] = "1.1.0"
    return versions


def _line_snippet(lines: list[str], line_no: int) -> str:
    idx = max(0, min(len(lines) - 1, line_no - 1))
    return lines[idx].strip()[:180] if lines else ""


def _run_bandit(tmp_file: str, code_lines: list[str]) -> tuple[list[RawScanFinding], ScannerToolTelemetry, dict[str, Any]]:
    t0 = time.perf_counter()
    ver = get_scanner_versions().get("bandit", "unknown")
    findings: list[RawScanFinding] = []
    raw_json: dict[str, Any] = {}

    if not tmp_file.lower().endswith(".py"):
        return (
            findings,
            ScannerToolTelemetry(
                name="Bandit (Real Python AST SAST)",
                version=ver,
                status="skipped",
                findings_count=0,
                duration_ms=1,
            ),
            {"skipped": "Non-Python file; Bandit runs on .py sources"},
        )

    try:
        proc = subprocess.run(
            [sys.executable, "-m", "bandit", "-f", "json", "-q", tmp_file],
            capture_output=True,
            text=True,
            timeout=15,
        )
        # Bandit returns exit code 0 when clean, 1 when findings are discovered, >=2 on error.
        if proc.returncode in (0, 1) and proc.stdout.strip():
            raw_json = json.loads(proc.stdout)
            for idx, item in enumerate(raw_json.get("results", []), start=1):
                cwe_obj = item.get("issue_cwe") or {}
                cwe_num = cwe_obj.get("id")
                cwe_str = f"CWE-{cwe_num}" if cwe_num else "CWE-703"

                # Preserve Bandit's EXACT verbatim severity in raw_severity
                tool_sev = str(item.get("issue_severity", "MEDIUM")).upper()
                if tool_sev not in _SEV_RANK:
                    tool_sev = "MEDIUM"

                test_id = str(item.get("test_id", "B000"))
                mal_sev = tool_sev
                elevation_reason = None
                if test_id in _BANDIT_BANKING_ELEVATIONS:
                    cand_sev, reason = _BANDIT_BANKING_ELEVATIONS[test_id]
                    if _SEV_RANK[cand_sev] > _SEV_RANK[tool_sev]:
                        mal_sev = cand_sev
                        elevation_reason = reason

                line_no = int(item.get("line_number") or 1)
                conf = str(item.get("issue_confidence", "MEDIUM")).upper()
                if conf not in {"HIGH", "MEDIUM", "LOW"}:
                    conf = "MEDIUM"

                findings.append(
                    RawScanFinding(
                        finding_id=f"BANDIT-{test_id}-L{line_no}-{idx}",
                        tool=f"Bandit v{ver} (AST SAST)",
                        rule_id=test_id,
                        rule_name=str(item.get("test_name", "bandit_issue")),
                        raw_severity=tool_sev,  # type: ignore[arg-type]
                        mal_severity=mal_sev,  # type: ignore[arg-type]
                        elevation_reason=elevation_reason,
                        confidence=conf,  # type: ignore[arg-type]
                        cwe_id=cwe_str,
                        cwe_link=cwe_obj.get("link") or item.get("more_info"),
                        line_number=line_no,
                        code_snippet=_line_snippet(code_lines, line_no),
                        message=str(item.get("issue_text", "Bandit SAST finding")),
                    )
                )
            duration_ms = max(1, int((time.perf_counter() - t0) * 1000))
            return (
                findings,
                ScannerToolTelemetry(
                    name="Bandit (Real Python AST SAST)",
                    version=ver,
                    status="executed",
                    findings_count=len(findings),
                    duration_ms=duration_ms,
                ),
                raw_json,
            )

        duration_ms = max(1, int((time.perf_counter() - t0) * 1000))
        return (
            findings,
            ScannerToolTelemetry(
                name="Bandit (Real Python AST SAST)",
                version=ver,
                status="error",
                findings_count=0,
                duration_ms=duration_ms,
            ),
            {"returncode": proc.returncode, "stderr": proc.stderr[:500]},
        )
    except Exception as exc:
        duration_ms = max(1, int((time.perf_counter() - t0) * 1000))
        return (
            findings,
            ScannerToolTelemetry(
                name="Bandit (Real Python AST SAST)",
                version=ver,
                status="error",
                findings_count=0,
                duration_ms=duration_ms,
            ),
            {"error": str(exc)},
        )


def _run_detect_secrets(tmp_file: str, code_lines: list[str]) -> tuple[list[RawScanFinding], ScannerToolTelemetry, dict[str, Any]]:
    t0 = time.perf_counter()
    ver = get_scanner_versions().get("detect_secrets", "unknown")
    findings: list[RawScanFinding] = []
    raw_json: dict[str, Any] = {}

    try:
        from detect_secrets.core.secrets_collection import SecretsCollection  # type: ignore
        from detect_secrets.settings import default_settings  # type: ignore

        secrets = SecretsCollection()
        with default_settings():
            secrets.scan_file(tmp_file)

        raw_dict = secrets.json()
        raw_json = {"results": raw_dict}
        seen_lines: set[tuple[int, str]] = set()
        idx = 0
        for _, entries in raw_dict.items():
            for entry in entries:
                line_no = int(entry.get("line_number", 1))
                stype = str(entry.get("type", "Hardcoded Secret"))
                key = (line_no, stype)
                if key in seen_lines:
                    continue
                seen_lines.add(key)
                idx += 1
                findings.append(
                    RawScanFinding(
                        finding_id=f"SECRET-{idx}-L{line_no}",
                        tool=f"detect-secrets v{ver} (Secrets Engine)",
                        rule_id=re.sub(r"[^A-Za-z0-9]+", "_", stype).upper(),
                        rule_name=stype,
                        raw_severity="HIGH",
                        mal_severity="CRITICAL",
                        elevation_reason="Mal FinTech Policy elevates committed secrets in banking repos to CRITICAL.",
                        confidence="HIGH",
                        cwe_id="CWE-798",
                        cwe_link="https://cwe.mitre.org/data/definitions/798.html",
                        line_number=line_no,
                        code_snippet=_line_snippet(code_lines, line_no),
                        message=f"Potential hardcoded credential detected ({stype}). Secrets must be stored in UAE Sovereign KMS / Vault.",
                    )
                )

        duration_ms = max(1, int((time.perf_counter() - t0) * 1000))
        return (
            findings,
            ScannerToolTelemetry(
                name="detect-secrets (Real Secrets Scanner)",
                version=ver,
                status="executed",
                findings_count=len(findings),
                duration_ms=duration_ms,
            ),
            raw_json,
        )
    except Exception as exc:
        duration_ms = max(1, int((time.perf_counter() - t0) * 1000))
        return (
            findings,
            ScannerToolTelemetry(
                name="detect-secrets (Real Secrets Scanner)",
                version=ver,
                status="error",
                findings_count=0,
                duration_ms=duration_ms,
            ),
            {"error": str(exc)},
        )


def _run_gitleaks_if_available(
    tmp_dir: str, code_lines: list[str]
) -> tuple[list[RawScanFinding], ScannerToolTelemetry | None, dict[str, Any] | None]:
    gitleaks_bin = shutil.which("gitleaks")
    if not gitleaks_bin:
        return [], None, None

    t0 = time.perf_counter()
    report_path = os.path.join(tmp_dir, "gitleaks_report.json")
    findings: list[RawScanFinding] = []
    try:
        proc = subprocess.run(
            [
                gitleaks_bin,
                "detect",
                "--no-git",
                "--source",
                tmp_dir,
                "--report-format",
                "json",
                "--report-path",
                report_path,
                "--exit-code",
                "0",
            ],
            capture_output=True,
            text=True,
            timeout=15,
        )
        raw_entries: list[dict[str, Any]] = []
        if os.path.exists(report_path):
            with open(report_path, "r", encoding="utf-8") as fh:
                loaded = json.load(fh)
                if isinstance(loaded, list):
                    raw_entries = loaded

        for idx, item in enumerate(raw_entries, start=1):
            line_no = int(item.get("StartLine", 1))
            rule_id = str(item.get("RuleID", "generic-secret"))
            findings.append(
                RawScanFinding(
                    finding_id=f"GITLEAKS-{idx}-L{line_no}",
                    tool="Gitleaks CLI (Secrets Scanner)",
                    rule_id=rule_id,
                    rule_name=str(item.get("Description", rule_id)),
                    raw_severity="HIGH",
                    mal_severity="CRITICAL",
                    elevation_reason="Mal FinTech Policy elevates committed secrets detected by Gitleaks to CRITICAL.",
                    confidence="HIGH",
                    cwe_id="CWE-798",
                    cwe_link="https://cwe.mitre.org/data/definitions/798.html",
                    line_number=line_no,
                    code_snippet=_line_snippet(code_lines, line_no),
                    message=f"Gitleaks matched rule '{rule_id}' on line {line_no}.",
                )
            )
        duration_ms = max(1, int((time.perf_counter() - t0) * 1000))
        return (
            findings,
            ScannerToolTelemetry(
                name="Gitleaks (Real CLI Secrets Scanner)",
                version=get_scanner_versions().get("gitleaks", "cli"),
                status="executed",
                findings_count=len(findings),
                duration_ms=duration_ms,
            ),
            {"returncode": proc.returncode, "findings": raw_entries},
        )
    except Exception as exc:
        duration_ms = max(1, int((time.perf_counter() - t0) * 1000))
        return (
            [],
            ScannerToolTelemetry(
                name="Gitleaks (Real CLI Secrets Scanner)",
                version="cli",
                status="error",
                findings_count=0,
                duration_ms=duration_ms,
            ),
            {"error": str(exc)},
        )


def _run_mal_fintech_rules(code: str, filename: str, code_lines: list[str]) -> tuple[list[RawScanFinding], ScannerToolTelemetry, dict[str, Any]]:
    t0 = time.perf_counter()
    findings: list[RawScanFinding] = []
    rule_hits: list[dict[str, Any]] = []
    lower_file = filename.lower()

    for line_no, line in enumerate(code_lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith("//"):
            continue

        # 1. BOLA / IDOR: ORM lookup by id/assessment_id/account_id without authenticated user/tenant filter
        if re.search(r"\.filter_by\s*\([^)]*\b(id|account_id|assessment_id|contract_id)\s*=", line):
            if not re.search(r"\b(user_id|customer_id|owner_id|tenant_id|authenticated_user_id)\b", line):
                rule_hits.append({"rule": "MAL-BOLA-001", "line": line_no})
                findings.append(
                    RawScanFinding(
                        finding_id=f"MAL-BOLA-001-L{line_no}",
                        tool="Mal FinTech Policy Scanner v1.1",
                        rule_id="MAL-BOLA-001",
                        rule_name="missing_tenant_ownership_scope",
                        raw_severity="HIGH",
                        mal_severity="HIGH",
                        confidence="HIGH",
                        cwe_id="CWE-639",
                        cwe_link="https://cwe.mitre.org/data/definitions/639.html",
                        line_number=line_no,
                        code_snippet=stripped[:180],
                        message="Object lookup queries financial/Zakat record by user-supplied ID without authenticated user_id/tenant_id ownership filter (OWASP API1:2023 BOLA/IDOR).",
                    )
                )

        # 2. Plaintext banking PII logging
        if re.search(r"\b(logger\.\w+|logging\.\w+|print|console\.log)\s*\(", line):
            if re.search(r"\b(iban|emirates_id|card_number|cvv|passport|net_worth|zakat_total)\b", line, flags=re.IGNORECASE):
                if "mask" not in line.lower():
                    rule_hits.append({"rule": "MAL-PII-LOG-002", "line": line_no})
                    findings.append(
                        RawScanFinding(
                            finding_id=f"MAL-PII-LOG-002-L{line_no}",
                            tool="Mal FinTech Policy Scanner v1.1",
                            rule_id="MAL-PII-LOG-002",
                            rule_name="plaintext_banking_pii_logging",
                            raw_severity="HIGH",
                            mal_severity="HIGH",
                            confidence="HIGH",
                            cwe_id="CWE-532",
                            cwe_link="https://cwe.mitre.org/data/definitions/532.html",
                            line_number=line_no,
                            code_snippet=stripped[:180],
                            message="Unmasked regulated customer banking PII (IBAN / Emirates ID / Zakat net-worth) written to application logs.",
                        )
                    )

        # 3. Floating-point arithmetic on monetary / Mudarabah / Zakat / profit calculations
        if re.search(r"\bfloat\s*\(", line) and re.search(
            r"(amount|principal|profit|zakat|mudarabah|murabaha|wakalah|balance|aed|rate|share)",
            line,
            flags=re.IGNORECASE,
        ):
            rule_hits.append({"rule": "MAL-SHARIAH-MATH-003", "line": line_no})
            findings.append(
                RawScanFinding(
                    finding_id=f"MAL-SHARIAH-MATH-003-L{line_no}",
                    tool="Mal FinTech Policy Scanner v1.1",
                    rule_id="MAL-SHARIAH-MATH-003",
                    rule_name="float_monetary_precision_drift",
                    raw_severity="MEDIUM",
                    mal_severity="MEDIUM",
                    confidence="HIGH",
                    cwe_id="CWE-682",
                    cwe_link="https://cwe.mitre.org/data/definitions/682.html",
                    line_number=line_no,
                    code_snippet=stripped[:180],
                    message="Binary floating-point arithmetic used for Islamic finance profit/ledger calculation; use decimal.Decimal with explicit rounding.",
                )
            )

        # 4. Non-Python JS/TS SQLi or unsafe execution
        if lower_file.endswith((".js", ".ts", ".jsx", ".tsx")):
            if re.search(r"(SELECT|INSERT|UPDATE|DELETE).*\$\{", line, flags=re.IGNORECASE):
                rule_hits.append({"rule": "MAL-JS-SQLI-004", "line": line_no})
                findings.append(
                    RawScanFinding(
                        finding_id=f"MAL-JS-SQLI-004-L{line_no}",
                        tool="Mal FinTech Policy Scanner v1.1",
                        rule_id="MAL-JS-SQLI-004",
                        rule_name="template_literal_sql_injection",
                        raw_severity="CRITICAL",
                        mal_severity="CRITICAL",
                        confidence="HIGH",
                        cwe_id="CWE-89",
                        cwe_link="https://cwe.mitre.org/data/definitions/89.html",
                        line_number=line_no,
                        code_snippet=stripped[:180],
                        message="Template-literal SQL string interpolation detected in JavaScript/TypeScript code.",
                    )
                )
            if re.search(r"\b(eval\s*\(|child_process\.exec\s*\()", line):
                rule_hits.append({"rule": "MAL-JS-EXEC-005", "line": line_no})
                findings.append(
                    RawScanFinding(
                        finding_id=f"MAL-JS-EXEC-005-L{line_no}",
                        tool="Mal FinTech Policy Scanner v1.1",
                        rule_id="MAL-JS-EXEC-005",
                        rule_name="unsafe_js_execution",
                        raw_severity="CRITICAL",
                        mal_severity="CRITICAL",
                        confidence="HIGH",
                        cwe_id="CWE-78",
                        cwe_link="https://cwe.mitre.org/data/definitions/78.html",
                        line_number=line_no,
                        code_snippet=stripped[:180],
                        message="Unsafe dynamic code/command execution sink detected in JavaScript/TypeScript.",
                    )
                )

    duration_ms = max(1, int((time.perf_counter() - t0) * 1000))
    return (
        findings,
        ScannerToolTelemetry(
            name="Mal FinTech Policy Scanner (Domain AST/Pattern Rules)",
            version="1.1.0",
            status="executed",
            findings_count=len(findings),
            duration_ms=duration_ms,
        ),
        {"rules_evaluated": 5, "hits": rule_hits},
    )


def run_security_scan(code: str, filename: str = "service.py") -> ScanStageResult:
    t0 = time.perf_counter()
    safe_name = os.path.basename(filename).strip() or "service.py"
    safe_name = re.sub(r"[^A-Za-z0-9._-]", "_", safe_name)
    code_lines = code.splitlines()

    tools_telemetry: list[ScannerToolTelemetry] = []
    all_findings: list[RawScanFinding] = []
    raw_outputs: dict[str, Any] = {}

    with tempfile.TemporaryDirectory(prefix="mal_sec_scan_") as tmp_dir:
        tmp_file = os.path.join(tmp_dir, safe_name)
        with open(tmp_file, "w", encoding="utf-8") as fh:
            fh.write(code)

        # 1. Real Bandit AST SAST
        b_findings, b_tel, b_raw = _run_bandit(tmp_file, code_lines)
        tools_telemetry.append(b_tel)
        all_findings.extend(b_findings)
        raw_outputs["bandit"] = b_raw

        # 2. Real detect-secrets engine
        ds_findings, ds_tel, ds_raw = _run_detect_secrets(tmp_file, code_lines)
        tools_telemetry.append(ds_tel)
        all_findings.extend(ds_findings)
        raw_outputs["detect_secrets"] = ds_raw

        # 3. Optional Gitleaks CLI (auto-enabled in Docker / Render)
        gl_findings, gl_tel, gl_raw = _run_gitleaks_if_available(tmp_dir, code_lines)
        if gl_tel is not None:
            tools_telemetry.append(gl_tel)
            all_findings.extend(gl_findings)
            raw_outputs["gitleaks"] = gl_raw

        # 4. Mal FinTech & Islamic Finance Policy Rules
        m_findings, m_tel, m_raw = _run_mal_fintech_rules(code, safe_name, code_lines)
        tools_telemetry.append(m_tel)
        all_findings.extend(m_findings)
        raw_outputs["mal_fintech_rules"] = m_raw

    # Deduplicate identical (cwe_id, line_number) while preserving authentic raw_severity & highest mal_severity
    deduped: list[RawScanFinding] = []
    seen: dict[tuple[str, int], RawScanFinding] = {}
    for f in all_findings:
        k = (f.cwe_id, f.line_number)
        if k in seen:
            existing = seen[k]
            if f.tool not in existing.tool:
                existing.tool = f"{existing.tool} + {f.tool}"
            if _SEV_RANK[f.raw_severity] > _SEV_RANK[existing.raw_severity]:
                existing.raw_severity = f.raw_severity
            if _SEV_RANK[f.mal_severity] > _SEV_RANK[existing.mal_severity]:
                existing.mal_severity = f.mal_severity
                existing.elevation_reason = f.elevation_reason or existing.elevation_reason
        else:
            seen[k] = f
            deduped.append(f)

    deduped.sort(key=lambda x: (-_SEV_RANK[x.mal_severity], -_SEV_RANK[x.raw_severity], x.line_number))
    total_ms = max(1, int((time.perf_counter() - t0) * 1000))

    return ScanStageResult(
        tools_executed=tools_telemetry,
        total_findings=len(deduped),
        findings=deduped,
        raw_tool_outputs=raw_outputs,
        latency_ms=total_ms,
    )
