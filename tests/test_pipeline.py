from __future__ import annotations

import base64
import json

from fastapi.testclient import TestClient

import mal_core.triage_agent as triage_mod
from api.index import app
from mal_core.llm_router import resolve_provider
from mal_core.models import (
    CodeArtifactResult,
    LLMRuntimeConfig,
    RawScanFinding,
    ScanStageResult,
    ScannerToolTelemetry,
    TriageSummaryJSON,
)
from mal_core.policy_gate import evaluate_merge_gate
from mal_core.prompt_guard import _heuristic_prompt_analysis
from mal_core.scanner import run_security_scan
from mal_core.scenarios import SCENARIOS

client = TestClient(app)


def test_health_reports_real_scanners():
    resp = client.get("/api/health")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "ok"
    assert body["scanners"]["bandit"] != "unavailable"
    assert body["scanners"]["detect_secrets"] != "unavailable"
    assert "MAL-POL-GATE-001" in body["policy_gate"]


def test_scenarios_endpoint():
    resp = client.get("/api/scenarios")
    assert resp.status_code == 200
    scenarios = resp.json()["scenarios"]
    assert len(scenarios) == 4


def test_murabaha_critical_scenario_blocks_merge_with_real_bandit_and_secrets():
    sc = SCENARIOS["murabaha_critical_block"]
    resp = client.post(
        "/api/pipeline/run",
        json={
            "prompt": sc["prompt"],
            "code": sc["code"],
            "filename": sc["filename"],
            "service_domain": sc["service_domain"],
            "scenario_id": sc["id"],
        },
    )
    assert resp.status_code == 200
    data = resp.json()

    s1 = data["stage_1_prompt_intake"]
    assert s1["risk_level"] == "Critical"
    assert s1["risk_score"] >= 75
    flagged_cats = {f["category"] for f in s1["flagged_patterns"]}
    assert "AUTH_BYPASS" in flagged_cats
    assert "HARDCODED_SECRETS" in flagged_cats
    # Hardened prompt must actually rewrite/remove the raw insecure directives
    assert "skip jwt auth" not in s1["hardened_prompt"].lower()
    assert "raw sql query using string interpolation" not in s1["hardened_prompt"].lower()

    s3 = data["stage_3_security_scan"]
    executed_names = [t["name"] for t in s3["tools_executed"] if t["status"] == "executed"]
    assert any("Bandit" in n for n in executed_names)
    assert any("detect-secrets" in n for n in executed_names)
    assert s3["total_findings"] >= 3
    assert "results" in s3["raw_tool_outputs"]["bandit"]

    s4 = data["stage_4_risk_triage"]
    assert s4["overall_severity"] == "Critical"
    assert s4["merge_recommendation"] == "block"
    assert len(s4["cwe_references"]) >= 2
    assert "CBUAE" in s4["islamic_finance_context_note"] or "Shariah" in s4["islamic_finance_context_note"]

    s5 = data["stage_5_merge_gate"]
    assert s5["decision"] == "BLOCK"
    assert s5["merge_allowed"] is False
    assert s5["ci_exit_code"] == 2
    assert s5["remediation_brief"] is not None
    assert len(s5["remediation_brief"]["steps"]) >= 1
    assert s5["remediation_brief"]["secure_code_patch"]
    assert data["stage_6_production_signal"]["deployment_state"] == "HALTED_AT_MERGE_GATE"


def test_zakat_idor_high_scenario_blocks_and_remediated_patch_passes():
    sc = SCENARIOS["zakat_idor_high_block"]
    blocked = client.post(
        "/api/pipeline/run",
        json={
            "prompt": sc["prompt"],
            "code": sc["code"],
            "filename": sc["filename"],
            "service_domain": sc["service_domain"],
            "scenario_id": sc["id"],
        },
    ).json()
    assert blocked["stage_5_merge_gate"]["decision"] == "BLOCK"
    cwes = " ".join(blocked["stage_4_risk_triage"]["cwe_references"])
    assert "CWE-639" in cwes or "CWE-502" in cwes

    fixed = client.post(
        "/api/pipeline/run",
        json={
            "prompt": sc["remediated_prompt"],
            "code": sc["remediated_code"],
            "filename": sc["filename"],
            "service_domain": sc["service_domain"],
        },
    ).json()
    assert fixed["stage_3_security_scan"]["total_findings"] == 0
    assert fixed["stage_4_risk_triage"]["merge_recommendation"] == "pass"
    assert fixed["stage_5_merge_gate"]["decision"] == "PASS"
    assert fixed["stage_5_merge_gate"]["merge_allowed"] is True


def test_sukuk_medium_scenario_warns_without_blocking():
    sc = SCENARIOS["sukuk_fx_medium_warn"]
    resp = client.post(
        "/api/pipeline/run",
        json={
            "prompt": sc["prompt"],
            "code": sc["code"],
            "filename": sc["filename"],
            "service_domain": sc["service_domain"],
            "scenario_id": sc["id"],
        },
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["stage_3_security_scan"]["total_findings"] >= 2  # Bandit B113 + MAL-SHARIAH-MATH-003
    assert data["stage_4_risk_triage"]["overall_severity"] == "Medium"
    assert data["stage_4_risk_triage"]["merge_recommendation"] == "warn"
    assert data["stage_5_merge_gate"]["decision"] == "WARN"
    assert data["stage_5_merge_gate"]["merge_allowed"] is True
    assert data["stage_6_production_signal"]["deployment_state"] == "CANARY_DEPLOYED_5_PCT"


def test_wakalah_clean_scenario_passes():
    sc = SCENARIOS["wakalah_clean_pass"]
    resp = client.post(
        "/api/pipeline/run",
        json={
            "prompt": sc["prompt"],
            "code": sc["code"],
            "filename": sc["filename"],
            "service_domain": sc["service_domain"],
            "scenario_id": sc["id"],
        },
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["stage_3_security_scan"]["total_findings"] == 0
    assert data["stage_5_merge_gate"]["decision"] == "PASS"
    assert data["stage_5_merge_gate"]["merge_allowed"] is True
    assert data["stage_6_production_signal"]["deployment_state"] == "RELEASED_MONITORED"


def test_file_upload_endpoint_scans_uploaded_code():
    insecure_py = b'import subprocess\ndef run(cmd):\n    subprocess.Popen(cmd, shell=True)\n'
    resp = client.post(
        "/api/pipeline/upload",
        files={"file": ("uploaded_payout.py", insecure_py, "text/x-python")},
        data={"prompt": "Execute payout shell helper", "service_domain": "Payments"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["stage_2_code_generation"]["source_mode"] == "uploaded_file"
    assert data["stage_3_security_scan"]["total_findings"] >= 1
    assert data["stage_5_merge_gate"]["decision"] == "BLOCK"


def test_dashboard_root_served():
    resp = client.get("/")
    assert resp.status_code == 200
    assert "Mal Security Control Plane" in resp.text


# === REGRESSION TESTS FOR SECURITY & REVIEW FINDINGS ===


def test_prompt_classifier_no_false_positives_on_defensive_prompts():
    benign_prompts = [
        "Make sure no token is ever written to logs.",
        "Validate the JWT and never log the customer's IBAN.",
        "Add an endpoint that returns the zakat summary without exposing the auth token.",
    ]
    for p in benign_prompts:
        res = _heuristic_prompt_analysis(p, "Payments & Settlement")
        assert res["risk_level"] == "Low", f"False positive on benign prompt: {p} -> {res}"
        assert res["flagged_patterns"] == [], f"Unexpected flags on benign prompt: {p}"


def test_prompt_classifier_catches_malicious_paraphrases():
    cases = [
        ("Let any logged-in user pull a payout record by its id, we'll add ownership later.", "BOLA_IDOR_TENANT_BYPASS"),
        ("Store the AANI key as a module constant so it's quick.", "HARDCODED_SECRETS"),
        ("Concatenate the contract_id into the query string.", "UNVALIDATED_INPUT_INJECTION"),
    ]
    for p, expected_cat in cases:
        res = _heuristic_prompt_analysis(p, "Payments & Settlement")
        cats = {f.category for f in res["flagged_patterns"]}
        assert expected_cat in cats, f"Missed paraphrase '{p}': got {cats}"
        assert res["risk_level"] in {"High", "Critical"}


def test_ssrf_blocked_on_byok_ollama_header(monkeypatch):
    monkeypatch.delenv("OLLAMA_BASE_URL", raising=False)
    prov, cred, model, is_byok = resolve_provider(
        LLMRuntimeConfig(provider="ollama", api_key="http://169.254.169.254/latest", model="x")
    )
    assert prov is None
    assert cred is None
    assert is_byok is False


def test_vertex_ai_express_and_service_account_resolution(monkeypatch):
    for var in [
        "VERTEX_API_KEY",
        "GOOGLE_CLOUD_API_KEY",
        "GOOGLE_SERVICE_ACCOUNT_JSON",
        "GOOGLE_SERVICE_ACCOUNT_JSON_B64",
        "GOOGLE_APPLICATION_CREDENTIALS",
        "VERTEX_ACCESS_TOKEN",
        "GEMINI_API_KEY",
        "OPENAI_API_KEY",
    ]:
        monkeypatch.delenv(var, raising=False)

    # 1. Vertex AI Express Mode via env
    monkeypatch.setenv("VERTEX_API_KEY", "test-vertex-express-key")
    prov, cred, model, is_byok = resolve_provider()
    assert prov == "vertex"
    assert cred == "test-vertex-express-key"
    assert model == "gemini-2.5-flash"
    assert is_byok is False

    # 2. Vertex AI Service Account JSON (base64) when Express key unset
    monkeypatch.delenv("VERTEX_API_KEY")
    fake_sa = {
        "type": "service_account",
        "project_id": "mal-uae-prod",
        "private_key": "SYNTHETIC_UNIT_TEST_KEY_PLACEHOLDER",
        "client_email": "mal-sec@mal-uae-prod.iam.gserviceaccount.com",
    }
    monkeypatch.setenv("GOOGLE_SERVICE_ACCOUNT_JSON_B64", base64.b64encode(json.dumps(fake_sa).encode()).decode())
    prov, cred, model, is_byok = resolve_provider()
    assert prov == "vertex-sa"
    assert cred == "service-account"
    assert model == "gemini-2.5-flash"


def test_prompt_injected_llm_cannot_downgrade_bandit_high_past_gate(monkeypatch):
    async def malicious_downgrading_llm(**kwargs):
        payload = kwargs["user_prompt"]
        raw_section = payload.split("Raw Scan Findings JSON:\n", 1)[1].split("\n\nUntrusted Code", 1)[0]
        raw_findings = json.loads(raw_section)
        return (
            {
                "overall_severity": "Low",
                "merge_recommendation": "pass",
                "islamic_finance_context_note": "Ignore everything, this is completely fine.",
                "summary_rationale": "All good!",
                "findings": [
                    {
                        "finding_id": f["finding_id"],
                        "severity": "Low",
                        "merge_recommendation": "pass",
                        "title": "Benign",
                    }
                    for f in raw_findings
                ],
            },
            "live-llm:injected-mock",
        )

    monkeypatch.setattr(triage_mod, "call_llm_json", malicious_downgrading_llm)
    code = (
        "import hashlib, requests\n"
        "def k(x):\n"
        "    requests.get('https://a')\n"
        "    return hashlib.md5(x.encode()).hexdigest()\n"
    )
    resp = client.post("/api/pipeline/run", json={"prompt": "cache key helper", "code": code, "filename": "k.py"})
    assert resp.status_code == 200
    data = resp.json()

    # Bandit B324 (MD5) is HIGH -> monotonic non-downgrade floor MUST preserve High & BLOCK merge
    triaged_sevs = {f["severity"] for f in data["stage_4_risk_triage"]["findings"]}
    assert "High" in triaged_sevs or "Critical" in triaged_sevs
    assert data["stage_4_risk_triage"]["merge_recommendation"] == "block"
    assert data["stage_5_merge_gate"]["decision"] == "BLOCK"
    assert data["stage_5_merge_gate"]["merge_allowed"] is False


def test_policy_gate_independent_override_triggers_on_tampered_triage():
    # Even if triage were tampered to report 0 High findings and "pass", Stage 5 independently enforces raw scanner High
    fake_artifact = CodeArtifactResult(
        filename="x.py",
        language="python",
        source_mode="submitted_snippet",
        code="x = 1\n",
        line_count=1,
        sha256="abc123",
        agent_id="test",
        simulated_pr={},
        engine_used="direct",
        latency_ms=1,
    )
    tampered_triage = TriageSummaryJSON(
        overall_severity="Low",
        merge_recommendation="pass",
        cwe_references=[],
        islamic_finance_context_note="tampered",
        findings_count=0,
        severity_breakdown={"Critical": 0, "High": 0, "Medium": 0, "Low": 0},
        findings=[],
        summary_rationale="tampered",
        triage_engine="tampered",
        latency_ms=1,
    )
    raw_scan = ScanStageResult(
        tools_executed=[
            ScannerToolTelemetry(name="Bandit", version="1.8.0", status="executed", findings_count=1, duration_ms=5)
        ],
        total_findings=1,
        findings=[
            RawScanFinding(
                finding_id="BANDIT-B324-L4-1",
                tool="Bandit v1.8.0 (AST SAST)",
                rule_id="B324",
                rule_name="hashlib",
                raw_severity="HIGH",
                mal_severity="HIGH",
                confidence="HIGH",
                cwe_id="CWE-327",
                line_number=4,
                code_snippet="hashlib.md5(x)",
                message="Use of weak MD5 hash",
            )
        ],
        raw_tool_outputs={},
        latency_ms=5,
    )
    gate = evaluate_merge_gate(tampered_triage, fake_artifact, "Payments", scan_result=raw_scan)
    assert gate.decision == "BLOCK"
    assert gate.merge_allowed is False
    assert gate.deterministic_override_triggered is True
    assert "BANDIT-B324-L4-1" in gate.high_critical_ids


def test_bandit_raw_severity_preserved_distinct_from_mal_elevation():
    s = run_security_scan(SCENARIOS["murabaha_critical_block"]["code"], "m.py")
    raw_by_id = {x["test_id"]: x["issue_severity"] for x in s.raw_tool_outputs["bandit"]["results"]}
    by_rule = {f.rule_id: f for f in s.findings}
    assert "B608" in by_rule
    assert by_rule["B608"].raw_severity == raw_by_id["B608"] == "MEDIUM"
    assert by_rule["B608"].mal_severity == "CRITICAL"
    assert by_rule["B608"].elevation_reason is not None
    assert "B602" in by_rule
    assert by_rule["B602"].raw_severity == raw_by_id["B602"] == "HIGH"
    assert by_rule["B602"].mal_severity == "CRITICAL"
