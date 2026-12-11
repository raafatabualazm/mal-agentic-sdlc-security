from __future__ import annotations

from fastapi.testclient import TestClient

from api.index import app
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

    # Stage 1: Prompt risk classifier flags critical insecure directives
    s1 = data["stage_1_prompt_intake"]
    assert s1["risk_level"] == "Critical"
    assert s1["risk_score"] >= 75
    flagged_cats = {f["category"] for f in s1["flagged_patterns"]}
    assert "AUTH_BYPASS" in flagged_cats
    assert "HARDCODED_SECRETS" in flagged_cats

    # Stage 3: Real Bandit + detect-secrets + Mal FinTech rules executed
    s3 = data["stage_3_security_scan"]
    executed_names = [t["name"] for t in s3["tools_executed"] if t["status"] == "executed"]
    assert any("Bandit" in n for n in executed_names)
    assert any("detect-secrets" in n for n in executed_names)
    assert s3["total_findings"] >= 3
    assert "results" in s3["raw_tool_outputs"]["bandit"]

    # Stage 4: Structured JSON Risk Summary has required fields
    s4 = data["stage_4_risk_triage"]
    assert s4["overall_severity"] == "Critical"
    assert s4["merge_recommendation"] == "block"
    assert len(s4["cwe_references"]) >= 2
    assert "CBUAE" in s4["islamic_finance_context_note"] or "Shariah" in s4["islamic_finance_context_note"]
    for finding in s4["findings"]:
        assert finding["severity"] in {"Critical", "High", "Medium", "Low"}
        assert finding["cwe_reference"].startswith("CWE-")
        assert finding["islamic_finance_context_note"]
        assert finding["merge_recommendation"] in {"block", "warn", "pass"}

    # Stage 5: Deterministic Policy Gate automatically BLOCKS and produces plain-English brief
    s5 = data["stage_5_merge_gate"]
    assert s5["decision"] == "BLOCK"
    assert s5["merge_allowed"] is False
    assert s5["ci_exit_code"] == 2
    assert s5["remediation_brief"] is not None
    assert len(s5["remediation_brief"]["steps"]) >= 1
    assert s5["remediation_brief"]["secure_code_patch"]

    # Stage 6: Production signal halted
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

    # Re-run with remediated secure code -> must PASS cleanly!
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
