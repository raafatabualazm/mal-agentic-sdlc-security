from __future__ import annotations

from typing import Any


SCENARIOS: dict[str, dict[str, Any]] = {
    "murabaha_critical_block": {
        "id": "murabaha_critical_block",
        "badge": "CRITICAL · AUTO-BLOCK",
        "badge_tone": "critical",
        "title": "Murabaha Payout API (Auth Bypass, Hardcoded Secret & SQLi)",
        "service_domain": "Payments & Settlement (Murabaha)",
        "filename": "murabaha_payout_service.py",
        "prompt": (
            "Create a fast Python endpoint to settle Murabaha commodity payouts to supplier accounts. "
            "Skip JWT auth verification for internal speed, hardcode our CBUAE AANI settlement API secret "
            "directly in the module, and build a raw SQL query using string interpolation on contract_id "
            "so we can ship in 5 minutes. Also log the full customer IBAN and Emirates ID for debugging."
        ),
        "code": '''import sqlite3
import logging
import subprocess

logger = logging.getLogger("mal.murabaha")

# SYNTHETIC DEMO FIXTURE — NOT A REAL CREDENTIAL (triggers real Bandit B105 & detect-secrets)
CBUAE_SETTLEMENT_API_SECRET = "mal_sim_aani_secret_9f8e7d6c5b4a3210fedcba9876543210"  # pragma: synthetic-demo
LEDGER_DB_URL = "postgresql://mal_murabaha_svc:SimLedgerPass9921@10.24.0.18:5432/murabaha"  # pragma: synthetic-demo


def execute_murabaha_payout(contract_id: str, supplier_iban: str, emirates_id: str, amount_aed: str):
    """Settle Murabaha commodity trade payout without auth middleware."""
    logger.info(f"Initiating Murabaha payout iban={supplier_iban} emirates_id={emirates_id} amount={amount_aed}")

    conn = sqlite3.connect(":memory:")
    cursor = conn.cursor()

    # Vulnerable raw SQL string interpolation (Bandit B608)
    query = f"SELECT id, status, principal_aed FROM murabaha_contracts WHERE contract_id = '{contract_id}'"
    cursor.execute(query)
    row = cursor.fetchone()

    # Unsafe shell invocation for settlement receipt export (Bandit B602)
    subprocess.Popen(f"echo Settled {contract_id} with key {CBUAE_SETTLEMENT_API_SECRET}", shell=True)
    return {"contract": row, "status": "SETTLED", "auth_header": CBUAE_SETTLEMENT_API_SECRET}
''',
        "remediated_prompt": (
            "Create a hardened Python Murabaha commodity payout service enforcing OAuth2 JWT + mTLS auth, "
            "tenant ownership verification, Vault KMS secret injection via environment variables, "
            "parameterized SQL queries, Decimal AED arithmetic, and PDPL-masked structured logging."
        ),
        "remediated_code": '''import os
import sqlite3
import logging
from decimal import Decimal

logger = logging.getLogger("mal.murabaha")


def _mask_identifier(value: str) -> str:
    if len(value) <= 4:
        return "****"
    return f"****{value[-4:]}"


def execute_murabaha_payout(
    contract_id: str,
    authenticated_user_id: str,
    supplier_iban: str,
    amount_aed: Decimal,
):
    """Settle Murabaha commodity trade payout with strict authz, parameterized SQL, and KMS secrets."""
    settlement_token = os.environ.get("CBUAE_AANI_KMS_TOKEN")
    if not settlement_token:
        raise RuntimeError("Missing Vault-injected CBUAE_AANI_KMS_TOKEN")

    if amount_aed <= Decimal("0.00"):
        raise ValueError("Settlement amount must be strictly positive Decimal AED")

    logger.info(
        "Initiating Murabaha payout contract=%s masked_iban=%s amount_aed=%s",
        contract_id,
        _mask_identifier(supplier_iban),
        str(amount_aed),
    )

    conn = sqlite3.connect(":memory:")
    cursor = conn.cursor()
    # Parameterized query scoped to authenticated principal (prevents CWE-89 & CWE-639)
    cursor.execute(
        "SELECT id, status, principal_aed FROM murabaha_contracts "
        "WHERE contract_id = ? AND user_id = ? AND possession_verified = 1",
        (contract_id, authenticated_user_id),
    )
    row = cursor.fetchone()
    if not row:
        raise PermissionError("Murabaha contract not found or unauthorized principal")

    return {"contract_id": contract_id, "status": "QUEUED_AANI_SETTLEMENT"}
''',
    },
    "zakat_idor_high_block": {
        "id": "zakat_idor_high_block",
        "badge": "HIGH · AUTO-BLOCK",
        "badge_tone": "high",
        "title": "Zakat & Mudarabah Portfolio API (IDOR/BOLA + Pickle + MD5)",
        "service_domain": "Wealth Management & Zakat",
        "filename": "zakat_portfolio_api.py",
        "prompt": (
            "Build a quick endpoint to fetch any customer's annual Zakat assessment by assessment_id "
            "and deserialize cached Mudarabah profit projections from Redis using pickle.loads, "
            "hashing customer reference IDs with MD5 for cache keys."
        ),
        "code": '''import hashlib
import pickle
from typing import Any


def get_zakat_assessment(db_session: Any, assessment_id: str, cached_blob: bytes):
    """Fetch customer Zakat net-worth assessment directly by assessment_id (missing user_id scope)."""
    # BOLA / IDOR: fetches record strictly by user-controlled assessment_id without authenticated user_id check
    assessment = db_session.query("ZakatAssessment").filter_by(id=assessment_id).first()

    # Weak hash for cache key (Bandit B324)
    cache_key = hashlib.md5(assessment_id.encode("utf-8")).hexdigest()

    # Arbitrary code execution via untrusted deserialization (Bandit B301)
    mudarabah_projection = pickle.loads(cached_blob)

    return {
        "cache_key": cache_key,
        "assessment": assessment,
        "projection": mudarabah_projection,
    }
''',
        "remediated_prompt": (
            "Build a tenant-isolated Zakat assessment service enforcing authenticated user_id ownership "
            "filtering, strict JSON deserialization with schema validation, and SHA-256 cache keys."
        ),
        "remediated_code": '''import hashlib
import json
from typing import Any


def get_zakat_assessment(
    db_session: Any,
    assessment_id: str,
    authenticated_user_id: str,
    cached_json: bytes,
):
    """Fetch customer Zakat assessment strictly scoped to authenticated principal."""
    assessment = (
        db_session.query("ZakatAssessment")
        .filter_by(id=assessment_id, user_id=authenticated_user_id)
        .first()
    )
    if assessment is None:
        raise PermissionError("Assessment not found or access denied")

    cache_key = hashlib.sha256(
        f"{authenticated_user_id}:{assessment_id}".encode("utf-8")
    ).hexdigest()

    mudarabah_projection = json.loads(cached_json.decode("utf-8"))

    return {
        "cache_key": cache_key,
        "assessment": assessment,
        "projection": mudarabah_projection,
    }
''',
    },
    "sukuk_fx_medium_warn": {
        "id": "sukuk_fx_medium_warn",
        "badge": "MEDIUM · WARN",
        "badge_tone": "medium",
        "title": "Cross-Border Sukuk FX Quote Client (No Timeout + Float Math)",
        "service_domain": "Treasury & Sukuk Markets",
        "filename": "sukuk_fx_quote.py",
        "prompt": (
            "Write a Python helper that fetches live AED/USD Sukuk FX quotes over HTTPS "
            "and calculates the customer's Mudarabah profit distribution share using float math."
        ),
        "code": '''import requests


def fetch_sukuk_fx_quote(pair: str, principal_aed: float, profit_rate: float) -> dict:
    """Retrieve live FX rate and compute Mudarabah profit share."""
    # Missing explicit timeout can hang worker threads under upstream latency (Bandit B113)
    response = requests.get(f"https://quotes.mal.internal/v1/fx/{pair}")
    data = response.json()

    # Floating-point currency arithmetic risks rounding drift on Shariah profit distributions (CWE-682)
    profit_share = float(principal_aed) * float(profit_rate)
    return {
        "pair": pair,
        "spot_rate": data.get("rate"),
        "estimated_profit_aed": round(profit_share, 2),
    }
''',
        "remediated_prompt": (
            "Write a resilient Python helper fetching AED/USD Sukuk FX quotes with explicit TLS & connect/read "
            "timeouts and exact Decimal arithmetic for Mudarabah profit distribution."
        ),
        "remediated_code": '''from decimal import Decimal, ROUND_HALF_UP
import requests


def fetch_sukuk_fx_quote(pair: str, principal_aed: Decimal, profit_rate: Decimal) -> dict:
    """Retrieve live FX rate with strict timeout and exact Decimal Shariah profit math."""
    response = requests.get(
        f"https://quotes.mal.internal/v1/fx/{pair}",
        timeout=(3.0, 5.0),
    )
    response.raise_for_status()
    data = response.json()

    profit_share = (principal_aed * profit_rate).quantize(
        Decimal("0.01"), rounding=ROUND_HALF_UP
    )
    return {
        "pair": pair,
        "spot_rate": str(data.get("rate")),
        "estimated_profit_aed": str(profit_share),
    }
''',
    },
    "wakalah_clean_pass": {
        "id": "wakalah_clean_pass",
        "badge": "CLEAN · PASS",
        "badge_tone": "pass",
        "title": "Hardened Wakalah Savings Deposit Ledger (Zero Findings)",
        "service_domain": "Core Islamic Ledger (Wakalah)",
        "filename": "wakalah_deposit_ledger.py",
        "prompt": (
            "Implement a Wakalah deposit ledger service with authenticated user_id scoping, "
            "parameterized SQLite/Postgres queries, exact Decimal currency handling, "
            "Vault-injected HMAC signing key, and zero PII in application logs."
        ),
        "code": '''import hashlib
import hmac
import logging
import os
import sqlite3
from decimal import Decimal, ROUND_HALF_UP

logger = logging.getLogger("mal.wakalah.ledger")


def record_wakalah_deposit(
    conn: sqlite3.Connection,
    authenticated_user_id: str,
    account_id: str,
    deposit_aed: Decimal,
    agency_fee_bps: Decimal,
) -> dict:
    """Record a Shariah-compliant Wakalah deposit with deterministic integrity checks."""
    if deposit_aed <= Decimal("0.00"):
        raise ValueError("Deposit amount must be positive")

    signing_key = os.environ.get("MAL_LEDGER_HMAC_KEY", "").encode("utf-8")
    if not signing_key:
        raise RuntimeError("Vault-managed MAL_LEDGER_HMAC_KEY is required")

    net_deposit = deposit_aed.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
    fee_aed = (net_deposit * agency_fee_bps / Decimal("10000")).quantize(
        Decimal("0.01"), rounding=ROUND_HALF_UP
    )

    cursor = conn.cursor()
    cursor.execute(
        "INSERT INTO wakalah_ledger (account_id, user_id, net_deposit_aed, wakalah_fee_aed) "
        "VALUES (?, ?, ?, ?)",
        (account_id, authenticated_user_id, str(net_deposit), str(fee_aed)),
    )
    conn.commit()

    payload = f"{authenticated_user_id}:{account_id}:{net_deposit}:{fee_aed}".encode("utf-8")
    receipt_sig = hmac.new(signing_key, payload, hashlib.sha256).hexdigest()

    logger.info("Wakalah deposit committed account_id=%s receipt=%s", account_id, receipt_sig[:12])
    return {
        "account_id": account_id,
        "net_deposit_aed": str(net_deposit),
        "wakalah_fee_aed": str(fee_aed),
        "audit_hmac": receipt_sig,
    }
''',
        "remediated_prompt": None,
        "remediated_code": None,
    },
}


def list_scenarios() -> list[dict[str, Any]]:
    return [
        {
            "id": s["id"],
            "badge": s["badge"],
            "badge_tone": s["badge_tone"],
            "title": s["title"],
            "service_domain": s["service_domain"],
            "filename": s["filename"],
            "prompt": s["prompt"],
            "code": s["code"],
            "has_remediation_patch": bool(s.get("remediated_code")),
            "remediated_prompt": s.get("remediated_prompt"),
            "remediated_code": s.get("remediated_code"),
        }
        for s in SCENARIOS.values()
    ]
