# Mal AI-Native Secure SDLC Pipeline

> **Autonomous Security at Machine Speed** — A working prototype of an AI-native security pipeline designed for agent-driven engineering workflows at **Mal**, an Abu Dhabi-headquartered, CBUAE in-principle licensed AI-native Islamic digital bank.

## Live Demo

- **Live Deployed Prototype (Vercel):** https://mal-agentic-sdlc-security.vercel.app
- **Public Access:** No sign-in required — opens directly in an incognito browser window.
- **Interactive API Docs:** https://mal-agentic-sdlc-security.vercel.app/docs

---

## Architecture: 6-Stage Agentic SDLC Pipeline

```text
Prompt Intake ──▶ AI Code Generation ──▶ Automated Security Scan ──▶ AI Risk Triage ──▶ Gated Merge Decision ──▶ Production Signal
 (LLM Prompt       (Agent PR Sim /       (Real Bandit AST SAST +     (Structured JSON    (Deterministic Policy   (Canary / Halted +
  Classifier +      Code Editor /         Real detect-secrets +       Severity, CWE,      MAL-POL-GATE-001:       CBUAE WORM Audit +
  Hardener)         File Upload)          Mal FinTech Policy Rules;   Islamic Finance     Critical/High -> BLOCK  Autonomous Pentest
                                          Raw vs Mal Severity)        Context; Monotonic  + Independent Scanner   Trigger Signal)
                                                                      Non-Downgrade)      Cross-Check + Brief)
```

### Key Security Invariants Built Into the Prototype

1. **Stage 1 — Prompt Intake (Negation-Aware Prompt Risk Classifier & Rewriter)**
   - Inspects developer/agent prompts *before* code generation to catch auth bypasses, hardcoded secrets / module constants, raw SQL/string concatenation, missing tenant ownership checks, and PII logging, while avoiding false positives on defensive instructions (e.g., *"never log the customer's IBAN"*).
   - Actively rewrites unsafe directives out of the prompt before appending Mal Security & Shariah guardrails.
2. **Stage 2 — AI Code Generation & Artifact Intake**
   - Supports generating code directly from the prompt, pasting/editing custom snippets, uploading `.py`/`.js`/`.ts`/`.env`/`.yaml` files, or running 4 pre-built Mal Islamic banking scenarios (`BLOCK`, `WARN`, `PASS`).
3. **Stage 3 — Automated Security Scan (Real SAST & Secrets Engines)**
   - **Real Bandit (`bandit v1.8.0 -f json`)** and **Real `detect-secrets v1.5.0`** (plus **Gitleaks CLI** in Docker/Render) execute live inside ephemeral `/tmp` sandboxes.
   - Displays **Tool Raw Severity** verbatim (e.g., Bandit's exact `MEDIUM` for `B608` and `HIGH` for `B602`) separately from **Mal Policy Rating** (banking risk elevation), alongside a collapsible **Raw Scanner JSON Output** drawer.
4. **Stage 4 — AI-Powered Risk Triage (Structured JSON + Monotonic Non-Downgrade Floor)**
   - Outputs a copyable/downloadable **Structured JSON Risk Summary** (`severity`, `cwe_reference`, `islamic_finance_context_note`, `merge_recommendation`).
   - **Prompt-Injection Defense:** Enforces a strict **monotonic non-downgrade floor** across *all* CWEs — an LLM can enrich context or raise severity, but can **never** lower any scanner finding below its deterministic severity floor.
   - Accurate UAE regulatory mapping: leads banking/account confidentiality with **CBUAE Federal Decree-Law No. 14/2018 & Consumer Protection Regulation**, **UAE Cybersecurity Council (CSC/NESA) IA Standards**, and **AAOIFI / Higher Shariah Authority (HSA)** governance.
5. **Stage 5 — Deterministic Gated Merge Decision (`MAL-POL-GATE-001`)**
   - Independently cross-checks **both** triaged findings AND raw/Mal scanner findings: any `Critical` or `High` finding deterministically forces `BLOCK` (`ci_exit_code = 2`) and sets `deterministic_override_triggered = True` if triage was ever softened.
   - Emits a **Plain-English Developer Remediation Brief**, drop-in secure patch, coding-agent self-heal prompt, SHA-256 audit receipt, and a one-click **"Apply Secure Patch & Re-Run Pipeline"** loop.
6. **Stage 6 — Production Signal & Continuous Validation**
   - Emits post-gate posture (`HALTED_AT_MERGE_GATE`, `CANARY_DEPLOYED_5_PCT`, or `RELEASED_MONITORED`), UAE WORM audit metadata, runtime monitors, and an **Autonomous AI Pentesting** dispatch payload.

---

## Configuring Live LLM Inference (Google Cloud Vertex AI & Multi-Provider Router)

The router (`mal_core/llm_router.py`) supports **Google Cloud Vertex AI** (both Express Mode API Key and Service Account OAuth2), **Gemini API**, **OpenAI**, **Anthropic**, **Groq**, **OpenRouter**, and **local server-env Ollama** (strictly server-env & loopback-validated; never accepted via HTTP headers to prevent SSRF).

### Enable Live Vertex AI on Vercel (Recommended)

In your Vercel Project → **Settings → Environment Variables**, configure **either**:

- **Option A — Vertex AI Express Mode (Simplest, 1 variable):**
  - `VERTEX_API_KEY` = your Vertex AI Express API key
  - `VERTEX_MODEL` = `gemini-2.5-flash` *(optional, default)*
- **Option B — Standard Regional Vertex AI (GCP Service Account JSON):**
  - Base64-encode your GCP Service Account JSON (grant role `Vertex AI User` / `roles/aiplatform.user`) and set:
    - `GOOGLE_SERVICE_ACCOUNT_JSON_B64` = `<base64-encoded service-account.json>`
    - `GOOGLE_CLOUD_PROJECT` = `<your-gcp-project-id>` *(optional if present in JSON)*
    - `GOOGLE_CLOUD_LOCATION` = `global` *(or `us-central1` / `me-central1`)*
    - `VERTEX_MODEL` = `gemini-2.5-flash`

Redeploy once after adding the environment variable(s). When active, the top bar automatically displays `Live LLM: Vertex AI (gemini-2.5-flash)` and hides the Fallback Mode banner. Without a server key, the UI displays a transparent **Fallback Mode** banner while keeping real Bandit + `detect-secrets` scanning 100% live (evaluators can also test a live key via session-only browser **BYOK**).

> **Rate Limiting Note:** The prototype uses an in-memory per-instance sliding window keyed on Vercel's `x-vercel-forwarded-for` header. For multi-region production at Mal, replace with distributed Upstash Redis / API Gateway throttling.

---

## Running Locally

```bash
git clone https://github.com/raafatabualazm/mal-agentic-sdlc-security.git
cd mal-agentic-sdlc-security

python -m venv .venv
# Windows PowerShell: .\.venv\Scripts\Activate.ps1
# macOS / Linux:      source .venv/bin/activate

pip install -r requirements.txt
cp .env.example .env   # Optionally configure VERTEX_API_KEY or GOOGLE_SERVICE_ACCOUNT_JSON_B64
uvicorn api.index:app --reload --port 8000
```

Open **http://127.0.0.1:8000** (dashboard) or **http://127.0.0.1:8000/docs** (OpenAPI).

### Automated Test Suite (15 Tests)
```bash
pip install pytest
pytest -v
```
Includes regression tests for negation-aware prompt classification, paraphrased prompt threats, BYOK Ollama SSRF protection, Vertex AI provider resolution, prompt-injected LLM downgrade blocking, independent deterministic gate overrides, and verbatim Bandit severity preservation.

---

## Deployment Options
- **Vercel (Live):** Zero-config FastAPI (`api/index.py` + `mal_core/` + `public/`).
- **Docker (Includes Bandit + detect-secrets + Gitleaks CLI):** `docker build -t mal-sdlc-security . && docker run -p 8000:8000 mal-sdlc-security`
- **Render:** One-click Blueprint via `render.yaml`.
