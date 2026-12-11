# Mal AI-Native Secure SDLC Pipeline

> **Autonomous Security at Machine Speed** — A working prototype of an AI-native security pipeline designed for agent-driven engineering workflows at **Mal**, an Abu Dhabi-headquartered, CBUAE in-principle licensed AI-native Islamic digital bank.

## Live Demo

- **Live Deployed Prototype:** *(Updated automatically after Vercel production deployment)*
- **Public Access:** No sign-in required — opens directly in an incognito browser window.

---

## Architecture: 6-Stage Agentic SDLC Pipeline

```text
Prompt Intake ──▶ AI Code Generation ──▶ Automated Security Scan ──▶ AI Risk Triage ──▶ Gated Merge Decision ──▶ Production Signal
 (LLM Prompt       (Agent PR Sim /       (Real Bandit AST SAST +     (Structured JSON    (Deterministic Policy   (Canary / Halted +
  Classifier +      Code Editor /         Real detect-secrets +       Severity, CWE,      MAL-POL-GATE-001:       CBUAE WORM Audit +
  Hardener)         File Upload)          Mal FinTech Policy Rules)   Islamic Finance     Critical/High -> BLOCK  Autonomous Pentest
                                                                      Context Note)       + Plain-English Brief)  Trigger Signal)
```

### Stage-by-Stage Capabilities

1. **Stage 1 — Prompt Intake (LLM Prompt Risk Classifier)**
   - Inspects developer/agent prompts *before* code generation to flag high-risk directives (auth/JWT bypasses, hardcoded secrets, raw SQL/shell interpolation, missing tenant ownership checks, PII/Zakat exposure, weak crypto/float ledger math).
   - Generates a **Guardrail-Hardened Prompt** injecting Mal security & Shariah engineering constraints.
2. **Stage 2 — AI Code Generation & Artifact Intake**
   - Supports generating Python service code directly from the prompt, pasting/editing custom snippets, uploading `.py`/`.js`/`.ts`/`.env`/`.yaml` files, or launching 4 pre-built Mal Islamic banking scenarios (`BLOCK`, `WARN`, `PASS`).
3. **Stage 3 — Automated Security Scan (Real SAST & Secrets Engines)**
   - **Real Bandit (`bandit -f json`)**: Executes live Python AST static analysis inside an ephemeral `/tmp` sandbox and surfaces authentic Bandit findings (`B608`, `B602`, `B105`, `B301`, `B324`, `B113`, etc.) plus a collapsible **Raw Scanner JSON Output** drawer.
   - **Real `detect-secrets` (Yelp Secrets Engine)** + optional **Gitleaks CLI** (auto-enabled in Docker/Render): Detects hardcoded credentials, basic-auth DB URLs, private keys, and high-entropy secrets across all languages.
   - **Mal FinTech Domain Policy Rules**: Catches BOLA/IDOR missing `user_id`/`tenant_id` predicates (`CWE-639`), unmasked IBAN/Emirates ID/Zakat PII logging (`CWE-532`), and floating-point Mudarabah/Zakat arithmetic (`CWE-682`).
4. **Stage 4 — AI-Powered Risk Triage (Structured JSON Risk Summary)**
   - Reads raw scanner outputs and produces a strict, copyable/downloadable **Structured JSON Risk Summary** containing:
     - Normalized `severity` (`Critical` | `High` | `Medium` | `Low` | `None`)
     - Exact `cwe_reference`
     - Domain-specific `islamic_finance_context_note` (mapping risks to **CBUAE Information Assurance Standards**, **UAE PDPL Federal Decree-Law No. 45/2021**, **AAOIFI / Higher Shariah Authority** contract integrity, and Zakat net-worth confidentiality)
     - `merge_recommendation` (`block` | `warn` | `pass`)
5. **Stage 5 — Deterministic Gated Merge Decision (`MAL-POL-GATE-001`)**
   - **Non-negotiable Policy-as-Code enforcement**: Any finding rated `Critical` or `High` automatically returns `BLOCK` (`ci_exit_code = 2`), even if an LLM tries to soften the verdict.
   - Generates a **Plain-English Developer Remediation Brief**, a drop-in secure code patch, a coding-agent self-healing prompt, a cryptographic SHA-256 audit receipt, and a one-click **"Apply Secure Patch & Re-Run Pipeline"** loop.
6. **Stage 6 — Production Signal & Continuous Validation**
   - Emits post-gate deployment posture (`HALTED_AT_MERGE_GATE`, `CANARY_DEPLOYED_5_PCT`, or `RELEASED_MONITORED`), CBUAE WORM audit record, runtime monitors, and an **Autonomous AI Pentesting** dispatch payload (connecting Part 1 directly to Part 2's architecture).

---

## Multi-Provider LLM Router & Zero-Key Resilience

The LLM intelligence layer (`api/llm_router.py`) supports **OpenAI**, **Anthropic**, **Google Gemini**, **Groq (Llama 3.3 / open models)**, **OpenRouter (open models)**, and **local Ollama** via standard environment variables OR optional browser session-only **BYOK (Bring Your Own Key)** headers (`X-LLM-Provider`, `X-LLM-Key`, `X-LLM-Model`).

If no API key is set (or an upstream provider hits rate limits), the router seamlessly falls back to Mal's built-in deterministic security intelligence engine while keeping real Bandit + `detect-secrets` execution 100% live — ensuring the public demo URL never fails in an incognito session.

---

## Running Locally

### Prerequisites
- Python 3.11+ (tested on Python 3.12)

### 1. Clone & Install
```bash
git clone https://github.com/raafatabualazm/mal-agentic-sdlc-security.git
cd mal-agentic-sdlc-security

python -m venv .venv
# Windows PowerShell:
.\.venv\Scripts\Activate.ps1
# macOS / Linux:
# source .venv/bin/activate

pip install -r requirements.txt
```

### 2. (Optional) Configure an LLM Provider
Copy `.env.example` to `.env` and set **any one** provider key (or leave blank to run with the resilient fallback engine + browser BYOK modal):
```bash
cp .env.example .env
# Example: OPENAI_API_KEY=... or ANTHROPIC_API_KEY=... or GROQ_API_KEY=... or OLLAMA_BASE_URL=http://127.0.0.1:11434
```

### 3. Start the Dashboard & API
```bash
uvicorn api.index:app --reload --port 8000
```
Open **http://127.0.0.1:8000** in your browser. Interactive OpenAPI docs are available at **http://127.0.0.1:8000/docs**.

### 4. Run Automated Tests
```bash
pip install pytest
pytest -v
```

---

## Deployment Options

- **Vercel (Serverless Python + Static CDN)**: Pre-configured via `vercel.json` and lean `requirements.txt` (<25 MB). Run `npx vercel --prod` or import the GitHub repo directly in Vercel.
- **Docker (Includes Bandit + detect-secrets + Gitleaks CLI)**:
  ```bash
  docker build -t mal-sdlc-security .
  docker run -p 8000:8000 mal-sdlc-security
  ```
- **Render**: One-click Blueprint deployment via `render.yaml`.
