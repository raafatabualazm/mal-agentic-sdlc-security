from __future__ import annotations

import base64
import json
import os
import re
import time
from collections import defaultdict, deque
from typing import Any, Optional
from urllib.parse import urlparse

import httpx

from mal_core.models import LLMRuntimeConfig


# Public HTTPS API-key providers allowed for both server env and optional session-only BYOK headers
BYOK_ALLOWED_PROVIDERS: dict[str, str] = {
    "vertex": "gemini-2.5-flash",
    "gemini": "gemini-2.5-flash",
    "openai": "gpt-4o-mini",
    "anthropic": "claude-3-5-haiku-latest",
    "groq": "llama-3.3-70b-versatile",
    "openrouter": "meta-llama/llama-3.3-70b-instruct:free",
}

_RATE_BUCKETS: dict[str, deque[float]] = defaultdict(deque)
_VERTEX_TOKEN_CACHE: dict[str, Any] = {"token": None, "expires_at": 0.0, "project_id": None}
_LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "::1"}


def _check_rate_limit(client_ip: str) -> bool:
    rpm = int(os.getenv("LLM_RATE_LIMIT_RPM", "30"))
    now = time.time()
    bucket = _RATE_BUCKETS[client_ip]
    while bucket and now - bucket[0] > 60.0:
        bucket.popleft()
    if len(bucket) >= rpm:
        return False
    bucket.append(now)
    return True


def _validate_server_ollama_url(raw_url: str) -> Optional[str]:
    """Validate server-configured Ollama URL; restrict to loopback unless explicitly opted in."""
    cleaned = raw_url.strip()
    if not cleaned:
        return None
    try:
        parsed = urlparse(cleaned)
    except Exception:
        return None
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        return None
    allow_remote = os.getenv("ALLOW_REMOTE_OLLAMA", "false").lower() == "true"
    if not allow_remote and parsed.hostname.lower() not in _LOOPBACK_HOSTS:
        return None
    return cleaned.rstrip("/")


def _load_vertex_service_account_info() -> Optional[dict[str, Any]]:
    """Load GCP Service Account JSON from server env (raw JSON, base64 JSON, or local ADC/file)."""
    raw_json = os.getenv("GOOGLE_SERVICE_ACCOUNT_JSON", "").strip()
    if raw_json:
        try:
            data = json.loads(raw_json)
            if isinstance(data, dict) and data.get("private_key") and data.get("client_email"):
                return data
        except Exception:
            return None

    b64_json = os.getenv("GOOGLE_SERVICE_ACCOUNT_JSON_B64", "").strip()
    if b64_json:
        try:
            decoded = base64.b64decode(b64_json).decode("utf-8")
            data = json.loads(decoded)
            if isinstance(data, dict) and data.get("private_key") and data.get("client_email"):
                return data
        except Exception:
            return None

    cred_path = os.getenv("GOOGLE_APPLICATION_CREDENTIALS", "").strip()
    if cred_path and os.path.isfile(cred_path):
        try:
            with open(cred_path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            if isinstance(data, dict) and data.get("private_key") and data.get("client_email"):
                return data
        except Exception:
            return None

    return None


def _get_vertex_sa_bearer_token(sa_info: dict[str, Any]) -> tuple[str, str]:
    """Mint & cache OAuth2 Bearer token for Vertex AI via google-auth."""
    now = time.time()
    project_id = (
        os.getenv("GOOGLE_CLOUD_PROJECT")
        or os.getenv("GCP_PROJECT")
        or str(sa_info.get("project_id", ""))
    ).strip()

    if (
        _VERTEX_TOKEN_CACHE["token"]
        and _VERTEX_TOKEN_CACHE["project_id"] == project_id
        and now < _VERTEX_TOKEN_CACHE["expires_at"] - 120
    ):
        return str(_VERTEX_TOKEN_CACHE["token"]), project_id

    from google.auth.transport.requests import Request  # type: ignore
    from google.oauth2 import service_account  # type: ignore

    creds = service_account.Credentials.from_service_account_info(
        sa_info,
        scopes=["https://www.googleapis.com/auth/cloud-platform"],
    )
    creds.refresh(Request())
    if not creds.token:
        raise RuntimeError("Failed to obtain Vertex AI OAuth2 access token from Service Account")

    expiry_ts = creds.expiry.timestamp() if creds.expiry else (now + 3000)
    _VERTEX_TOKEN_CACHE["token"] = creds.token
    _VERTEX_TOKEN_CACHE["expires_at"] = expiry_ts
    _VERTEX_TOKEN_CACHE["project_id"] = project_id
    return str(creds.token), project_id


def resolve_provider(
    override: Optional[LLMRuntimeConfig] = None,
) -> tuple[Optional[str], Optional[str], Optional[str], bool]:
    """
    Resolve active LLM provider -> (provider, credential_or_marker, model, is_byok).

    Security invariant (SSRF prevention):
    - Caller-supplied HTTP headers (`override`) may ONLY select public HTTPS SaaS providers
      in `BYOK_ALLOWED_PROVIDERS` with an API key.
    - Caller-supplied URLs (including `override.provider == "ollama"`) are NEVER accepted.
    """
    if override and override.provider and override.provider.lower().strip() != "auto":
        prov = override.provider.lower().strip()
        if prov == "fallback":
            return None, None, None, False
        if prov == "ollama":
            # SSRF hardening: NEVER accept caller-supplied URLs via X-LLM-Key or headers.
            return None, None, None, False
        if prov in BYOK_ALLOWED_PROVIDERS and override.api_key and override.api_key.strip():
            default_model = BYOK_ALLOWED_PROVIDERS[prov]
            chosen_model = (override.model or default_model).strip() or default_model
            return prov, override.api_key.strip(), chosen_model, True
        return None, None, None, False

    # 1. Server-configured Vertex AI Express Mode (API Key)
    vertex_key = (os.getenv("VERTEX_API_KEY") or os.getenv("GOOGLE_CLOUD_API_KEY") or "").strip()
    if vertex_key:
        model = os.getenv("VERTEX_MODEL", "gemini-2.5-flash").strip() or "gemini-2.5-flash"
        return "vertex", vertex_key, model, False

    # 2. Server-configured Vertex AI Service Account (OAuth2)
    sa_info = _load_vertex_service_account_info()
    if sa_info:
        project_id = (
            os.getenv("GOOGLE_CLOUD_PROJECT")
            or os.getenv("GCP_PROJECT")
            or str(sa_info.get("project_id", ""))
        ).strip()
        if project_id:
            model = os.getenv("VERTEX_MODEL", "gemini-2.5-flash").strip() or "gemini-2.5-flash"
            return "vertex-sa", "service-account", model, False

    # 3. Server-configured Vertex AI direct OAuth2 access token (local gcloud testing)
    vertex_tok = os.getenv("VERTEX_ACCESS_TOKEN", "").strip()
    gcp_proj = (os.getenv("GOOGLE_CLOUD_PROJECT") or os.getenv("GCP_PROJECT") or "").strip()
    if vertex_tok and gcp_proj:
        model = os.getenv("VERTEX_MODEL", "gemini-2.5-flash").strip() or "gemini-2.5-flash"
        return "vertex-token", vertex_tok, model, False

    # 4. Standard cloud API key providers
    env_priority: list[tuple[str, tuple[str, ...], str]] = [
        ("gemini", ("GEMINI_API_KEY", "GOOGLE_API_KEY"), "gemini-2.5-flash"),
        ("openai", ("OPENAI_API_KEY",), "gpt-4o-mini"),
        ("anthropic", ("ANTHROPIC_API_KEY",), "claude-3-5-haiku-latest"),
        ("groq", ("GROQ_API_KEY",), "llama-3.3-70b-versatile"),
        ("openrouter", ("OPENROUTER_API_KEY",), "meta-llama/llama-3.3-70b-instruct:free"),
    ]
    for prov, env_vars, default_model in env_priority:
        val = ""
        for ev in env_vars:
            val = os.getenv(ev, "").strip()
            if val:
                break
        if val:
            model = os.getenv(f"{prov.upper()}_MODEL", default_model).strip() or default_model
            return prov, val, model, False

    # 5. Server-configured local Ollama (strictly loopback-validated)
    ollama_url = _validate_server_ollama_url(os.getenv("OLLAMA_BASE_URL", ""))
    if ollama_url:
        model = os.getenv("OLLAMA_MODEL", "qwen3.5:9b").strip() or "qwen3.5:9b"
        return "ollama", ollama_url, model, False

    return None, None, None, False


def active_router_status(override: Optional[LLMRuntimeConfig] = None) -> dict[str, Any]:
    prov, _, model, is_byok = resolve_provider(override)
    if prov:
        pretty_map = {
            "vertex": "Vertex AI Express",
            "vertex-sa": "Vertex AI (GCP SA)",
            "vertex-token": "Vertex AI (OAuth)",
            "gemini": "Gemini API",
            "openai": "OpenAI",
            "anthropic": "Anthropic",
            "groq": "Groq",
            "openrouter": "OpenRouter",
            "ollama": "Local Ollama",
        }
        pretty = pretty_map.get(prov, prov)
        suffix = " · BYOK" if is_byok else ""
        return {
            "mode": "live_llm",
            "provider": prov,
            "model": model,
            "is_byok": is_byok,
            "label": f"Live LLM: {pretty} ({model}){suffix}",
        }
    return {
        "mode": "deterministic_fallback",
        "provider": "mal-security-intelligence-engine",
        "model": "deterministic-v2",
        "is_byok": False,
        "label": "Fallback Mode (No LLM Key Configured — Bandit & detect-secrets Live)",
    }


def _extract_json_block(text: str) -> Optional[dict[str, Any]]:
    cleaned = text.strip()
    if cleaned.startswith("```"):
        cleaned = re.sub(r"^```(?:json)?\s*", "", cleaned)
        cleaned = re.sub(r"\s*```$", "", cleaned)
    try:
        parsed = json.loads(cleaned)
        if isinstance(parsed, dict):
            return parsed
    except json.JSONDecodeError:
        pass

    match = re.search(r"\{.*\}", cleaned, flags=re.DOTALL)
    if match:
        try:
            parsed = json.loads(match.group(0))
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
            return None
    return None


async def call_llm_json(
    system_prompt: str,
    user_prompt: str,
    override: Optional[LLMRuntimeConfig] = None,
    client_ip: str = "127.0.0.1",
    temperature: float = 0.1,
) -> tuple[Optional[dict[str, Any]], str]:
    """Call configured LLM expecting JSON object. Returns (parsed_json_or_None, engine_label)."""
    prov, cred, model, is_byok = resolve_provider(override)
    if not prov or not cred or not model:
        return None, "mal-security-intelligence-engine (deterministic fallback)"

    if not is_byok and not _check_rate_limit(client_ip):
        return None, "mal-security-intelligence-engine (rate-limit fallback)"

    engine_label = f"{prov}/{model}"
    try:
        raw_text = await _dispatch_provider(
            provider=prov,
            cred=cred,
            model=model,
            system_prompt=system_prompt,
            user_prompt=user_prompt,
            json_mode=True,
            temperature=temperature,
        )
        if not raw_text:
            return None, f"mal-security-intelligence-engine (fallback after empty {engine_label})"
        parsed = _extract_json_block(raw_text)
        if parsed is not None:
            return parsed, f"live-llm:{engine_label}"
        return None, f"mal-security-intelligence-engine (fallback after parse error from {engine_label})"
    except Exception:
        return None, f"mal-security-intelligence-engine (fallback after {engine_label} error)"


async def call_llm_text(
    system_prompt: str,
    user_prompt: str,
    override: Optional[LLMRuntimeConfig] = None,
    client_ip: str = "127.0.0.1",
    temperature: float = 0.2,
) -> tuple[Optional[str], str]:
    """Call configured LLM expecting plain/code text. Returns (text_or_None, engine_label)."""
    prov, cred, model, is_byok = resolve_provider(override)
    if not prov or not cred or not model:
        return None, "mal-security-intelligence-engine (deterministic fallback)"

    if not is_byok and not _check_rate_limit(client_ip):
        return None, "mal-security-intelligence-engine (rate-limit fallback)"

    engine_label = f"{prov}/{model}"
    try:
        raw_text = await _dispatch_provider(
            provider=prov,
            cred=cred,
            model=model,
            system_prompt=system_prompt,
            user_prompt=user_prompt,
            json_mode=False,
            temperature=temperature,
        )
        if raw_text:
            return raw_text.strip(), f"live-llm:{engine_label}"
        return None, f"mal-security-intelligence-engine (fallback after empty {engine_label})"
    except Exception:
        return None, f"mal-security-intelligence-engine (fallback after {engine_label} error)"


def _build_vertex_endpoint(project_id: str, location: str, model: str) -> str:
    safe_loc = re.sub(r"[^a-z0-9-]", "", location.lower()) or "global"
    safe_proj = re.sub(r"[^a-zA-Z0-9._:-]", "", project_id)
    safe_model = re.sub(r"[^a-zA-Z0-9._-]", "", model)
    if safe_loc == "global":
        return (
            f"https://aiplatform.googleapis.com/v1/projects/{safe_proj}"
            f"/locations/global/publishers/google/models/{safe_model}:generateContent"
        )
    return (
        f"https://{safe_loc}-aiplatform.googleapis.com/v1/projects/{safe_proj}"
        f"/locations/{safe_loc}/publishers/google/models/{safe_model}:generateContent"
    )


async def _dispatch_provider(
    provider: str,
    cred: str,
    model: str,
    system_prompt: str,
    user_prompt: str,
    json_mode: bool,
    temperature: float,
) -> Optional[str]:
    timeout = httpx.Timeout(22.0, connect=6.0)
    async with httpx.AsyncClient(timeout=timeout) as client:
        if provider == "vertex":
            # Vertex AI Express Mode (API Key)
            safe_model = re.sub(r"[^a-zA-Z0-9._-]", "", model)
            url = f"https://aiplatform.googleapis.com/v1/publishers/google/models/{safe_model}:generateContent"
            headers = {
                "x-goog-api-key": cred,
                "Content-Type": "application/json",
            }
            payload: dict[str, Any] = {
                "systemInstruction": {"parts": [{"text": system_prompt}]},
                "contents": [{"role": "user", "parts": [{"text": user_prompt}]}],
                "generationConfig": {"temperature": temperature},
            }
            if json_mode:
                payload["generationConfig"]["responseMimeType"] = "application/json"
            resp = await client.post(url, headers=headers, json=payload)
            resp.raise_for_status()
            data = resp.json()
            return data["candidates"][0]["content"]["parts"][0]["text"]

        if provider in {"vertex-sa", "vertex-token"}:
            location = (os.getenv("GOOGLE_CLOUD_LOCATION") or os.getenv("VERTEX_LOCATION") or "global").strip()
            if provider == "vertex-sa":
                sa_info = _load_vertex_service_account_info()
                if not sa_info:
                    return None
                token, project_id = _get_vertex_sa_bearer_token(sa_info)
            else:
                token = cred
                project_id = (os.getenv("GOOGLE_CLOUD_PROJECT") or os.getenv("GCP_PROJECT") or "").strip()

            if not project_id:
                return None
            url = _build_vertex_endpoint(project_id, location, model)
            headers = {
                "Authorization": f"Bearer {token}",
                "Content-Type": "application/json",
            }
            payload = {
                "systemInstruction": {"parts": [{"text": system_prompt}]},
                "contents": [{"role": "user", "parts": [{"text": user_prompt}]}],
                "generationConfig": {"temperature": temperature},
            }
            if json_mode:
                payload["generationConfig"]["responseMimeType"] = "application/json"
            resp = await client.post(url, headers=headers, json=payload)
            resp.raise_for_status()
            data = resp.json()
            return data["candidates"][0]["content"]["parts"][0]["text"]

        if provider == "gemini":
            safe_model = re.sub(r"[^a-zA-Z0-9._-]", "", model)
            url = f"https://generativelanguage.googleapis.com/v1beta/models/{safe_model}:generateContent"
            headers = {
                "x-goog-api-key": cred,
                "Content-Type": "application/json",
            }
            payload = {
                "system_instruction": {"parts": [{"text": system_prompt}]},
                "contents": [{"role": "user", "parts": [{"text": user_prompt}]}],
                "generationConfig": {"temperature": temperature},
            }
            if json_mode:
                payload["generationConfig"]["responseMimeType"] = "application/json"
            resp = await client.post(url, headers=headers, json=payload)
            resp.raise_for_status()
            data = resp.json()
            return data["candidates"][0]["content"]["parts"][0]["text"]

        if provider in {"openai", "groq", "openrouter"}:
            endpoint_map = {
                "openai": "https://api.openai.com/v1/chat/completions",
                "groq": "https://api.groq.com/openai/v1/chat/completions",
                "openrouter": "https://openrouter.ai/api/v1/chat/completions",
            }
            headers = {
                "Authorization": f"Bearer {cred}",
                "Content-Type": "application/json",
            }
            if provider == "openrouter":
                headers["HTTP-Referer"] = "https://github.com/raafatabualazm/mal-agentic-sdlc-security"
                headers["X-Title"] = "Mal Agentic Secure SDLC Pipeline"

            payload = {
                "model": model,
                "temperature": temperature,
                "messages": [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
            }
            if json_mode and provider in {"openai", "groq"}:
                payload["response_format"] = {"type": "json_object"}

            resp = await client.post(endpoint_map[provider], headers=headers, json=payload)
            resp.raise_for_status()
            data = resp.json()
            return data["choices"][0]["message"]["content"]

        if provider == "anthropic":
            headers = {
                "x-api-key": cred,
                "anthropic-version": "2023-06-01",
                "content-type": "application/json",
            }
            payload = {
                "model": model,
                "max_tokens": 2048,
                "temperature": temperature,
                "system": system_prompt,
                "messages": [{"role": "user", "content": user_prompt}],
            }
            resp = await client.post("https://api.anthropic.com/v1/messages", headers=headers, json=payload)
            resp.raise_for_status()
            data = resp.json()
            blocks = data.get("content", [])
            return "".join(b.get("text", "") for b in blocks if b.get("type") == "text")

        if provider == "ollama":
            # cred is already validated via _validate_server_ollama_url (never from HTTP headers)
            payload = {
                "model": model,
                "stream": False,
                "messages": [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
            }
            if json_mode:
                payload["format"] = "json"
            resp = await client.post(f"{cred}/api/chat", json=payload)
            resp.raise_for_status()
            data = resp.json()
            return data.get("message", {}).get("content")

    return None
