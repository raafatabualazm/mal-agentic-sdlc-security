from __future__ import annotations

import json
import os
import re
import time
from collections import defaultdict, deque
from typing import Any, Optional

import httpx

from mal_core.models import LLMRuntimeConfig


PROVIDER_DEFAULTS: dict[str, tuple[str, str]] = {
    "openai": ("OPENAI_API_KEY", "gpt-4o-mini"),
    "anthropic": ("ANTHROPIC_API_KEY", "claude-3-5-haiku-latest"),
    "gemini": ("GEMINI_API_KEY", "gemini-2.5-flash"),
    "groq": ("GROQ_API_KEY", "llama-3.3-70b-versatile"),
    "openrouter": ("OPENROUTER_API_KEY", "meta-llama/llama-3.3-70b-instruct:free"),
    "ollama": ("OLLAMA_BASE_URL", "qwen3.5:9b"),
}

_RATE_BUCKETS: dict[str, deque[float]] = defaultdict(deque)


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


def resolve_provider(override: Optional[LLMRuntimeConfig] = None) -> tuple[Optional[str], Optional[str], Optional[str], bool]:
    """Return (provider, api_key_or_url, model, is_byok)."""
    if override and override.provider and override.provider.lower() != "auto":
        prov = override.provider.lower().strip()
        if prov == "fallback":
            return None, None, None, False
        if prov == "ollama":
            base_url = (override.api_key or os.getenv("OLLAMA_BASE_URL") or "http://127.0.0.1:11434").strip()
            model = (override.model or os.getenv("OLLAMA_MODEL") or "qwen3.5:9b").strip()
            return "ollama", base_url, model, bool(override.api_key)
        if override.api_key:
            default_model = PROVIDER_DEFAULTS.get(prov, ("", "gpt-4o-mini"))[1]
            return prov, override.api_key.strip(), (override.model or default_model).strip(), True

    # Auto-detect configured environment variables in priority order
    for prov, (env_var, default_model) in PROVIDER_DEFAULTS.items():
        val = os.getenv(env_var, "").strip()
        if not val and prov == "gemini":
            val = os.getenv("GOOGLE_API_KEY", "").strip()
        if val:
            model_env = f"{prov.upper()}_MODEL"
            model = os.getenv(model_env, default_model).strip() or default_model
            return prov, val, model, False

    return None, None, None, False


def active_router_status(override: Optional[LLMRuntimeConfig] = None) -> dict[str, Any]:
    prov, _, model, is_byok = resolve_provider(override)
    if prov:
        return {
            "mode": "live_llm",
            "provider": prov,
            "model": model,
            "is_byok": is_byok,
            "label": f"Live LLM ({prov}/{model})",
        }
    return {
        "mode": "deterministic_fallback",
        "provider": "mal-security-intelligence-engine",
        "model": "deterministic-v1",
        "is_byok": False,
        "label": "Mal Deterministic Security Intelligence (Set API Key or BYOK for Live LLM)",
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
    prov, key_or_url, model, is_byok = resolve_provider(override)
    if not prov or not key_or_url or not model:
        return None, "mal-security-intelligence-engine (fallback)"

    if not is_byok and not _check_rate_limit(client_ip):
        return None, "mal-security-intelligence-engine (rate-limit fallback)"

    engine_label = f"{prov}/{model}"
    try:
        raw_text = await _dispatch_provider(
            provider=prov,
            key_or_url=key_or_url,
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
    prov, key_or_url, model, is_byok = resolve_provider(override)
    if not prov or not key_or_url or not model:
        return None, "mal-security-intelligence-engine (fallback)"

    if not is_byok and not _check_rate_limit(client_ip):
        return None, "mal-security-intelligence-engine (rate-limit fallback)"

    engine_label = f"{prov}/{model}"
    try:
        raw_text = await _dispatch_provider(
            provider=prov,
            key_or_url=key_or_url,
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


async def _dispatch_provider(
    provider: str,
    key_or_url: str,
    model: str,
    system_prompt: str,
    user_prompt: str,
    json_mode: bool,
    temperature: float,
) -> Optional[str]:
    timeout = httpx.Timeout(20.0, connect=6.0)
    async with httpx.AsyncClient(timeout=timeout) as client:
        if provider in {"openai", "groq", "openrouter"}:
            endpoint_map = {
                "openai": "https://api.openai.com/v1/chat/completions",
                "groq": "https://api.groq.com/openai/v1/chat/completions",
                "openrouter": "https://openrouter.ai/api/v1/chat/completions",
            }
            headers = {
                "Authorization": f"Bearer {key_or_url}",
                "Content-Type": "application/json",
            }
            if provider == "openrouter":
                headers["HTTP-Referer"] = "https://github.com/raafatabualazm/mal-agentic-sdlc-security"
                headers["X-Title"] = "Mal Agentic Secure SDLC Pipeline"

            payload: dict[str, Any] = {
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
                "x-api-key": key_or_url,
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

        if provider == "gemini":
            url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={key_or_url}"
            payload = {
                "system_instruction": {"parts": [{"text": system_prompt}]},
                "contents": [{"role": "user", "parts": [{"text": user_prompt}]}],
                "generationConfig": {"temperature": temperature},
            }
            if json_mode:
                payload["generationConfig"]["responseMimeType"] = "application/json"
            resp = await client.post(url, json=payload)
            resp.raise_for_status()
            data = resp.json()
            return data["candidates"][0]["content"]["parts"][0]["text"]

        if provider == "ollama":
            base = key_or_url.rstrip("/")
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
            resp = await client.post(f"{base}/api/chat", json=payload)
            resp.raise_for_status()
            data = resp.json()
            return data.get("message", {}).get("content")

    return None
