"""Gemini as a realistic "laundering" step: ask an LLM to refactor marked code.

This is used only to test whether the provenance fingerprint survives an AI
rewrite. The prompt asks for an ordinary clean-up refactor.
"""

from __future__ import annotations

import os
import re
import time
from typing import Any

TIMEOUT_S = 40.0  # whole attack, inside Vercel's 60 s function limit
ATTEMPT_S = 18.0  # one model; a slow model must leave time for the next
# Measured 2026-12-10 on the 181-line demo: 3.5-flash about 10 s, the lite models about 6 s.
PREFERRED = (
    "gemini-3.5-flash",
    "gemini-3.5-flash-lite",
    "gemini-flash-lite-latest",
    "gemini-flash-latest",
)
_AVOID = ("tts", "image", "live", "embed", "lite", "audio", "vision", "thinking", "exp")

_chosen_model: str | None = None


class GeminiError(RuntimeError):
    """Gemini could not be used. The message is safe to show to users."""


class BudgetExceeded(TimeoutError):
    """The whole attack ran out of time (distinct from one slow HTTP call)."""


PROMPT = """You are a senior Python engineer doing a code-quality pass.

Refactor the Python code below so it is clean, idiomatic and readable.
Rename identifiers where it improves clarity. Keep the behaviour exactly the
same: same inputs give the same outputs and side effects.

Return ONLY the complete refactored code in a single ```python code block,
with no explanation before or after it.

```python
{code}
```
"""


def _api_key() -> str | None:
    return os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY")


def available() -> bool:
    """True if an API key is configured. Makes no network call."""
    return bool(_api_key())


def model_name() -> str | None:
    """The model in use: GEMINI_MODEL, else the one picked earlier, else None."""
    return os.environ.get("GEMINI_MODEL") or _chosen_model


_FENCE = re.compile(r"```[ \t]*(?:python|py|python3)?[ \t]*\n(.*?)```", re.S | re.I)


def strip_fences(text: str) -> str:
    blocks = _FENCE.findall(text or "")
    if blocks:
        return str(max(blocks, key=len)).strip("\n") + "\n"
    t = (text or "").strip()
    t = re.sub(r"^```[a-zA-Z0-9]*\s*\n?", "", t)
    t = re.sub(r"\n?```\s*$", "", t)
    return t.strip("\n") + "\n"


def _is_not_found(exc: Exception) -> bool:
    code = getattr(exc, "code", None)
    status = str(getattr(exc, "status", "") or "")
    return code == 404 or "NOT_FOUND" in status or "not found" in str(exc).lower()


def _is_retryable(exc: Exception) -> bool:
    """Missing model, or one that is overloaded or rate limited: try the next."""
    if _is_not_found(exc):
        return True
    code = getattr(exc, "code", None)
    text = (str(getattr(exc, "status", "") or "") + " " + str(exc)).upper()
    if "timeout" in type(exc).__name__.lower() or "timed out" in str(exc).lower():
        return True
    return code in (429, 500, 503, 504) or any(
        w in text for w in ("UNAVAILABLE", "RESOURCE_EXHAUSTED", "DEADLINE_EXCEEDED", "OVERLOADED")
    )


def _version_key(name: str) -> tuple[float, bool, str]:
    nums = [float(x) for x in re.findall(r"(\d+(?:\.\d+)?)", name)]
    return (nums[0] if nums else 0.0, "latest" in name, name)


def _discover(client: Any) -> list[str]:
    """Flash models that support generateContent, best first."""
    good: list[str] = []
    ok: list[str] = []
    for m in client.models.list():
        name = (m.name or "").removeprefix("models/")
        actions = [a.lower() for a in (m.supported_actions or [])]
        if "flash" not in name.lower():
            continue
        if actions and "generatecontent" not in actions:
            continue
        (ok if any(w in name.lower() for w in _AVOID) else good).append(name)
    good.sort(key=_version_key, reverse=True)
    ok.sort(key=_version_key, reverse=True)
    return good + ok


def rewrite(code: str) -> tuple[str, str]:
    """Ask Gemini to refactor `code`. Returns (rewritten_code, model_used).

    Raises GeminiError, BudgetExceeded, or whatever the SDK raises for a request
    it will not retry. SDK messages may hold account details: log, don't show.
    """
    global _chosen_model
    key = _api_key()
    if not key:
        raise GeminiError("GEMINI_API_KEY not configured")

    from google import genai
    from google.genai import types

    deadline = time.monotonic() + TIMEOUT_S

    def remaining_ms(cap: float | None = None) -> int:
        left = deadline - time.monotonic()
        if cap is not None:
            left = min(left, cap)
        if left < 1.0:
            raise BudgetExceeded("Gemini did not answer within the time budget")
        return int(left * 1000)

    client = genai.Client(
        api_key=key, http_options=types.HttpOptions(timeout=int(TIMEOUT_S * 1000))
    )
    prompt = PROMPT.format(code=code)

    def call(model: str, cap: float | None) -> str:
        cfg = {
            "temperature": 0.2,
            "http_options": types.HttpOptions(timeout=remaining_ms(cap)),
        }
        if "pro" not in model:  # flash models think by default; keep latency low
            cfg["thinking_config"] = types.ThinkingConfig(thinking_budget=0)
        try:
            resp = client.models.generate_content(
                model=model, contents=prompt, config=types.GenerateContentConfig(**cfg)
            )
        except Exception as exc:
            msg = str(exc).lower()
            refused = any(w in msg for w in ("thinking", "invalid_argument", "invalid argument"))
            if "thinking_config" not in cfg or not refused:
                raise
            del cfg["thinking_config"]  # model refuses the setting; call it plainly
            cfg["http_options"] = types.HttpOptions(timeout=remaining_ms(cap))
            resp = client.models.generate_content(
                model=model, contents=prompt, config=types.GenerateContentConfig(**cfg)
            )
        text = resp.text
        if not text:
            raise GeminiError(f"Gemini ({model}) returned an empty answer")
        return str(text)

    env_model = os.environ.get("GEMINI_MODEL")
    if env_model:
        candidates = [env_model]
    elif _chosen_model:
        candidates = [_chosen_model] + [m for m in PREFERRED if m != _chosen_model]
    else:
        candidates = list(PREFERRED)

    tried: set[str] = set()
    discovered = False
    last_exc: Exception | None = None
    while candidates:
        model = candidates.pop(0)
        if model in tried:
            continue
        tried.add(model)
        try:
            text = call(model, ATTEMPT_S if candidates else None)
            if not env_model:
                _chosen_model = model
            return strip_fences(text), model
        except BudgetExceeded:
            raise
        except Exception as exc:
            if not _is_retryable(exc):
                raise
            if _chosen_model == model:
                _chosen_model = None  # forget a model that stopped answering
            last_exc = exc
            if not candidates and not discovered and not env_model:
                discovered = True
                candidates = [m for m in _discover(client) if m not in tried]
    raise GeminiError("No Gemini flash model answered (busy or unavailable)") from last_exc
