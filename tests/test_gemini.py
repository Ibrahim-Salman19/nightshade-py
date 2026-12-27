"""Model selection and retries, with a stand-in for the google-genai SDK."""

import sys
import types

import pytest

from nightshade import gemini


class APIError(Exception):
    def __init__(self, code, status="", message=""):
        super().__init__(message or status)
        self.code, self.status = code, status


@pytest.fixture
def sdk(monkeypatch):
    """Install a fake SDK. ``sdk.answers`` maps a model to its text or exception."""
    state = types.SimpleNamespace(answers={}, listed=[], calls=[])

    class Models:
        def generate_content(self, model, contents, config):
            state.calls.append((model, "thinking_config" in config))
            answer = state.answers.get(model, APIError(404, "NOT_FOUND"))
            if callable(answer):
                answer = answer(config)
            if isinstance(answer, Exception):
                raise answer
            return types.SimpleNamespace(text=answer)

        def list(self):
            return [
                types.SimpleNamespace(name=f"models/{n}", supported_actions=["generateContent"])
                for n in state.listed
            ]

    fake_types = types.ModuleType("google.genai.types")
    fake_types.HttpOptions = lambda **kw: kw
    fake_types.ThinkingConfig = lambda **kw: kw
    fake_types.GenerateContentConfig = lambda **kw: kw
    genai = types.ModuleType("google.genai")
    genai.Client = lambda **_: types.SimpleNamespace(models=Models())
    genai.types = fake_types
    google = types.ModuleType("google")
    google.genai = genai
    monkeypatch.setitem(sys.modules, "google", google)
    monkeypatch.setitem(sys.modules, "google.genai", genai)
    monkeypatch.setitem(sys.modules, "google.genai.types", fake_types)
    monkeypatch.setenv("GEMINI_API_KEY", "x")
    monkeypatch.delenv("GEMINI_MODEL", raising=False)
    monkeypatch.setattr(gemini, "_chosen_model", None)
    return state


def test_first_choice_and_fence_removal(sdk):
    sdk.answers[gemini.PREFERRED[0]] = "Here you go:\n```python\nx = 1\n```\nDone."
    assert gemini.rewrite("x=1") == ("x = 1\n", gemini.PREFERRED[0])
    assert gemini.model_name() == gemini.PREFERRED[0]


def test_busy_model_falls_through_to_the_next(sdk):
    sdk.answers[gemini.PREFERRED[0]] = APIError(503, "UNAVAILABLE")
    sdk.answers[gemini.PREFERRED[1]] = "x = 1"
    assert gemini.rewrite("x=1")[1] == gemini.PREFERRED[1]


def test_discovers_a_model_when_all_preferred_are_gone(sdk):
    sdk.listed = ["gemini-9-pro", "gemini-9-flash-image", "gemini-9-flash"]
    sdk.answers["gemini-9-flash"] = "x = 1"
    assert gemini.rewrite("x=1")[1] == "gemini-9-flash"


def test_thinking_setting_is_dropped_if_refused(sdk):
    def picky(config):
        return APIError(400, "INVALID_ARGUMENT") if "thinking_config" in config else "x = 1"

    sdk.answers[gemini.PREFERRED[0]] = picky
    assert gemini.rewrite("x=1")[1] == gemini.PREFERRED[0]
    assert [thinking for _, thinking in sdk.calls] == [True, False]


def test_no_model_answers(sdk):
    with pytest.raises(gemini.GeminiError, match="busy or unavailable"):
        gemini.rewrite("x=1")


def test_permission_errors_are_not_retried(sdk):
    sdk.answers[gemini.PREFERRED[0]] = APIError(403, "PERMISSION_DENIED")
    with pytest.raises(APIError):
        gemini.rewrite("x=1")
    assert len(sdk.calls) == 1


def test_empty_answer(sdk, monkeypatch):
    monkeypatch.setenv("GEMINI_MODEL", "pinned")
    sdk.answers["pinned"] = ""
    with pytest.raises(gemini.GeminiError, match="empty answer"):
        gemini.rewrite("x=1")


def test_time_budget(sdk, monkeypatch):
    monkeypatch.setattr(gemini, "TIMEOUT_S", 0.5)
    with pytest.raises(gemini.BudgetExceeded):
        gemini.rewrite("x=1")
