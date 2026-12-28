"""The HTTP API, tested through a real socket on the development server."""

import http.client
import json
import threading
from http.server import ThreadingHTTPServer

import pytest

import api.index as api
import dev_server
from nightshade import gemini


@pytest.fixture(scope="module")
def port():
    server = ThreadingHTTPServer(("127.0.0.1", 0), dev_server.DevHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server.server_address[1]
    server.shutdown()
    server.server_close()


@pytest.fixture(autouse=True)
def _fresh(monkeypatch):
    for name in ("GEMINI_API_KEY", "GOOGLE_API_KEY", "GEMINI_MODEL", "NIGHTSHADE_CORS_ORIGIN"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(api, "REQUESTS", api.RateLimiter(1000, 60))
    monkeypatch.setattr(api, "GEMINI_CLIENT", api.RateLimiter(1000, 3600))
    monkeypatch.setattr(api, "GEMINI_TOTAL", api.RateLimiter(1000, 3600))


@pytest.fixture
def call(port):
    def send(method, path, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
        data = json.dumps(body).encode() if isinstance(body, (dict, list)) else body
        base = {"Content-Type": "application/json"} if data is not None else {}
        conn.request(method, path, data, {**base, **(headers or {})})
        res = conn.getresponse()
        raw = res.read()
        conn.close()
        is_json = (res.getheader("Content-Type") or "").startswith("application/json")
        return res.status, json.loads(raw) if is_json and raw else raw, res.headers

    return send


CODE = "def f(c):\n    x = []\n    if c:\n        return\n    return x\n"


def test_embed_detect_and_attack(call):
    status, sample, _ = call("GET", "/api/sample")
    assert status == 200
    status, marked, headers = call("POST", "/api/embed", {"code": sample["code"], "key": "k"})
    assert status == 200
    assert marked["equivalent"]
    assert headers["Cache-Control"] == "no-store"
    assert headers["X-Content-Type-Options"] == "nosniff"
    status, found, _ = call("POST", "/api/detect", {"code": marked["marked"], "key": "k"})
    assert status == 200
    assert found["detected"]
    for attack in ("reformat", "rename", "strip", "sort"):
        body = {"code": marked["marked"], "key": "k", "attack": attack}
        status, r, _ = call("POST", "/api/attack", body)
        assert status == 200
        assert r["detect"]["detected"], attack


def test_functions_can_be_left_in_place(call):
    code = "def a(): pass\ndef b(): pass\ndef c(): pass\ndef d(): pass\n"
    moved = [
        call("POST", "/api/embed", {"code": code, "key": f"k{i}", "keep_order": keep})[1]["order"]
        for keep in (False, True)
        for i in range(4)
    ]
    assert any(order["moved"] for order in moved[:4])
    assert not any(order["moved"] for order in moved[4:])
    status, r, _ = call("POST", "/api/embed", {"code": code, "key": "k", "keep_order": "no"})
    assert status == 400
    assert "keep_order" in r["error"]


def test_vercel_rewrite_form_of_the_path(call):
    assert call("GET", "/api/index?route=health")[1]["ok"] is True
    status, r, _ = call("POST", "/api/index?route=detect", {"code": CODE, "key": "k"})
    assert status == 200
    assert r["n"] == 3


@pytest.mark.parametrize(
    ("body", "status", "message"),
    [
        ({"key": "k"}, 400, "'code'"),
        ({"code": CODE}, 400, "'key'"),
        ({"code": CODE, "key": ""}, 400, "'key'"),
        ({"code": CODE, "key": 5}, 400, "'key'"),
        ({"code": CODE, "key": "k" * 65}, 400, "longer than 64"),
        ({"code": CODE, "key": "k" * 2000}, 400, "longer than 1024"),
        ({"code": "def f(:", "key": "k"}, 400, "SyntaxError"),
        ({"code": "x = '\0'", "key": "k"}, 400, "null"),
        ({"code": "x = '\ud800'", "key": "k"}, 400, ""),
        ({"code": "x = " + "+".join(["a"] * 20_000), "key": "k"}, 400, "nested too deeply"),
        ({"code": "x" * (200 * 1024 + 1), "key": "k"}, 413, "200 KB"),
        ([1], 400, "object"),
        (b"{", 400, "invalid JSON"),
        (b"\xff", 400, "invalid JSON"),
        (b"[" * 100_000, 400, "invalid JSON"),
        (b"", 400, "object"),
    ],
)
def test_bad_requests_are_explained(call, body, status, message):
    got, r, _ = call("POST", "/api/embed", body)
    assert got == status
    assert message in r["error"]


def test_attack_name_is_checked(call):
    status, r, _ = call("POST", "/api/attack", {"code": CODE, "key": "k", "attack": "__class__"})
    assert status == 400
    assert "must be one of" in r["error"]


def test_routing_errors(call):
    assert call("GET", "/api/nope")[0] == 404
    assert call("POST", "/api/nope", {})[0] == 404
    status, _, headers = call("GET", "/api/embed")
    assert (status, headers["Allow"]) == (405, "POST")
    assert call("POST", "/api/health", {})[0] == 405
    assert call("HEAD", "/api/health")[:2] == (200, b"")


def test_cross_site_requests_are_not_invited(call, monkeypatch):
    form = {"Content-Type": "text/plain"}
    assert call("POST", "/api/embed", b'{"code":"x=[]","key":"k"}', form)[0] == 415
    status, _, headers = call("OPTIONS", "/api/embed")
    assert status == 204
    assert headers["Access-Control-Allow-Origin"] is None
    monkeypatch.setenv("NIGHTSHADE_CORS_ORIGIN", "https://example.com")
    assert call("GET", "/api/health")[2]["Access-Control-Allow-Origin"] == "https://example.com"


def test_oversized_body_is_refused_unread(port):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    conn.putrequest("POST", "/api/embed")
    conn.putheader("Content-Type", "application/json")
    conn.putheader("Content-Length", str(10**9))
    conn.endheaders()
    assert conn.getresponse().status == 413
    conn.close()


def test_internal_errors_do_not_leak(call, monkeypatch, caplog):
    def boom(*_):
        raise RuntimeError("secret detail")

    monkeypatch.setattr(api, "detect", boom)
    status, r, _ = call("POST", "/api/detect", {"code": CODE, "key": "my-private-key"})
    assert status == 500
    assert "secret detail" not in r["error"]
    reference = r["error"].split("reference ")[1].rstrip(")")
    assert reference in caplog.text
    assert "my-private-key" not in caplog.text
    assert CODE not in caplog.text


# --------------------------------------------------------------------------- #
# rate limits
# --------------------------------------------------------------------------- #
def test_rate_limiter_window():
    now = [0.0]
    limiter = api.RateLimiter(2, 10, clock=lambda: now[0])
    assert [limiter.check("a") for _ in range(3)] == [0, 0, 10]
    assert limiter.check("b") == 0
    now[0] = 10.5
    assert limiter.check("a") == 0
    assert api.RateLimiter(0, 10).check("a") > 0


def test_rate_limiter_memory_is_bounded(monkeypatch):
    monkeypatch.setattr(api.RateLimiter, "MAX_CLIENTS", 50)
    limiter = api.RateLimiter(5, 10, clock=lambda: 0.0)
    for i in range(1000):
        limiter.check(str(i))
    assert len(limiter._events) <= 51


def test_clients_are_limited_separately(call, monkeypatch):
    monkeypatch.setattr(api, "REQUESTS", api.RateLimiter(1, 60))
    body = {"code": CODE, "key": "k"}
    first, second = ({"x-vercel-forwarded-for": ip} for ip in ("203.0.113.1", "203.0.113.2"))
    assert call("POST", "/api/detect", body, first)[0] == 200
    status, r, headers = call("POST", "/api/detect", body, first)
    assert status == 429
    assert 0 < int(headers["Retry-After"]) <= 60
    assert "too many requests" in r["error"]
    assert call("POST", "/api/detect", body, second)[0] == 200


# --------------------------------------------------------------------------- #
# the Gemini attack, without Gemini
# --------------------------------------------------------------------------- #
def gemini_attack(call, code=CODE):
    return call("POST", "/api/attack", {"code": code, "key": "k", "attack": "gemini"})


def test_gemini_needs_configuration(call):
    assert gemini_attack(call)[0] == 503


def test_gemini_success_and_limits(call, monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "x")
    monkeypatch.setattr(gemini, "rewrite", lambda code: (code, "fake-model"))
    monkeypatch.setattr(api, "GEMINI_CLIENT", api.RateLimiter(1, 3600))
    status, r, _ = gemini_attack(call)
    assert (status, r["model"]) == (200, "fake-model")
    assert gemini_attack(call)[0] == 429
    assert gemini_attack(call, "x = 1\n" * 5000)[0] == 413


@pytest.mark.parametrize(
    ("error", "status", "shown"),
    [
        (gemini.GeminiError("No Gemini flash model answered"), 502, "No Gemini flash model"),
        (gemini.BudgetExceeded("late"), 504, "in time"),
        (ValueError("project 1234 key AIza-secret"), 502, "request failed"),
    ],
)
def test_gemini_errors_are_sanitised(call, monkeypatch, error, status, shown):
    def fail(_):
        raise error

    monkeypatch.setenv("GEMINI_API_KEY", "x")
    monkeypatch.setattr(gemini, "rewrite", fail)
    got, r, _ = gemini_attack(call)
    assert got == status
    assert shown in r["error"]
    assert "secret" not in r["error"]


def test_unparseable_gemini_answer(call, monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "x")
    monkeypatch.setattr(gemini, "rewrite", lambda _: ("def f(:\n", "fake-model"))
    status, r, _ = gemini_attack(call)
    assert status == 422
    assert r["raw"] == "def f(:\n"
