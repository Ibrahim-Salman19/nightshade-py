"""Nightshade-Py HTTP API (Vercel Python serverless function).

Routes (query strings ignored):
  GET  /api/health   -> {"ok", "version", "gemini", "model"}
  GET  /api/sample   -> {"code"}
  POST /api/embed    {"code","key","keep_order"?}  -> embed result
  POST /api/detect   {"code","key","original"?}  -> detect result
  POST /api/attack   {"code","key","attack","original"?}
                                               -> {"attack","attacked","detect","model"}

User code is only ever parsed, compiled and rewritten as text. It is never
executed: no exec, no eval, no import. Code and keys are never logged or stored.

Settings (environment variables):
  GEMINI_API_KEY                  enables the Gemini attack
  GEMINI_MODEL                    pins one model
  NIGHTSHADE_CORS_ORIGIN          one origin allowed to call the API cross-site
  NIGHTSHADE_REQUESTS_PER_MINUTE  POST requests per client (default 60)
  NIGHTSHADE_GEMINI_PER_HOUR      Gemini rewrites per client (default 20)
  NIGHTSHADE_GEMINI_TOTAL_PER_HOUR  Gemini rewrites per server instance (default 200)
"""

from __future__ import annotations

import ast
import hashlib
import json
import logging
import os
import sys
import threading
import time
import uuid
import warnings
from collections import deque
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler
from typing import Any
from urllib.parse import parse_qs

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from nightshade import __version__, gemini  # noqa: E402
from nightshade.attacks import ATTACKS  # noqa: E402
from nightshade.detection import detect  # noqa: E402
from nightshade.matching import Original  # noqa: E402
from nightshade.text import describe_error  # noqa: E402
from nightshade.watermark import embed  # noqa: E402

MAX_CODE_BYTES = 200 * 1024
MAX_GEMINI_BYTES = 20 * 1024
MAX_BODY_BYTES = 2 * MAX_CODE_BYTES * 2 + 16 * 1024  # two programs; JSON escapes can double them
MAX_KEY_CHARS = 1024
EMBED_BUDGET_S = 35.0  # stay well inside Vercel's 60 s function limit
ATTACK_NAMES = (*ATTACKS, "gemini")
SAMPLE_PATH = os.path.join(ROOT, "samples", "demo.py")
GET_ROUTES = ("health", "sample")
POST_ROUTES = ("embed", "detect", "attack")

log = logging.getLogger("nightshade.api")
warnings.simplefilter("ignore", SyntaxWarning)  # raised by submitted code, not ours


class ApiError(Exception):
    def __init__(
        self, status: int, message: str, headers: dict[str, str] | None = None, **extra: Any
    ):
        super().__init__(message)
        self.status = status
        self.payload = {"error": message, **extra}
        self.headers = headers or {}


# --------------------------------------------------------------------------- #
# rate limiting
# --------------------------------------------------------------------------- #
class RateLimiter:
    """At most ``limit`` events per ``window`` seconds for each client.

    State lives in one process. A serverless platform may run several, so this
    is a brake on casual abuse; the README shows the platform rule that enforces
    a limit across all of them.
    """

    MAX_CLIENTS = 10_000

    def __init__(self, limit: int, window: float, clock: Callable[[], float] = time.monotonic):
        self.limit, self.window, self.clock = limit, window, clock
        self._events: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def check(self, client: str) -> float:
        """Record an event. Returns 0, or the seconds to wait if over the limit."""
        now = self.clock()
        with self._lock:
            events = self._events.setdefault(client, deque())
            while events and events[0] <= now - self.window:
                events.popleft()
            if len(events) >= self.limit:
                return max(1.0, events[0] + self.window - now) if events else self.window
            events.append(now)
            if len(self._events) > self.MAX_CLIENTS:
                self._drop_idle(now)
        return 0.0

    def _drop_idle(self, now: float) -> None:
        live = {c: e for c, e in self._events.items() if e and e[-1] > now - self.window}
        # If everyone is active, forget the longest-known half rather than grow.
        keep = (
            list(live.items())[-self.MAX_CLIENTS // 2 :] if len(live) > self.MAX_CLIENTS else live
        )
        self._events = dict(keep)


def _env_int(name: str, default: int) -> int:
    try:
        return max(0, int(os.environ.get(name, "")))
    except ValueError:
        return default


REQUESTS = RateLimiter(_env_int("NIGHTSHADE_REQUESTS_PER_MINUTE", 60), 60)
GEMINI_CLIENT = RateLimiter(_env_int("NIGHTSHADE_GEMINI_PER_HOUR", 20), 3600)
GEMINI_TOTAL = RateLimiter(_env_int("NIGHTSHADE_GEMINI_TOTAL_PER_HOUR", 200), 3600)


def _limit(limiter: RateLimiter, client: str, what: str) -> None:
    wait = limiter.check(client)
    if wait:
        seconds = int(wait + 0.999)
        raise ApiError(
            429, f"too many {what}; try again in {seconds} s", {"Retry-After": str(seconds)}
        )


# --------------------------------------------------------------------------- #
# routes
# --------------------------------------------------------------------------- #
def _code_and_key(body: dict[str, Any]) -> tuple[str, str]:
    code, key = body.get("code"), body.get("key")
    if not isinstance(code, str):
        raise ApiError(400, "field 'code' (string) is required")
    _check_size(code, "code")
    if not isinstance(key, str) or not key:
        raise ApiError(400, "field 'key' (non-empty string) is required")
    if len(key) > MAX_KEY_CHARS:
        raise ApiError(400, f"the key is longer than {MAX_KEY_CHARS} characters")
    return code, key


def _check_size(code: str, what: str) -> None:
    if len(code.encode("utf-8", "surrogatepass")) > MAX_CODE_BYTES:
        raise ApiError(413, f"{what} is larger than {MAX_CODE_BYTES // 1024} KB")


def _original(body: dict[str, Any]) -> Original | None:
    """The program before it was marked, which helps to recognise renamed functions."""
    code = body.get("original")
    if code is None:
        return None
    if not isinstance(code, str):
        raise ApiError(400, "field 'original' must be a string")
    _check_size(code, "the original")
    original = Original([("original", code)])
    if original.skipped:
        raise ApiError(400, f"the original cannot be read: {original.skipped[0]['error']}")
    return original


def route_get(path: str) -> dict[str, Any]:
    if path == "health":
        return {
            "ok": True,
            "version": __version__,
            "gemini": gemini.available(),
            "model": os.environ.get("GEMINI_MODEL") or None,
        }
    with open(SAMPLE_PATH, encoding="utf-8") as fh:
        return {"code": fh.read()}


def route_post(path: str, body: dict[str, Any], client: str = "local") -> dict[str, Any]:
    code, key = _code_and_key(body)
    try:
        if path == "embed":
            keep_order = body.get("keep_order", False)
            if not isinstance(keep_order, bool):
                raise ApiError(400, "field 'keep_order' must be true or false")
            return embed(code, key, time_budget=EMBED_BUDGET_S, reorder=not keep_order)
        if path == "detect":
            return detect(code, key, original=_original(body))
        attack = body.get("attack")
        if attack not in ATTACK_NAMES:
            raise ApiError(400, f"field 'attack' must be one of {', '.join(ATTACK_NAMES)}")
        original = _original(body)
        ast.parse(code)
        attacked = code if attack == "gemini" else ATTACKS[attack](code)
    except (SyntaxError, ValueError) as exc:
        raise ApiError(400, describe_error(exc)) from exc

    model = None
    if attack == "gemini":
        attacked, model = _gemini_rewrite(code, client)
    try:
        result = detect(attacked, key, original=original)
    except (SyntaxError, ValueError) as exc:
        who = "Gemini returned code that does not parse" if model else "attacked code is unreadable"
        raise ApiError(422, f"{who}: {describe_error(exc)}", raw=attacked, model=model) from exc
    return {"attack": attack, "attacked": attacked, "detect": result, "model": model}


def _gemini_rewrite(code: str, client: str) -> tuple[str, str]:
    if not gemini.available():
        raise ApiError(503, "GEMINI_API_KEY not configured on the server")
    if len(code.encode("utf-8", "replace")) > MAX_GEMINI_BYTES:
        raise ApiError(413, f"Gemini rewrite is limited to {MAX_GEMINI_BYTES // 1024} KB of code")
    _limit(GEMINI_CLIENT, client, "Gemini rewrites")
    _limit(GEMINI_TOTAL, "all", "Gemini rewrites on this server")
    try:
        return gemini.rewrite(code)
    except gemini.GeminiError as exc:
        log.warning("gemini: %s", exc, exc_info=exc.__cause__)
        raise ApiError(502, f"Gemini error: {exc}") from exc
    except TimeoutError as exc:
        raise ApiError(504, "Gemini did not answer in time") from exc
    except Exception as exc:  # SDK and network errors, whose text may hold account details
        log.exception("gemini request failed")
        code_ = getattr(exc, "code", None)
        detail = f" (upstream status {code_})" if isinstance(code_, int) else ""
        raise ApiError(502, f"Gemini request failed{detail}") from exc


def _segment(raw_path: str) -> str:
    """Route name from the request path.

    Locally the path is /api/<route>. On Vercel the rewrite in vercel.json
    turns /api/<route> into /api/index?route=<route>, so read it from there.
    """
    path, _, query = raw_path.split("#", 1)[0].partition("?")
    seg = path.rstrip("/").rsplit("/", 1)[-1]
    if seg in ("index", "index.py", "api", ""):
        route = parse_qs(query).get("route", [""])[-1].strip("/")
        if route:
            return route.rsplit("/", 1)[-1]
    return seg


# --------------------------------------------------------------------------- #
# HTTP
# --------------------------------------------------------------------------- #
class handler(BaseHTTPRequestHandler):  # Vercel looks for this name
    server_version = "NightshadePy"
    sys_version = ""
    timeout = 30  # seconds to wait for a client that stops sending

    def _client(self) -> str:
        """An opaque id for the caller, used only for rate limiting."""
        peer = self.client_address[0] if self.client_address else ""
        if os.environ.get("VERCEL") or peer in ("", "127.0.0.1", "::1"):
            # Behind Vercel's proxy, which sets this header itself: it cannot be forged.
            peer = self.headers.get("x-vercel-forwarded-for") or peer
        address = peer.split(",")[0].strip()
        return hashlib.sha256(address.encode()).hexdigest()[:16]

    def _cors(self) -> None:
        origin = os.environ.get("NIGHTSHADE_CORS_ORIGIN")
        if origin:
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type")
            self.send_header("Vary", "Origin")

    def _send(self, status: int, payload: dict[str, Any], headers: dict[str, str]) -> None:
        data = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        for name, value in headers.items():
            self.send_header(name, value)
        self._cors()
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def _run(self, fn: Callable[[], dict[str, Any]]) -> None:
        status, headers = 200, {}
        try:
            payload = fn()
        except ApiError as exc:
            status, payload, headers = exc.status, exc.payload, exc.headers
        except (MemoryError, RecursionError):
            status, payload = 400, {"error": "code is too deeply nested to parse"}
        except Exception:
            # Details go to the log under an id the user can quote, not to the user.
            error_id = uuid.uuid4().hex[:12]
            log.exception("unhandled error %s on %s", error_id, _segment(self.path)[:40])
            status, payload = 500, {"error": f"internal error (reference {error_id})"}
        try:
            self._send(status, payload, headers)
        except (BrokenPipeError, ConnectionResetError):
            self.close_connection = True

    def _route(self, allowed: tuple[str, ...], other: tuple[str, ...], allow: str) -> str:
        path = _segment(self.path)
        if path in other:
            raise ApiError(405, f"method not allowed; use {allow}", {"Allow": allow})
        if path not in allowed:
            raise ApiError(404, "not found")
        return path

    def _read_json(self) -> dict[str, Any]:
        # A JSON content type cannot be sent cross-site without a CORS preflight.
        kind = (self.headers.get("Content-Type") or "").partition(";")[0].strip().lower()
        if kind != "application/json":
            raise ApiError(415, "send the request body as Content-Type: application/json")
        try:
            length = int(self.headers.get("Content-Length") or "")
        except ValueError:
            raise ApiError(411, "a valid Content-Length header is required") from None
        if length < 0:
            raise ApiError(400, "bad Content-Length")
        if length > MAX_BODY_BYTES:
            self.close_connection = True  # the body is left unread
            raise ApiError(413, f"request body is larger than {MAX_BODY_BYTES // 1024} KB")
        try:
            body = json.loads(self.rfile.read(length).decode("utf-8") or "null")
        except (ValueError, RecursionError) as exc:
            raise ApiError(400, "invalid JSON body") from exc
        if not isinstance(body, dict):
            raise ApiError(400, "JSON body must be an object")
        return body

    def _post(self) -> dict[str, Any]:
        path = self._route(POST_ROUTES, GET_ROUTES, "GET, HEAD")
        body = self._read_json()  # read first, so the connection stays usable
        client = self._client()
        _limit(REQUESTS, client, "requests")
        return route_post(path, body, client)

    def do_OPTIONS(self) -> None:
        self.send_response(204)
        self.send_header("Content-Length", "0")
        self.send_header("Allow", "GET, HEAD, POST, OPTIONS")
        self.send_header("Access-Control-Max-Age", "86400")
        self._cors()
        self.end_headers()

    def do_GET(self) -> None:
        self._run(lambda: route_get(self._route(GET_ROUTES, POST_ROUTES, "POST")))

    do_HEAD = do_GET

    def do_POST(self) -> None:
        self._run(self._post)
