"""Nightshade-Py HTTP API (Vercel Python serverless function).

Routes (query strings ignored):
  GET  /api/health   -> {"ok", "gemini", "model"}
  GET  /api/sample   -> {"code"}
  POST /api/embed    {"code","key"}            -> embed result
  POST /api/detect   {"code","key"}            -> detect result
  POST /api/attack   {"code","key","attack"}   -> {"attack","attacked","detect","model"}

User code is only ever parsed and rewritten as a syntax tree. It is never
executed: no exec, no eval, no import.
"""
from __future__ import annotations

import ast
import json
import os
import sys
import traceback
from http.server import BaseHTTPRequestHandler
from urllib.parse import parse_qs

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from nightshade import gemini  # noqa: E402  (no heavy imports at module load)

MAX_CODE_BYTES = 200 * 1024
MAX_BODY_BYTES = MAX_CODE_BYTES * 2 + 16 * 1024
ATTACK_NAMES = ("reformat", "rename", "strip", "gemini")
SAMPLE_PATH = os.path.join(ROOT, "samples", "demo.py")


class ApiError(Exception):
    def __init__(self, status: int, payload: dict):
        super().__init__(payload.get("error", ""))
        self.status = status
        self.payload = payload


def _err(status: int, msg: str, **extra) -> ApiError:
    return ApiError(status, {"error": msg, **extra})


def _syntax_msg(exc: Exception) -> str:
    if isinstance(exc, SyntaxError):
        where = f" (line {exc.lineno})" if exc.lineno else ""
        return f"SyntaxError: {exc.msg}{where}"
    return f"{type(exc).__name__}: {exc}"


def _code_and_key(body: dict, need_key: bool = True) -> tuple[str, str]:
    code = body.get("code")
    key = body.get("key")
    if not isinstance(code, str):
        raise _err(400, "field 'code' (string) is required")
    if len(code.encode("utf-8", "surrogatepass")) > MAX_CODE_BYTES:
        raise _err(413, f"code is larger than {MAX_CODE_BYTES // 1024} KB")
    if need_key and (not isinstance(key, str) or not key):
        raise _err(400, "field 'key' (non-empty string) is required")
    return code, key


def _watermark():
    from nightshade import watermark  # lazy: keeps /api/health independent

    return watermark


def route_get(path: str) -> tuple[int, dict]:
    if path == "health":
        return 200, {
            "ok": True,
            "gemini": gemini.available(),
            "model": os.environ.get("GEMINI_MODEL") or None,
        }
    if path == "sample":
        with open(SAMPLE_PATH, encoding="utf-8") as fh:
            return 200, {"code": fh.read()}
    raise _err(404, "not found")


def route_post(path: str, body: dict) -> tuple[int, dict]:
    if path in ("embed", "detect"):
        code, key = _code_and_key(body)
        wm = _watermark()
        try:
            if path == "embed":  # stay well inside Vercel's 60 s function limit
                return 200, wm.embed(code, key, time_budget=35.0)
            return 200, wm.detect(code, key)
        except (SyntaxError, ValueError) as exc:
            raise _err(400, _syntax_msg(exc))

    if path == "attack":
        code, key = _code_and_key(body)
        attack = body.get("attack")
        if attack not in ATTACK_NAMES:
            raise _err(400, f"field 'attack' must be one of {', '.join(ATTACK_NAMES)}")
        try:
            ast.parse(code)
        except (SyntaxError, ValueError) as exc:
            raise _err(400, _syntax_msg(exc))

        model = None
        if attack == "gemini":
            if not gemini.available():
                raise _err(503, "GEMINI_API_KEY not configured on the server")
            if len(code.encode("utf-8", "replace")) > 20 * 1024:
                raise _err(413, "Gemini rewrite is limited to 20 KB of code")
            try:
                attacked, model = gemini.rewrite(code)
            except RuntimeError as exc:
                raise _err(502, f"Gemini error: {exc}")
            except TimeoutError as exc:
                raise _err(504, f"Gemini timeout: {exc}")
            except Exception as exc:  # SDK / network errors
                raise _err(502, f"Gemini error: {type(exc).__name__}: {exc}")
            try:
                ast.parse(attacked)
            except (SyntaxError, ValueError) as exc:
                raise _err(
                    422,
                    "Gemini returned code that does not parse: " + _syntax_msg(exc),
                    raw=attacked,
                    model=model,
                )
        else:
            from nightshade.attacks import ATTACKS

            attacked = ATTACKS[attack](code)

        try:
            result = _watermark().detect(attacked, key)
        except (SyntaxError, ValueError) as exc:
            raise _err(422, "attacked code could not be scored: " + _syntax_msg(exc),
                       raw=attacked)
        return 200, {"attack": attack, "attacked": attacked, "detect": result,
                     "model": model}

    raise _err(404, "not found")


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


class handler(BaseHTTPRequestHandler):
    server_version = "NightshadePy/1.0"

    def _send(self, status: int, payload: dict) -> None:
        data = json.dumps(payload, default=str).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def _run(self, fn) -> None:
        try:
            status, payload = fn()
        except ApiError as exc:
            status, payload = exc.status, exc.payload
            if status == 404:
                payload = {**payload, "path": self.path}
        except (MemoryError, RecursionError):
            status, payload = 400, {"error": "code is too deeply nested to parse"}
        except Exception as exc:  # noqa: BLE001
            traceback.print_exc()
            status, payload = 500, {"error": f"{type(exc).__name__}: {exc}"}
        self._send(status, payload)

    def _read_json(self) -> dict:
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            raise _err(400, "bad Content-Length")
        if length > MAX_BODY_BYTES:
            raise _err(413, f"request body is larger than {MAX_BODY_BYTES // 1024} KB")
        raw = self.rfile.read(length) if length > 0 else b""
        try:
            body = json.loads(raw.decode("utf-8") or "null")
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise _err(400, f"invalid JSON body: {exc}")
        if not isinstance(body, dict):
            raise _err(400, "JSON body must be an object")
        return body

    def do_OPTIONS(self) -> None:
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.send_header("Access-Control-Max-Age", "86400")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self) -> None:
        self._run(lambda: route_get(_segment(self.path)))

    do_HEAD = do_GET

    def do_POST(self) -> None:
        self._run(lambda: route_post(_segment(self.path), self._read_json()))
