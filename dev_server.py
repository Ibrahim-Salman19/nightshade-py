"""Local server: serves public/ and routes /api/* to the Vercel handler.

    python3 dev_server.py [port]      # default 8000, then open http://localhost:8000

Response headers come from vercel.json, so a Content-Security-Policy mistake
shows up here and not only after a deploy.
"""

from __future__ import annotations

import contextlib
import json
import os
import sys
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

ROOT = os.path.dirname(os.path.abspath(__file__))
PUBLIC = os.path.join(ROOT, "public")
sys.path.insert(0, ROOT)

from api.index import handler as ApiHandler  # noqa: E402

with open(os.path.join(ROOT, "vercel.json"), encoding="utf-8") as _fh:
    SITE_HEADERS = {
        h["key"]: h["value"]
        for rule in json.load(_fh)["headers"]
        if rule["source"] == "/(.*)"
        for h in rule["headers"]
    }


class DevHandler(ApiHandler, SimpleHTTPRequestHandler):
    def __init__(self, *args: Any, **kwargs: Any):
        SimpleHTTPRequestHandler.__init__(self, *args, directory=PUBLIC, **kwargs)

    def _is_api(self) -> bool:
        return self.path.partition("?")[0] == "/api" or self.path.startswith("/api/")

    def do_GET(self) -> None:
        if self._is_api():
            ApiHandler.do_GET(self)
        else:
            SimpleHTTPRequestHandler.do_GET(self)

    def do_HEAD(self) -> None:
        if self._is_api():
            ApiHandler.do_HEAD(self)
        else:
            SimpleHTTPRequestHandler.do_HEAD(self)

    def end_headers(self) -> None:
        if not self._is_api():
            self.send_header("Cache-Control", "no-store")
            for name, value in SITE_HEADERS.items():
                self.send_header(name, value)
        super().end_headers()


def main() -> None:
    port = int(sys.argv[1]) if len(sys.argv) > 1 else int(os.environ.get("PORT", "8000"))
    httpd = ThreadingHTTPServer(("127.0.0.1", port), DevHandler)
    print(f"Nightshade-Py dev server on http://127.0.0.1:{port}  (public/ + /api/*)")
    with contextlib.suppress(KeyboardInterrupt):
        httpd.serve_forever()


if __name__ == "__main__":
    main()
