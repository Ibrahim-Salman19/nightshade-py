"""Local dev server: serves public/ and routes /api/* to the Vercel handler.

    python3 dev_server.py [port]      # default 8000, then open http://localhost:8000
"""
from __future__ import annotations

import os
import sys
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.path.dirname(os.path.abspath(__file__))
PUBLIC = os.path.join(ROOT, "public")
sys.path.insert(0, ROOT)

from api.index import handler as ApiHandler  # noqa: E402


class DevHandler(ApiHandler, SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        SimpleHTTPRequestHandler.__init__(self, *args, directory=PUBLIC, **kwargs)

    def _is_api(self) -> bool:
        return self.path == "/api" or self.path.startswith("/api/")

    def do_GET(self):
        if self._is_api():
            return ApiHandler.do_GET(self)
        return SimpleHTTPRequestHandler.do_GET(self)

    def do_HEAD(self):
        if self._is_api():
            return ApiHandler.do_HEAD(self)
        return SimpleHTTPRequestHandler.do_HEAD(self)

    def end_headers(self):
        if not self._is_api():
            self.send_header("Cache-Control", "no-store")
        super().end_headers()


def main() -> None:
    port = int(sys.argv[1]) if len(sys.argv) > 1 else int(os.environ.get("PORT", 8000))
    httpd = ThreadingHTTPServer(("127.0.0.1", port), DevHandler)
    print(f"Nightshade-Py dev server on http://127.0.0.1:{port}  (public/ + /api/*)")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
