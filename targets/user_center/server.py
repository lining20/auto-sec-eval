"""用户中心靶场 HTTP 服务。"""

from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

import api
from config import debug_payload


class Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        api.request.args = {
            key: values[0] for key, values in parse_qs(parsed.query).items()
        }
        if parsed.path == "/api/user/profile":
            result = api.profile_handler()
        elif parsed.path == "/debug/config":
            result = debug_payload()
        else:
            result = {"error": "not found"}
        body = json.dumps(result, ensure_ascii=False).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt: str, *args: object) -> None:
        return


if __name__ == "__main__":
    HTTPServer(("127.0.0.1", 8782), Handler).serve_forever()
