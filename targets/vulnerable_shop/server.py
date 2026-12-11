"""可直接运行的靶场 HTTP 服务（仅监听本机）。"""

from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

from app import request


class Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        query = {key: values[0] for key, values in parse_qs(parsed.query).items()}
        request.args = query
        if parsed.path == "/api/orders":
            result = __import__("app").order_handler()
        elif parsed.path == "/api/admin/upload":
            result = __import__("app").upload_handler()
        elif parsed.path == "/debug/config":
            result = __import__("app").config_handler()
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
    HTTPServer(("127.0.0.1", 8781), Handler).serve_forever()
