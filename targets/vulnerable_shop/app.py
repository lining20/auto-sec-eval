"""电商后台请求入口：外部输入从这里流向各业务函数。"""

from __future__ import annotations

from config import debug_payload
from db import query_orders
from uploads import render_upload, save_upload


class _Request:
    def __init__(self, args: dict[str, str] | None = None) -> None:
        self.args = args or {}
        self.headers: dict[str, str] = {}


request = _Request()


def order_handler():
    order_id = request.args.get("id", "1")
    return query_orders(order_id)


def upload_handler():
    filename = request.args.get("filename", "template.txt")
    content = b"'POC_RCE_OK'"
    save_upload(filename, content)
    return render_upload(filename)


def config_handler():
    return debug_payload()
