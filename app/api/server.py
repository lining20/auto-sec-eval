"""基于 Python 标准库的 JSON API + SSE + 静态文件服务。

无需安装 Web 框架即可运行；前端通过同源访问这些接口。
"""

from __future__ import annotations

import json
import mimetypes
import threading
import time
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote, urlparse

from app.agents.orchestrator import RUNNING, start_task, stop_task, task_status
from app.core import auth
from app.core.config import DATA_DIR, TARGETS_DIR, WEB_DIR, load_config, save_config
from app.core.event_bus import EVENT_BUS
from app.core.models import to_dict
from app.core.state import STATE

TARGET_INFO = [
    {
        "key": "vulnerable_shop",
        "name": "开源电商后台",
        "description": "SQL 注入 + 任意文件上传 → RCE 组合攻击",
    },
    {
        "key": "user_center",
        "name": "企业用户中心",
        "description": "平行越权 IDOR + 敏感信息泄露",
    },
]


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "SecEval/1.0"

    def log_message(self, format: str, *args: Any) -> None:
        return

    # ---------- 基础响应 ----------
    def _send_bytes(
        self,
        status: int,
        body: bytes,
        content_type: str,
        *,
        disposition: str | None = None,
        cache: bool = False,
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        if disposition:
            self.send_header("Content-Disposition", disposition)
        if not cache:
            self.send_header("Cache-Control", "no-store")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _send_json(
        self,
        status: int,
        payload: Any,
        *,
        headers: list[str] | None = None,
    ) -> None:
        body = json.dumps(to_dict(payload), ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for header in headers or []:
            name, _, value = header.partition(":")
            self.send_header(name.strip(), value.strip())
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _send_error(self, status: int, message: str) -> None:
        self._send_json(status, {"error": message})

    # ---------- 会话 ----------
    def _current_user(self) -> auth.User | None:
        raw = self.headers.get("Cookie", "")
        cookie = SimpleCookie()
        try:
            cookie.load(raw)
        except Exception:  # noqa: BLE001
            return None
        name = str(load_config()["auth"].get("cookie_name", "sec_eval_session"))
        morsel = cookie.get(name)
        return auth.session_user(morsel.value) if morsel else None

    def _require_user(self) -> auth.User | None:
        user = self._current_user()
        if user is None:
            self._send_error(401, "请先登录")
        return user

    def _task_owned(self, user: auth.User, task_id: str) -> bool:
        if user.role == "admin":
            return True
        task = STATE.get_task(task_id)
        return task is not None and task.owner_id == user.id

    def _session_header(self, token: str, ttl: int) -> list[str]:
        name = str(load_config()["auth"].get("cookie_name", "sec_eval_session"))
        return [f"Set-Cookie: {name}={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age={ttl}"]

    def _read_json(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0") or 0)
        raw = self.rfile.read(length) if length else b"{}"
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise ValueError("请求体不是合法 JSON") from exc
        if not isinstance(payload, dict):
            raise ValueError("请求体必须是 JSON 对象")
        return payload

    # ---------- 路由 ----------
    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        path = unquote(parsed.path)
        try:
            if path.startswith("/api/"):
                self._handle_api_get(path, parse_qs(parsed.query))
            elif path.startswith("/data/"):
                self._serve_file(DATA_DIR, path[len("/data/") :])
            elif path in {"/", "/index.html"}:
                self._serve_file(WEB_DIR, "index.html")
            else:
                self._serve_file(WEB_DIR, path.lstrip("/"))
        except (FileNotFoundError, ValueError) as exc:
            self._send_error(400, str(exc))
        except Exception as exc:  # noqa: BLE001
            self._send_error(500, f"服务器内部错误: {exc}")

    def do_POST(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        path = unquote(parsed.path)
        try:
            payload = self._read_json()
            self._handle_api_post(path, payload)
        except ValueError as exc:
            self._send_error(400, str(exc))
        except Exception as exc:  # noqa: BLE001
            self._send_error(500, f"服务器内部错误: {exc}")

    def do_PUT(self) -> None:  # noqa: N802
        try:
            payload = self._read_json()
            self._handle_api_put(unquote(urlparse(self.path).path), payload)
        except ValueError as exc:
            self._send_error(400, str(exc))
        except Exception as exc:  # noqa: BLE001
            self._send_error(500, f"服务器内部错误: {exc}")

    def _serve_file(self, root: Path, relative: str) -> None:
        candidate = (root / relative).resolve()
        if candidate != root.resolve() and root.resolve() not in candidate.parents:
            raise ValueError("路径越界")
        if not candidate.is_file():
            raise FileNotFoundError(relative)
        content = candidate.read_bytes()
        content_type = mimetypes.guess_type(candidate.name)[0] or "application/octet-stream"
        if content_type.startswith("text/") or content_type in {
            "application/javascript",
            "application/json",
        }:
            content_type += "; charset=utf-8"
        self._send_bytes(200, content, content_type, cache=candidate.suffix in {".css", ".js"})

    def _handle_api_get(self, path: str, query: dict[str, list[str]]) -> None:
        if path == "/api/bootstrap":
            config = load_config()
            user = self._current_user()
            self._send_json(
                200,
                {
                    "config": {
                        "server": config["server"],
                        "sandbox": config["sandbox"],
                        "llm": config["llm"],
                        "auth": config["auth"],
                    },
                    "user": user.public() if user else None,
                    "role": user.role if user else "",
                    "targets": TARGET_INFO,
                    "server_time": time.time(),
                },
            )
            return
        if path == "/api/auth/me":
            user = self._require_user()
            if user:
                self._send_json(200, user.public())
            return
        if path == "/api/users":
            user = self._require_user()
            if user and user.role == "admin":
                self._send_json(200, auth.list_users())
            elif user:
                self._send_error(403, "只有管理员可以查看用户")
            return
        if path == "/api/me/llm":
            user = self._require_user()
            if user:
                self._send_json(200, user.llm.public())
            return
        if path == "/api/projects":
            user = self._require_user()
            if user:
                owner = None if user.role == "admin" else user.id
                self._send_json(200, STATE.list_projects(owner))
            return
        if path == "/api/config/sandbox":
            user = self._require_user()
            if user and user.role == "admin":
                self._send_json(200, load_config()["sandbox"])
            elif user:
                self._send_error(403, "只有管理员可以查看配置")
            return
        if path.startswith("/api/tasks/"):
            user = self._require_user()
            if user:
                self._handle_task_get(path, query, user)
            return
        self._send_error(404, "接口不存在")

    def _handle_task_get(self, path: str, query: dict[str, list[str]], user: auth.User) -> None:
        parts = [part for part in path.split("/") if part]
        # api / tasks / <id> / [resource...]
        if len(parts) < 3:
            self._send_error(404, "任务不存在")
            return
        task_id = parts[2]
        if not self._task_owned(user, task_id):
            self._send_error(403, "无权访问该任务")
            return
        task = STATE.get_task(task_id)
        if task is None:
            self._send_error(404, "任务不存在")
            return
        resource = parts[3] if len(parts) > 3 else ""
        if resource == "events":
            self._stream_events(task_id, int(query.get("seq", ["0"])[0]))
            return
        if resource == "status":
            self._send_json(200, {"task": to_dict(task), "runtime": task_status(task_id)})
            return
        if resource == "vulnerabilities":
            if len(parts) > 4:
                finding = STATE.get_vulnerability(task_id, parts[4])
                self._send_json(200 if finding else 404, finding or {"error": "漏洞不存在"})
                return
            self._send_json(200, [to_dict(v) for v in task.vulnerabilities])
            return
        if resource == "attack_paths":
            self._send_json(200, [to_dict(p) for p in task.attack_paths])
            return
        if resource == "report":
            self._serve_report(task, query.get("format", ["html"])[0])
            return
        self._send_json(200, {"task": to_dict(task), "project": to_dict(STATE.get_project(task.project_id))})

    def _serve_report(self, task: Any, fmt: str) -> None:
        relative = task.report_paths.get(fmt)
        if not relative:
            self._send_error(404, "报告尚未生成")
            return
        path = DATA_DIR / relative
        if not path.is_file():
            self._send_error(404, "报告文件不存在")
            return
        content = path.read_bytes()
        if fmt == "md":
            self._send_bytes(
                200,
                content,
                "text/markdown; charset=utf-8",
                disposition=f'attachment; filename="report-{task.id}.md"',
            )
        elif fmt == "pdf":
            self._send_bytes(200, content, "text/html; charset=utf-8")
        else:
            self._send_bytes(200, content, "text/html; charset=utf-8")

    def _stream_events(self, task_id: str, seq: int) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "keep-alive")
        self.end_headers()
        self.wfile.flush()
        stop = threading.Event()
        last_heartbeat = time.monotonic()
        try:
            while True:
                events = EVENT_BUS.wait(task_id, seq, timeout=0.4, stop=stop)
                for event in events:
                    seq = event["seq"]
                    chunk = (
                        f"id: {seq}\n"
                        f"event: {event['type']}\n"
                        f"data: {json.dumps(event, ensure_ascii=False)}\n\n"
                    ).encode("utf-8")
                    self.wfile.write(chunk)
                    self.wfile.flush()
                if time.monotonic() - last_heartbeat > 10:
                    self.wfile.write(b": keep-alive\n\n")
                    self.wfile.flush()
                    last_heartbeat = time.monotonic()
        except (BrokenPipeError, ConnectionResetError, OSError):
            return

    def _handle_api_post(self, path: str, payload: dict[str, Any]) -> None:
        if path == "/api/auth/login":
            user = auth.authenticate(str(payload.get("username", "")), str(payload.get("password", "")))
            if user is None:
                self._send_error(401, "用户名或密码错误")
                return
            token = auth.create_session(user.id)
            ttl = int(load_config()["auth"].get("session_ttl_seconds", 86400))
            self._send_json(200, {"user": user.public()}, headers=self._session_header(token, ttl))
            return
        if path == "/api/auth/logout":
            self._send_json(
                200,
                {"ok": True},
                headers=self._session_header("", 0),
            )
            return
        if path == "/api/auth/register":
            user = self._require_user()
            if not user:
                return
            if user.role != "admin":
                self._send_error(403, "只有管理员可以创建账号")
                return
            try:
                created = auth.create_user(
                    str(payload.get("username", "") or ""),
                    str(payload.get("password", "") or ""),
                    str(payload.get("role") or "auditor"),
                )
            except ValueError as exc:
                self._send_error(400, str(exc))
                return
            self._send_json(201, created.public())
            return
        user = self._require_user()
        if user is None:
            return
        if path == "/api/projects":
            name = str(payload.get("name") or "").strip()
            source_type = str(payload.get("source_type") or "builtin")
            target_key = str(payload.get("target_key") or "vulnerable_shop")
            source_ref = str(payload.get("source_ref") or target_key)
            mode = str(load_config()["llm"].get("mode", "deepagents"))
            profile = user.llm if mode == "deepagents" and user.llm.api_key() else None
            project, task = STATE.create_project(
                name, source_type, source_ref, target_key,
                owner_id=user.id,
                agent_mode="deepagents" if profile else "deterministic",
            )
            started = start_task(task.id, profile)
            self._send_json(
                202,
                {
                    "project": to_dict(project),
                    "task": to_dict(STATE.get_task(task.id)),
                    "started": started,
                },
            )
            return
        if path.endswith("/start"):
            task_id = path.split("/")[3]
            if not self._task_owned(user, task_id):
                self._send_error(403, "无权操作该任务")
                return
            profile = user.llm if load_config()["llm"].get("mode") == "deepagents" and user.llm.api_key() else None
            ok = start_task(task_id, profile)
            self._send_json(200 if ok else 409, {"started": ok})
            return
        if path.endswith("/stop"):
            task_id = path.split("/")[3]
            if not self._task_owned(user, task_id):
                self._send_error(403, "无权操作该任务")
                return
            ok = stop_task(task_id)
            self._send_json(200 if ok else 404, {"stopped": ok})
            return
        self._send_error(404, "接口不存在")

    def _handle_api_put(self, path: str, payload: dict[str, Any]) -> None:
        user = self._require_user()
        if user is None:
            return
        if path == "/api/me/llm":
            try:
                profile = auth.update_llm(user.id, payload)
            except (ValueError, OSError) as exc:
                self._send_error(400, str(exc))
                return
            self._send_json(200, profile)
            return
        if path == "/api/config/sandbox":
            if user.role != "admin":
                self._send_error(403, "只有管理员可以修改配置")
                return
            config = save_config({"sandbox": payload})
            self._send_json(200, config["sandbox"])
            return
        self._send_error(404, "接口不存在")


def create_server() -> ThreadingHTTPServer:
    config = load_config()["server"]
    host = str(config.get("host", "127.0.0.1"))
    port = int(config.get("port", 8765))
    return ThreadingHTTPServer((host, port), Handler)


def run_server() -> None:
    generated = auth.init_users()
    if generated:
        print("=" * 60)
        print("已创建管理员账号 admin，初始密码（仅显示一次）：" + generated)
        print("请登录后立即在账号设置中修改密码。")
        print("=" * 60)
    server = create_server()
    host, port = server.server_address[:2]
    print(f"安全评估系统已启动: http://{host}:{port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("正在关闭服务...")
    finally:
        server.server_close()
