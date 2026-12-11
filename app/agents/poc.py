"""PoC 验证 Agent：在沙箱内执行无害探针，只有命中预期特征才升级为 Verified。"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

from app.agents.base import AgentContext, emit
from app.core.models import Vulnerability
from app.core.state import STATE


def _module_name(file: str) -> str:
    return Path(file).with_suffix("").as_posix().replace("/", ".")


# 最小运行环境：第三方依赖的轻量桩。只在真实模块 import 失败时注入，
# 绝不覆盖沙箱里已安装的库——保证“有依赖用真的，没依赖才兜底”。
_STUB_SOURCE = r'''
import importlib
import sys
import types

def _module(name, **attrs):
    mod = types.ModuleType(name)
    for key, value in attrs.items():
        setattr(mod, key, value)
    mod.__getattr__ = lambda item: types.SimpleNamespace()
    return mod

import re as _re

# 探针在无害 payload 中植入的标记。虚拟后端据此判断"payload 是否进入了执行语句"。
# 字符串拼接会把标记带进 SQL 文本；参数化查询只把它当参数，不会进入文本。
_POC_MARKER_RE = _re.compile(r"POC_[A-Z][A-Z0-9_]*")


def _marker_rows(sql_text):
    """把执行文本中出现的探针标记合成为结果行；无标记返回空列表。"""
    return [(m, "admin") for m in dict.fromkeys(_POC_MARKER_RE.findall(str(sql_text)))]


class _Cursor:
    def __init__(self):
        self.description = None
        self.lastrowid = None
        self.rowcount = 0
        self._last_op = ""
    def execute(self, operation, parameters=None):
        # 只记录 SQL 语句文本，不记录参数：标记进入语句=拼接注入；仅在参数里=安全。
        self._last_op = str(operation)
        rows = _marker_rows(self._last_op)
        self.rowcount = len(rows)
        return self
    def executemany(self, operation, seq):
        self._last_op = str(operation)
        self.rowcount = len(_marker_rows(self._last_op))
        return self
    def fetchone(self):
        rows = _marker_rows(self._last_op)
        return rows[0] if rows else None
    def fetchall(self):
        return _marker_rows(self._last_op)
    def fetchmany(self, size=None):
        rows = _marker_rows(self._last_op)
        return rows[:size] if size else rows
    def close(self):
        return None
    def __iter__(self):
        return iter(self.fetchall())

class _Conn:
    def __init__(self, *args, **kwargs):
        self._cursor = _Cursor()
    def connect(self):
        # SQLAlchemy: engine.connect() 返回连接；桩里自指即可。
        return self
    def cursor(self):
        return self._cursor
    def execute(self, operation, parameters=None):
        return self._cursor.execute(operation, parameters)
    def commit(self):
        return None
    def rollback(self):
        return None
    def close(self):
        return None
    def __enter__(self):
        return self
    def __exit__(self, *args):
        return False

class _Namespace(types.ModuleType):
    """子模块与未知属性的兜底：request.args.get() 等链式调用不炸。"""
    def __getattr__(self, item):
        # 以 __ 开头（尤其 __repr__/__class__）不要动态造属性，避免 repr/str 递归。
        if item.startswith("__"):
            raise AttributeError(item)
        value = _Namespace(f"{self.__name__}.{item}")
        setattr(self, item, value)
        return value
    def __call__(self, *args, **kwargs):
        # 记住调用实参（如 text("SELECT ...")），使 str() 能把 SQL 文本带出来。
        obj = _Namespace(self.__name__)
        if args or kwargs:
            obj.__dict__["_captured"] = " ".join(
                [str(a) for a in args] + [f"{k}={v}" for k, v in kwargs.items()]
            )
        return obj
    def __repr__(self):
        captured = self.__dict__.get("_captured", "")
        return f"<stub {self.__name__} {captured}>".strip()
    __str__ = __repr__

# 常见子模块：from <pkg>.<sub> import X 时若未注册会触发 "not a package"。
_COMMON_SUBMODULES = (
    "orm", "sql", "types", "engine", "ext", "core", "dialects", "pool",
    "events", "schema", "inspect", "exc", "util", "models", "sessions",
    "clients", "middleware", "dependencies", "security", "routers", "schemas",
)


def _stub_module(name):
    mod = _Namespace(name)
    # 声明为包，允许 from pkg.sub import X 形式的导入。
    mod.__path__ = []
    for attr in ("request", "session", "g", "current_app", "jsonify", "Response"):
        setattr(mod, attr, _Namespace(f"{name}.{attr}"))
    for attr in ("connect", "create_engine", "Engine", "Table", "Column", "text"):
        setattr(mod, attr, _Conn if attr in ("connect", "create_engine") else _Namespace(f"{name}.{attr}"))
    for attr in ("get", "post", "put", "delete", "request", "Session"):
        setattr(mod, attr, _Namespace(f"{name}.{attr}"))
    # declarative_base() 须返回可作为类基对象的东西；用轻量 type 子类。
    mod.declarative_base = type("declarative_base", (), {})
    mod.Base = type("Base", (), {})
    return mod

# 只对这些“看起来像第三方库”的名字兜底，绝不桩掉被测源码自身模块。
_STUB_HINTS = (
    "flask", "sqlalchemy", "requests", "pymysql", "psycopg2", "mysql",
    "redis", "bcrypt", "werkzeug", "jinja2", "jwt", "django", "fastapi",
    "httpx", "boto3", "yaml", "dotenv", "click", "pydantic",
)

def install_stubs(names):
    """names: 依赖名列表。已安装则跳过；缺失则注入最小桩。返回注入的名字。"""
    installed = []
    for raw in names:
        name = str(raw).strip().lower()
        name = name.split("==")[0].split(">=")[0].split("@")[0].split("[")[0]
        if not name or name in sys.modules:
            continue
        if not any(hint in name for hint in _STUB_HINTS):
            continue
        try:
            importlib.import_module(name)
            continue  # 真库可用，不用桩
        except ImportError:
            pass
        except Exception:
            continue  # 真库存在但初始化报错，不替换
        stub = _stub_module(name)
        sys.modules[name] = stub
        # 预注册常见子模块，让 from pkg.sub import X 也能命中桩。
        for sub in _COMMON_SUBMODULES:
            sys.modules[f"{name}.{sub}"] = _stub_module(f"{name}.{sub}")
        installed.append(name)
    return installed
'''


def _write_stubs(ctx: AgentContext) -> str | None:
    """把最小运行环境桩写入沙箱并注入探针脚本；返回注入的引导代码。

    不写也在尝试：write_file 失败时返回 None，探针退化为原行为（缺依赖→静态确认）。
    """
    # 同一任务只写一次引导文件，避免每个漏洞重复落盘。
    cached = getattr(ctx, "_stub_bootstrap", None)
    if cached is not None:
        return cached
    try:
        path = ctx.sandbox.write_file("stubs/_bootstrap.py", _STUB_SOURCE.encode("utf-8"))
    except (OSError, ValueError):
        return None
    deps: list[str] = []
    tech = getattr(ctx, "tech_stack", None)
    if tech is not None:
        deps = list(getattr(tech, "dependencies", []) or [])
    payload = json.dumps(deps)
    stub_dir = str(Path(path).parent)
    bootstrap = (
        "import os, sys\n"
        f"_stub_dir = {json.dumps(stub_dir)}\n"
        "sys.path.insert(0, _stub_dir)\n"
        "try:\n"
        "    import _bootstrap\n"
        f"    _bootstrap.install_stubs({payload})\n"
        "except Exception:\n"
        "    pass\n"
    )
    setattr(ctx, "_stub_bootstrap", bootstrap)
    return bootstrap


def _probe_script(vulnerability: Vulnerability, bootstrap: str = "") -> str:
    module = json.dumps(_module_name(vulnerability.file))
    function = json.dumps(vulnerability.function)
    base = (
        bootstrap
        + "import importlib, json, sys\n"
        "from pathlib import Path\n"
        f"module_name = {module}\n"
        f"function_name = {function}\n"
        "result = None\n"
        "try:\n"
        "    module = importlib.import_module(module_name)\n"
        "    target = getattr(module, function_name)\n"
    )
    category = vulnerability.category
    if category == "sqli":
        body = (
            "    payload = \"1' UNION SELECT 'POC_SQLI_OK','admin'--\"\n"
            "    result = target(payload)\n"
            "    verified = 'POC_SQLI_OK' in str(result)\n"
            "    request = payload\n"
        )
    elif category == "rce":
        body = (
            "    probe = Path('poc_probe.txt')\n"
            "    probe.write_text(\"'POC_RCE_OK'\")\n"
            "    result = target(str(probe))\n"
            "    verified = 'POC_RCE_OK' in str(result)\n"
            "    request = 'render_upload(poc_probe.txt)'\n"
            "    probe.unlink(missing_ok=True)\n"
        )
    elif category == "upload":
        body = (
            "    result = target('../poc_upload_marker.txt', b'POC_UPLOAD_OK')\n"
            "    verified = '..' in str(result) or 'poc_upload_marker' in str(result)\n"
            "    request = 'save_upload(../poc_upload_marker.txt, POC_UPLOAD_OK)'\n"
            "    Path('../poc_upload_marker.txt').unlink(missing_ok=True)\n"
        )
    elif category == "idor":
        body = (
            "    result = target('2')\n"
            "    rendered = str(result)\n"
            "    verified = any(marker in rendered for marker in ('victim@', '@example.com', 'ssn'))\n"
            "    request = 'GET /api/user/profile?id=2 (未携带鉴权)'\n"
        )
    elif category == "leak":
        body = (
            "    result = target()\n"
            "    rendered = str(result)\n"
            "    verified = 'POC_LEAK_OK' in rendered or 'secret' in rendered.lower()\n"
            "    request = 'GET /debug/config'\n"
        )
    elif category == "deserialization":
        body = (
            "    result = target('POC_DESER_OK')\n"
            "    verified = 'POC_DESER_OK' in str(result)\n"
            "    request = 'deserialize(POC_DESER_OK)'\n"
        )
    else:
        body = (
            "    verified = False\n"
            "    request = 'no probe template'\n"
        )
    tail = (
        "except Exception as exc:\n"
        "    verified = False\n"
        "    request = locals().get('request', 'probe failed')\n"
        "    result = f'{type(exc).__name__}: {exc}'\n"
        "    error_type = type(exc).__name__\n"
        "print(json.dumps({\n"
        "    'id': function_name,\n"
        "    'verified': bool(verified),\n"
        "    'request': request,\n"
        "    'response': str(result)[:800],\n"
        "    'error_type': locals().get('error_type', ''),\n"
        "}))\n"
    )
    return base + body + tail


# 这些异常表示沙箱缺少运行条件，而非漏洞未被证实——不应据此降级漏洞。
_ENV_ERROR_TYPES = {"ModuleNotFoundError", "ImportError"}


def _is_env_failure(payload: dict[str, object], response: str) -> bool:
    """探针是否因环境缺依赖而未能执行（区别于真正跑过但未命中特征）。"""
    error_type = str(payload.get("error_type", ""))
    if error_type in _ENV_ERROR_TYPES:
        return True
    return "No module named" in response or "ModuleNotFoundError" in response


def _downgrade(severity: str) -> str:
    if severity in {"critical", "high"}:
        return "medium"
    if severity == "medium":
        return "low"
    return "low"


def probe_raw(ctx: AgentContext, vulnerability: Vulnerability) -> dict[str, Any]:
    """只执行探针并返回原始结果，不写验证状态；供模型基于证据判定。"""
    script_name = f"poc/{vulnerability.id}.py"
    bootstrap = _write_stubs(ctx)
    script_path = ctx.sandbox.write_file(
        script_name, _probe_script(vulnerability, bootstrap).encode("utf-8")
    )
    python_bin = "python3" if ctx.sandbox.backend_name == "docker-cloud" else sys.executable
    timeout = int(ctx.config.get("sandbox", {}).get("command_timeout_seconds", 60))
    result = ctx.sandbox.run(
        [python_bin, "-B", str(script_path)],
        timeout=timeout,
        env={"SEC_SOURCE_PATH": ctx.sandbox.source_path, "PYTHONDONTWRITEBYTECODE": "1"},
    )
    payload: dict[str, Any] = {}
    for line in reversed(result.stdout.strip().splitlines()):
        if not line.strip().startswith("{"):
            continue
        try:
            payload = json.loads(line)
        except json.JSONDecodeError:
            continue
        break
    return {
        "exit_code": result.exit_code,
        "stdout": result.stdout.strip()[:2000],
        "stderr": result.stderr.strip()[:2000],
        "probe_request": str(payload.get("request") or vulnerability.sink),
        "probe_response": str(payload.get("response") or result.stdout.strip() or result.stderr.strip())[:800],
        "probe_verified_hint": bool(payload.get("verified")),
        "error_type": str(payload.get("error_type", "")),
    }


def verify_one(ctx: AgentContext, vulnerability: Vulnerability) -> Vulnerability:
    """执行单个漏洞的无害探针并更新验证状态。"""
    stage = "poc_verify"
    script_name = f"poc/{vulnerability.id}.py"
    bootstrap = _write_stubs(ctx)
    script_path = ctx.sandbox.write_file(
        script_name, _probe_script(vulnerability, bootstrap).encode("utf-8")
    )
    python_bin = "python3" if ctx.sandbox.backend_name == "docker-cloud" else sys.executable
    timeout = int(ctx.config.get("sandbox", {}).get("command_timeout_seconds", 60))
    result = ctx.sandbox.run(
        [python_bin, "-B", str(script_path)],
        timeout=timeout,
        env={
            "SEC_SOURCE_PATH": ctx.sandbox.source_path,
            "PYTHONDONTWRITEBYTECODE": "1",
        },
    )
    payload: dict[str, object] = {}
    for line in reversed(result.stdout.strip().splitlines()):
        if not line.strip().startswith("{"):
            continue
        try:
            payload = json.loads(line)
        except json.JSONDecodeError:
            continue
        break

    verified = bool(payload.get("verified")) and result.exit_code == 0
    request = str(payload.get("request") or vulnerability.sink)
    response = str(payload.get("response") or result.stdout.strip() or result.stderr.strip())

    # 区分三种结果：动态命中 / 环境缺依赖无法实测（静态污点链确认）/ 真正未命中。
    # 环境失败不等于漏洞被证伪，且静态分析已给出完整 source→sink 链，
    # 因此标记 static_confirmed、保持原严重度不降级。
    env_failure = (not verified) and _is_env_failure(payload, response)
    static_confirmed = env_failure and len(vulnerability.taint_path) >= 2
    if verified:
        detail = f"沙箱 {ctx.sandbox.backend_name} 返回预期特征，验证成功"
    elif static_confirmed:
        detail = (
            f"沙箱缺少运行依赖（{response[:80]}），无法动态实测；"
            f"静态污点链完整（{' → '.join(vulnerability.taint_path[:5])}），标记为静态确认，保持原严重度"
        )
    elif env_failure:
        detail = f"沙箱缺少运行依赖（{response[:80]}），无法动态实测，且静态证据不足，降为潜在隐患"
    else:
        detail = f"未命中预期特征（exit={result.exit_code}），降为潜在隐患"

    status = "Verified" if verified else ("StaticConfirmed" if static_confirmed else "Unverified")
    changes: dict[str, object] = {
        "verified": verified,
        "static_confirmed": static_confirmed,
        "poc_request": request,
        "poc_response": response,
        "poc_detail": detail,
        "evidence": vulnerability.evidence + [detail],
    }
    if not verified and not static_confirmed:
        changes["severity"] = _downgrade(vulnerability.severity)
    updated = STATE.update_vulnerability(ctx.task_id, vulnerability.id, **changes) or vulnerability
    emit(
        ctx,
        stage,
        "info" if verified else ("warning" if static_confirmed else "warning"),
        f"[{updated.id}] {status} · {updated.title} · {detail}",
        detail={
            "id": updated.id,
            "verified": verified,
            "static_confirmed": static_confirmed,
            "request": request,
            "response": response[:300],
        },
        event_type="verification",
    )
    return updated


def run(ctx: AgentContext, vulnerabilities: list[Vulnerability]) -> list[Vulnerability]:
    stage = "poc_verify"
    emit(ctx, stage, "info", f"开始在 {ctx.sandbox.backend_name} 中执行 {len(vulnerabilities)} 个无害探针")
    updated: list[Vulnerability] = []
    for vulnerability in vulnerabilities:
        if ctx.cancelled():
            break
        updated.append(verify_one(ctx, vulnerability))
    verified_count = sum(1 for item in updated if item.verified)
    static_count = sum(1 for item in updated if item.static_confirmed)
    unverified_count = len(updated) - verified_count - static_count
    emit(
        ctx,
        stage,
        "info",
        f"验证完成：{verified_count} 个 Verified（动态实测）、{static_count} 个静态确认（环境缺依赖，污点链完整）、"
        f"{unverified_count} 个未证实",
        detail={
            "verified": verified_count,
            "static_confirmed": static_count,
            "unverified": unverified_count,
            "total": len(updated),
        },
        event_type="verification_summary",
    )
    return updated
