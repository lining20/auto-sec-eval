"""逐 Agent 测试共用的隔离状态、假沙箱与最小夹具。"""

from __future__ import annotations

import threading
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator
from unittest.mock import patch

from app.agents.base import AgentContext
from app.core.event_bus import EVENT_BUS
from app.core.models import SourceInfo
from app.core.state import STATE
from app.sandbox_adapter.protocol import SandboxExecutor, SandboxResult


class FakeSandbox(SandboxExecutor):
    """不启动真实容器的沙箱替身，记录调用参数并返回可配置结果。"""

    backend_name = "fake-sandbox"

    def __init__(
        self,
        result: SandboxResult | None = None,
        results: list[SandboxResult] | None = None,
    ) -> None:
        self.result = result or SandboxResult(
            argv=[], exit_code=0, stdout="", stderr="", duration_ms=0
        )
        self.results = list(results or [])
        self.files: dict[str, bytes] = {}
        self.calls: list[dict[str, Any]] = []

    @property
    def source_path(self) -> str:
        return "/fake/source"

    def prepare(self, source_files: dict[str, bytes]) -> None:
        self.files.update(source_files)

    def _run(
        self,
        argv: Any,
        *,
        timeout: int,
        env: dict[str, str] | None,
    ) -> SandboxResult:
        self.calls.append({"argv": list(argv), "timeout": timeout, "env": env})
        if self.results:
            return self.results.pop(0)
        return self.result

    def write_file(self, relative_path: str, content: bytes) -> Path:
        self.files[relative_path] = content
        return Path(relative_path)

    def read_file(self, relative_path: str) -> bytes:
        return self.files[relative_path]

    def list_files(self) -> list[str]:
        return sorted(self.files)

    def kill(self) -> None:
        return None

    def close(self) -> None:
        return None


@contextmanager
def isolated_state() -> Iterator[None]:
    """隔离全局 STATE：禁用落盘，退出后恢复项目与任务字典。"""
    with STATE._lock:
        projects = dict(STATE._projects)
        tasks = dict(STATE._tasks)
        role = STATE._role
    with patch.object(STATE, "_persist", lambda: None):
        try:
            yield
        finally:
            with STATE._lock:
                STATE._projects.clear()
                STATE._projects.update(projects)
                STATE._tasks.clear()
                STATE._tasks.update(tasks)
                STATE._role = role


def sample_files() -> dict[str, bytes]:
    """最小 Python/Flask 源码树，供侦察与审计测试共用。"""
    return {
        "app.py": b"from flask import Flask\napp = Flask(__name__)\n",
        "requirements.txt": b"flask==3.0.0\n",
        "README.md": b"# demo\n",
    }


def sample_tech(warnings: list[str] | None = None) -> SourceInfo:
    """固定的技术栈识别结果，避免把 detector 的行为混入 Agent 测试。"""
    return SourceInfo(
        kind="source-tree",
        language="Python",
        framework="Flask",
        dependencies=["flask==3.0.0"],
        total_files=3,
        total_loc=4,
        warnings=list(warnings or []),
    )


def make_context(
    *,
    files: dict[str, bytes] | None = None,
    tech: SourceInfo | None = None,
    config: dict[str, Any] | None = None,
    sandbox: SandboxExecutor | None = None,
) -> tuple[AgentContext, Any, Any]:
    """创建已写入 STATE 的最小 AgentContext，并连带返回 project/task 供断言。"""
    project, task = STATE.create_project(
        "逐 Agent 测试",
        "builtin",
        "unit_test",
        "unit_test",
    )
    ctx = AgentContext(
        task_id=task.id,
        project_id=project.id,
        files=sample_files() if files is None else files,
        config={} if config is None else config,
        sandbox=sandbox or FakeSandbox(),
        cancel_event=threading.Event(),
        tech_stack=tech,
    )
    return ctx, project, task


def event_types(task_id: str) -> list[str]:
    """读取当前任务在事件总线中的事件类型。"""
    return [event["type"] for event in EVENT_BUS.since(task_id)]
