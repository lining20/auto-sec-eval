"""Agent 共享上下文与事件辅助。"""

from __future__ import annotations

import threading
from dataclasses import dataclass
from typing import Any, Callable

from app.core.event_bus import EVENT_BUS
from app.core.state import STATE
from app.sandbox_adapter.protocol import SandboxExecutor


@dataclass
class AgentContext:
    task_id: str
    project_id: str
    files: dict[str, bytes]
    config: dict[str, Any]
    sandbox: SandboxExecutor
    cancel_event: threading.Event
    tech_stack: Any | None = None
    llm: Any | None = None
    agent_mode: str = "deterministic"

    def cancelled(self) -> bool:
        return self.cancel_event.is_set()


def emit(
    ctx: AgentContext,
    stage: str,
    level: str,
    message: str,
    *,
    detail: Any = None,
    event_type: str = "log",
) -> None:
    """同时写入持久化日志和实时事件流。"""
    STATE.append_log(ctx.task_id, stage, level, message)
    EVENT_BUS.publish(
        event_type,
        ctx.task_id,
        {"stage": stage, "level": level, "message": message, "detail": detail},
    )


def emit_stage(ctx: AgentContext, stage: str, status: str, message: str = "") -> None:
    EVENT_BUS.publish(
        "stage",
        ctx.task_id,
        {"stage": stage, "status": status, "message": message},
    )


def check_cancel(ctx: AgentContext, stage: str) -> None:
    """在阶段边界检查取消请求。"""
    if ctx.cancelled():
        emit(ctx, stage, "warning", "收到停止请求，终止当前阶段")
        raise InterruptedError("任务已被停止")
