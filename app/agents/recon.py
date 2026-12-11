"""环境侦察 Agent：技术栈、依赖、代码规模与沙箱后端。"""

from __future__ import annotations

from app.agents.base import AgentContext, emit
from app.core.state import STATE


def run(ctx: AgentContext) -> None:
    stage = "recon"
    info = ctx.tech_stack
    if info is None:
        emit(ctx, stage, "error", "缺少技术栈识别结果")
        raise RuntimeError("技术栈识别结果缺失")
    STATE.update_project(
        ctx.project_id,
        tech_stack=info,
    )
    emit(
        ctx,
        stage,
        "info",
        f"识别到 {info.language} / {info.framework}，共 {info.total_files} 个文件、{info.total_loc} 行代码",
        detail={
            "language": info.language,
            "framework": info.framework,
            "dependencies": info.dependencies,
        },
        event_type="recon",
    )
    for warning in info.warnings:
        emit(ctx, stage, "warning", warning)
    emit(
        ctx,
        stage,
        "info",
        f"沙箱后端：{ctx.sandbox.backend_name}",
        event_type="sandbox",
    )
