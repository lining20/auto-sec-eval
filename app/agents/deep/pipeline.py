"""deepagents 多智能体流水线。

主 planner 协调五个阶段子 Agent；每个子 Agent 只拿到本阶段需要的工具，
从而把“模型判断”限制在证据之上，避免跨阶段越权修改数据。
"""

from __future__ import annotations

import json
import time
from typing import Any

from app.agents.base import AgentContext, check_cancel, emit, emit_stage
from app.agents.chain import build_paths
from app.agents.deep.roles import ROLES, load_prompt
from app.agents.deep.tools import build_tools, _public_finding
from app.core.models import Vulnerability
from app.core.state import STATE
from app.reporting.html import save_reports


def _build_model(ctx: AgentContext) -> Any:
    from langchain_openai import ChatOpenAI

    profile = ctx.llm
    if profile is None or not profile.api_key():
        raise RuntimeError("未配置当前用户的 DeepSeek API key")
    llm_config = ctx.config.get("llm", {})
    return ChatOpenAI(
        model=profile.model,
        api_key=profile.api_key(),
        base_url=profile.base_url,
        temperature=profile.temperature,
        max_tokens=profile.max_tokens,
        timeout=llm_config.get("timeout_seconds", 120),
        max_retries=llm_config.get("max_retries", 1),
    )


class BudgetExceeded(RuntimeError):
    """单次任务的模型预算耗尽；由 orchestrator 捕获后降级到确定性流水线。"""


class _Budget:
    """单次任务共享的模型调用计数器（主 Agent 与所有子 Agent 共用一份）。

    只做保守估算：token 按 chars/4 计，宁可低估也不误杀正常任务；
    真正的外层硬闸是 recursion_limit，这里是防止“步数没超但每步塞满上下文”烧钱。
    """

    def __init__(self, max_calls: int, max_tokens: int) -> None:
        self.max_calls = max_calls
        self.max_tokens = max_tokens
        self.calls = 0
        self.estimated_tokens = 0
        self._lock = __import__("threading").Lock()

    def consume(self, messages: list[Any]) -> None:
        chars = 0
        for message in messages:
            content = getattr(message, "content", "")
            if isinstance(content, str):
                chars += len(content)
            elif isinstance(content, list):
                for part in content:
                    if isinstance(part, dict):
                        chars += len(str(part.get("text", "")))
                    else:
                        chars += len(str(part))
        with self._lock:
            self.calls += 1
            self.estimated_tokens += chars // 4
            if self.calls > self.max_calls:
                raise BudgetExceeded(
                    f"模型调用次数 {self.calls} 超过上限 {self.max_calls}，终止并降级"
                )
            if self.estimated_tokens > self.max_tokens:
                raise BudgetExceeded(
                    f"估算 token {self.estimated_tokens} 超过上限 {self.max_tokens}，终止并降级"
                )


def _budget_middleware(budget: _Budget, ctx: AgentContext) -> Any:
    """在所有模型调用前扣减共享预算；抛出的异常会中断 agent 并触发降级。"""
    from langchain.agents.middleware import wrap_model_call

    @wrap_model_call
    def guard(request: Any, handler: Any) -> Any:
        if ctx.cancelled():
            raise InterruptedError("任务已被停止")
        budget.consume(list(request.messages))
        emit(
            ctx,
            "system",
            "info",
            f"模型预算看板：第 {budget.calls} 次调用，估算累计 {budget.estimated_tokens} token"
            f"（上限 {budget.max_calls} 次 / {budget.max_tokens} token）",
            detail={"calls": budget.calls, "tokens": budget.estimated_tokens},
        )
        return handler(request)

    return guard


def _guard_config(llm_config: dict[str, Any]) -> dict[str, int]:
    raw = llm_config.get("guard", {}) or {}
    try:
        return {
            "recursion_limit": max(8, int(raw.get("recursion_limit", 32))),
            "max_model_calls": max(1, int(raw.get("max_model_calls", 60))),
            "max_estimated_tokens": max(1000, int(raw.get("max_estimated_tokens", 1_000_000))),
        }
    except (TypeError, ValueError):
        return {"recursion_limit": 32, "max_model_calls": 60, "max_estimated_tokens": 1_000_000}


def _subagents(
    tools: dict[str, Any], model: Any, *, middlewares: list[Any] | None = None,
    recursion_limit: int = 32,
) -> list[Any]:
    """把五个子 Agent 各自编译为独立 runnable，供主 Agent 按 description 选人。

    返回 CompiledSubAgent（TypedDict）而非声明式 dict：
    description 是主 Agent 通过 task(subagent_type=...) 选人的唯一依据，
    工具按角色收窄，避免任一子 Agent 越权改写其他阶段产物。

    子 Agent 用裸 langchain create_agent 而非 create_deep_agent：
    deepagents 会强制注入 FilesystemMiddleware（ls/glob/grep/read_file/execute），
    子 Agent 拿到后会绕过专用工具去遍历虚拟文件系统、读不存在的文件并无限循环
    （真实事故：单任务 1167 次调用 / 5345 万 token）。裸 agent 无此中间件，
    从工具集里物理移除文件系统能力，不依赖提示词软约束。
    """
    from langchain.agents import create_agent
    from deepagents.middleware.subagents import CompiledSubAgent

    role_tools: dict[str, list[Any]] = {
        "recon": [tools["detect_stack"]],
        "code_audit": [
            tools["run_static_audit"],
            tools["list_findings"],
            tools["record_patch"],
        ],
        "poc": [
            tools["list_findings"],
            tools["run_deterministic_verification"],
            tools["run_sandbox_probe"],
            tools["record_verification"],
        ],
        "chain": [
            tools["run_deterministic_chain"],
            tools["list_attack_paths"],
            tools["record_attack_narrative"],
        ],
        "report": [tools["get_report_facts"], tools["record_executive_summary"]],
    }

    compiled: list[Any] = []
    for role, meta in ROLES.items():
        runnable = create_agent(
            name=meta["name"],
            model=model,
            tools=role_tools[role],
            system_prompt=load_prompt(role),
            middleware=tuple(middlewares or ()),
        ).with_config({"recursion_limit": recursion_limit})
        compiled.append(
            CompiledSubAgent(
                name=meta["name"],
                description=meta["description"],
                runnable=runnable,
            )
        )
    return compiled


def _disable_general_purpose_subagent(model: Any) -> None:
    """关闭 deepagents 自带 general-purpose 子 Agent，防止绕过五 Agent 分工。

    它会继承主 Agent 的工具且不区分角色，等于给模型开了“自己把活全干了”的后门。
    profile 是按 provider:model 全局注册的，这里只影响本流水线使用的模型。
    """
    try:
        from deepagents import (
            GeneralPurposeSubagentProfile,
            HarnessProfile,
            register_harness_profile,
        )

        params = dict(model._get_ls_params())  # type: ignore[attr-defined]
        register_harness_profile(
            f"{params['ls_provider']}:{params['ls_model_name']}",
            HarnessProfile(
                general_purpose_subagent=GeneralPurposeSubagentProfile(enabled=False)
            ),
        )
    except Exception:
        # deepagents 版本或模型实现差异时静默跳过：只降低分工严格度，不影响评估产出
        pass


def _backfill_deterministic_artifacts(ctx: AgentContext) -> None:
    """兜底：仅当主 Agent 遗漏关键产物时补跑，保证报告可靠，不覆盖模型已完成的结果。

    三态判定仍只来自真实探针响应；模型负责编排与文案，缺失的确定性步骤才由此补齐。
    """
    from app.agents.code_audit import run as deterministic_audit
    from app.agents.poc import run as deterministic_poc

    task = STATE.get_task(ctx.task_id)
    if task is None:
        return

    if not task.vulnerabilities:
        emit(ctx, "code_audit", "warning", "主 Agent 未落盘静态审计结果，编排层兜底补跑", event_type="error")
        deterministic_audit(ctx)
        task = STATE.get_task(ctx.task_id)
        if task is None:
            return

    if task.vulnerabilities and not any(v.poc_response for v in task.vulnerabilities):
        emit(
            ctx,
            "poc_verify",
            "warning",
            f"主 Agent 未执行沙箱验证，编排层兜底补跑（{ctx.sandbox.backend_name}），Verified 仅依据真实探针响应",
            event_type="verification_summary",
        )
        deterministic_poc(ctx, list(task.vulnerabilities))
        task = STATE.get_task(ctx.task_id)
        if task is None:
            return

    if task.vulnerabilities and not task.attack_paths:
        paths = build_paths(list(task.vulnerabilities))
        STATE.set_attack_paths(ctx.task_id, paths)
        emit(
            ctx,
            "exploit_chain",
            "warning",
            f"主 Agent 未组装攻击路径，编排层兜底补跑 {len(paths)} 条",
            event_type="attack_path",
        )


def _final_text(result: Any) -> str:
    messages = result.get("messages", []) if isinstance(result, dict) else []
    for message in reversed(messages):
        content = getattr(message, "content", "")
        if isinstance(content, str) and content.strip():
            return content.strip()
        if isinstance(content, list):
            parts = []
            for block in content:
                if isinstance(block, dict) and block.get("type") == "text":
                    parts.append(str(block.get("text", "")))
            if parts:
                return "".join(parts).strip()
    return ""


def run_pipeline(ctx: AgentContext) -> dict[str, Any]:
    """执行阶段化 deepagents 流水线，返回摘要信息。"""
    from deepagents import create_deep_agent

    check_cancel(ctx, "recon")
    model = _build_model(ctx)
    all_tools = build_tools(ctx)
    tools = {fn.__name__: fn for fn in all_tools}
    # 关闭 deepagents 自带 general-purpose 子 Agent，防止主 Agent 绕过五 Agent 分工。
    _disable_general_purpose_subagent(model)

    # 两道预算闸门：recursion_limit 限制图步数；共享 budget 在每次模型调用前扣减，
    # 防止“步数没超、但模型反复塞满上下文”烧钱。deepagents 默认 recursion_limit=9999，
    # 必须显式用 with_config 覆盖（invoke 的 config 会被子 Agent 的绑定配置抢先）。
    guard_cfg = _guard_config(ctx.config.get("llm", {}))
    budget = _Budget(guard_cfg["max_model_calls"], guard_cfg["max_estimated_tokens"])
    middleware = _budget_middleware(budget, ctx)

    # 主 Agent 只拿只读工具 + task 委派；三个确定性写工具已下放到对应子 Agent。
    # 这样主 Agent 无法自己把五步全干了，必须分配任务、汇总子 Agent 回传。
    agent = create_deep_agent(
        name="planner",
        model=model,
        tools=[
            tools["detect_stack"],
            tools["list_findings"],
            tools["list_attack_paths"],
            tools["get_report_facts"],
        ],
        subagents=_subagents(
            tools, model, middlewares=[middleware],
            recursion_limit=guard_cfg["recursion_limit"],
        ),
        system_prompt=load_prompt("planner"),
        middleware=[middleware],
    ).with_config({"recursion_limit": guard_cfg["recursion_limit"]})
    config = {"configurable": {"thread_id": f"task-{ctx.task_id}"}}
    instructions = (
        f"任务 {ctx.task_id}：对已上传源码执行完整安全评估。"
        "按你的分配策略，用 task 工具依次委派五个子 Agent，并汇总它们的回传结果。"
        "全部使用中文。"
    )

    # 主 Agent 通过 task 工具分配阶段任务；只有它省略/中断导致关键产物缺失时，
    # 编排层才兜底补跑，保证报告可靠（不覆盖模型已完成的结果）。
    result = agent.invoke(
        {"messages": [{"role": "user", "content": instructions}]},
        config=config,
    )
    final = _final_text(result)
    if final:
        STATE.update_task(ctx.task_id, llm_summary=final[:6000])

    _backfill_deterministic_artifacts(ctx)

    # 报告落盘
    task = STATE.get_task(ctx.task_id)
    project = STATE.get_project(ctx.project_id)
    if task is None or project is None:
        raise RuntimeError("报告生成时任务数据丢失")
    paths = save_reports(project, task)
    STATE.set_report_paths(ctx.task_id, paths)
    emit(
        ctx,
        "report_gen",
        "info",
        "deepagents 流水线完成，报告已生成" + ("（含模型执行摘要）" if final else ""),
        detail={"paths": paths, "model": getattr(ctx.llm, "model", "")},
        event_type="report",
    )
    return {
        "agent_mode": "deepagents",
        "model": ctx.llm.model if ctx.llm else "",
        "final_text": final[:1000],
        "report_paths": paths,
    }
