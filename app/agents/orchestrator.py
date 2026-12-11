"""多 Agent 编排引擎：顺序推进五个阶段，支持停止与阶段数据持久化。"""

from __future__ import annotations

import re
import threading
import time
import traceback
from dataclasses import dataclass
from typing import Any

from app.agents import chain, code_audit, deep, poc, recon
from app.agents.base import AgentContext, emit, emit_stage
from app.core.config import load_config
from app.core.event_bus import EVENT_BUS
from app.core.models import Vulnerability
from app.core.state import STATE
from app.ingress.archive import collect_source
from app.ingress.detector import detect
from app.reporting.html import save_reports
from app.sandbox_adapter.factory import create_sandbox, prepare_sandbox
from app.sandbox_adapter.protocol import SandboxExecutor


@dataclass
class RunningTask:
    cancel_event: threading.Event
    sandbox: SandboxExecutor
    thread: threading.Thread


RUNNING: dict[str, RunningTask] = {}
_LOCK = threading.RLock()

# 日志里可能出现形似 API key 的敏感串，写盘/推送前统一掩码。
_SECRET_RE = re.compile(r"sk-[A-Za-z0-9_\-]{6,}")


def _redact(text: str) -> str:
    return _SECRET_RE.sub(lambda m: m.group(0)[:3] + "***" + m.group(0)[-4:], text or "")


def log_task(
    task_id: str,
    stage: str,
    level: str,
    message: str,
    *,
    event_type: str = "log",
    detail: Any = None,
) -> None:
    """不依赖 AgentContext 的日志写入，供阶段创建前/异常路径使用。"""
    safe = _redact(str(message))
    STATE.append_log(task_id, stage, level, safe)
    EVENT_BUS.publish(
        event_type,
        task_id,
        {"stage": stage, "level": level, "message": safe, "detail": detail},
    )


def start_task(task_id: str, llm_profile: Any | None = None) -> bool:
    """在后台线程启动评估；同一任务不会重复启动。"""
    with _LOCK:
        task = STATE.get_task(task_id)
        if task is None or task.status in {"running", "completed"}:
            return False
        running = RUNNING.get(task_id)
        if running is not None and running.thread.is_alive():
            return False
        event = threading.Event()
        thread = threading.Thread(
            target=_execute,
            args=(task_id, event, llm_profile),
            name=f"assessment-{task_id}",
            daemon=True,
        )
        # sandbox 在 _execute 中创建后回填，这里先用一个空占位对象由后续替换
        placeholder = _LazySandboxHolder()
        RUNNING[task_id] = RunningTask(event, placeholder, thread)
        thread.start()
        return True


class _LazySandboxHolder(SandboxExecutor):
    """启动瞬间的占位沙箱；_execute 会替换 RUNNING 中的实例。"""

    backend_name = "pending"

    def prepare(self, source_files: dict[str, bytes]) -> None:
        return None

    def _run(self, argv, *, timeout, env):
        from app.sandbox_adapter.protocol import SandboxResult

        return SandboxResult(list(argv), None, "", "", 0, error="沙箱尚未初始化")

    @property
    def source_path(self) -> str:
        return ""

    def write_file(self, relative_path: str, content: bytes) -> str:
        raise FileNotFoundError("沙箱尚未初始化")

    def read_file(self, relative_path: str) -> bytes:
        raise FileNotFoundError("沙箱尚未初始化")

    def list_files(self) -> list[str]:
        return []

    def kill(self) -> None:
        return None

    def close(self) -> None:
        return None


def stop_task(task_id: str) -> bool:
    """立即终止沙箱中的执行进程，保留已产出的数据。"""
    with _LOCK:
        running = RUNNING.get(task_id)
        if running is None:
            return False
        running.cancel_event.set()
        running.sandbox.kill()
        emit_stage(_stop_context(task_id), "stop", "requested", "用户请求停止任务")
        return True


def _stop_context(task_id: str) -> AgentContext:
    task = STATE.get_task(task_id)
    sandbox = _LazySandboxHolder()
    running = RUNNING.get(task_id)
    if running is not None:
        sandbox = running.sandbox
    return AgentContext(
        task_id=task_id,
        project_id=task.project_id if task else "",
        files={},
        config=load_config(),
        sandbox=sandbox,
        cancel_event=threading.Event(),
    )


def _execute(task_id: str, cancel_event: threading.Event, llm_profile: Any | None = None) -> None:
    task = STATE.get_task(task_id)
    if task is None:
        return
    project = STATE.get_project(task.project_id)
    if project is None:
        return
    config = load_config()
    session_id = f"task-{task_id}"
    sandbox: SandboxExecutor | None = None
    ctx: AgentContext | None = None
    stage_names = [stage.name for stage in task.stages]
    completed_count = 0
    mode = str(config.get("llm", {}).get("mode", "deepagents"))
    use_deep = mode == "deepagents" and llm_profile is not None and bool(llm_profile.api_key()) and deep.available()

    try:
        STATE.update_task(
            task_id,
            status="running",
            started_at=time.time(),
        )
        STATE.update_project(task.project_id, status="running")
        EVENT_BUS.publish("task", task_id, {"status": "running"})
        log_task(
            task_id,
            "recon",
            "info",
            f"任务启动：源码类型={project.source_type}，模式={'deepagents' if use_deep else 'deterministic'}",
        )

        log_task(task_id, "recon", "info", "正在接入源码…")
        files, warnings = collect_source(
            project.source_type, project.source_ref, project.target_key
        )
        log_task(task_id, "recon", "info", f"源码接入完成：共 {len(files)} 个文件")
        tech = detect(files)
        tech.warnings.extend(warnings)
        log_task(
            task_id,
            "recon",
            "info",
            f"技术栈识别：{tech.language} / {tech.framework}",
        )

        log_task(task_id, "recon", "info", "正在初始化沙箱…")
        executor = create_sandbox(session_id, config)
        sandbox, fallback_message = prepare_sandbox(executor, files, session_id, config)
        with _LOCK:
            if task_id in RUNNING:
                RUNNING[task_id].sandbox = sandbox
        STATE.update_task(task_id, sandbox_backend=sandbox.backend_name)
        ctx = AgentContext(
            task_id=task_id,
            project_id=task.project_id,
            files=files,
            config=config,
            sandbox=sandbox,
            cancel_event=cancel_event,
            tech_stack=tech,
            llm=llm_profile if use_deep else None,
            agent_mode="deepagents" if use_deep else "deterministic",
        )
        STATE.update_task(task_id, agent_mode=ctx.agent_mode)
        # 技术栈/规模在识别阶段就得到，但 deepagents 模式不经过 recon.run()，
        # 不会写回项目；报告从 project.tech_stack 取数，故在此统一写回，
        # 保证两种引擎生成的报告都能显示真实的技术栈、文件数与代码行数。
        STATE.update_project(task.project_id, tech_stack=tech)
        if fallback_message:
            emit(ctx, "recon", "warning", fallback_message, event_type="sandbox")

        if use_deep:
            for name in ["recon", "code_audit", "poc_verify", "exploit_chain", "report_gen"]:
                STATE.update_stage(task_id, name, status="running")
                emit_stage(ctx, name, "running")
            try:
                deep.run(ctx)
                for name in ["recon", "code_audit", "poc_verify", "exploit_chain", "report_gen"]:
                    STATE.update_stage(task_id, name, status="completed")
                    emit_stage(ctx, name, "completed")
                completed_count = len(stage_names)
            except InterruptedError:
                for name in ["recon", "code_audit", "poc_verify", "exploit_chain", "report_gen"]:
                    STATE.update_stage(task_id, name, status="stopped")
                    emit_stage(ctx, name, "stopped")
            except Exception as exc:  # noqa: BLE001
                # 模型不可用（key 无效 / 网络失败 / 401 等）时自动降级到确定性流水线，
                # 保证仍能产出可验证的报告；失败原因写入日志，不静默吞掉。
                reason = _redact(f"{type(exc).__name__}: {exc}")
                emit(
                    ctx,
                    "system",
                    "warning",
                    f"deepagents 执行失败，自动降级为确定性模式：{reason}",
                    event_type="error",
                )
                ctx.agent_mode = "deterministic"
                STATE.update_task(task_id, agent_mode="deterministic")
                # deepagents 可能已写入部分阶段产物，重置阶段状态后重跑，避免脏数据。
                completed_count = _run_deterministic(
                    ctx, task_id, project, stage_names, cancel_event, reset_stages=True
                )
        else:
            completed_count = _run_deterministic(
                ctx, task_id, project, stage_names, cancel_event
            )

        final_task = STATE.get_task(task_id)
        if cancel_event.is_set():
            final_status = "stopped"
        elif completed_count == len(stage_names):
            final_status = "completed"
        else:
            final_status = "failed"
        STATE.update_task(task_id, status=final_status, finished_at=time.time())
        STATE.update_project(task.project_id, status=final_status)
        EVENT_BUS.publish("task", task_id, {"status": final_status})

        # deepagents 流水线在任务仍为 running 时生成报告，导致报告里状态停留 running。
        # 此处终态已确定、技术栈也已写回，重新生成一次覆盖早期版本，保证报告数据准确。
        final_task = STATE.get_task(task_id)
        final_project = STATE.get_project(task.project_id)
        if (
            final_task is not None
            and final_project is not None
            and getattr(final_task, "report_paths", None)
        ):
            final_paths = save_reports(final_project, final_task)
            STATE.set_report_paths(task_id, final_paths)

        if final_status == "failed":
            failed_stages = [
                s.name for s in (STATE.get_task(task_id).stages if STATE.get_task(task_id) else [])
                if s.status == "failed"
            ]
            log_task(
                task_id,
                "system",
                "error",
                f"评估未完成，共完成 {completed_count}/{len(stage_names)} 个阶段"
                + (f"，失败阶段：{', '.join(failed_stages)}" if failed_stages else ""),
                event_type="error",
            )
        if ctx is not None:
            emit(
                ctx,
                "summary",
                "info",
                f"评估任务结束：{final_status}",
                event_type="task",
            )
    except Exception as exc:  # noqa: BLE001
        reason = _redact(f"{type(exc).__name__}: {exc}")
        trace = _redact(traceback.format_exc(limit=8))
        # 早期异常（如源码接入失败）发生在 ctx 创建前，这里用 task_id 直接落日志，
        # 保证失败原因在持久化日志和 SSE 事件流里都可见。
        log_task(task_id, "system", "error", f"评估执行失败：{reason}", event_type="error")
        log_task(task_id, "system", "error", trace, event_type="error")
        STATE.update_task(task_id, status="failed", finished_at=time.time())
        STATE.update_project(task.project_id, status="failed", failure_reason=reason)
        EVENT_BUS.publish(
            "task", task_id, {"status": "failed", "failure_reason": reason}
        )
    finally:
        if sandbox is not None:
            sandbox.close()
        with _LOCK:
            RUNNING.pop(task_id, None)


def _run_deterministic(
    ctx: AgentContext,
    task_id: str,
    project: Any,
    stage_names: list[str],
    cancel_event: threading.Event,
    *,
    reset_stages: bool = False,
) -> int:
    """按确定性规则顺序执行各阶段，返回完成数。供正常路径与 deepagents 降级共用。"""
    completed = 0
    for stage in stage_names:
        if cancel_event.is_set():
            break
        current = STATE.get_task(task_id)
        if reset_stages and current is not None:
            STATE.update_stage(task_id, stage, status="pending", message="")
        STATE.update_stage(task_id, stage, status="running")
        emit_stage(ctx, stage, "running")
        try:
            if stage == "recon":
                recon.run(ctx)
            elif stage == "code_audit":
                code_audit.run(ctx)
            elif stage == "poc_verify":
                current = STATE.get_task(task_id)
                poc.run(ctx, list(current.vulnerabilities if current else []))
            elif stage == "exploit_chain":
                current = STATE.get_task(task_id)
                chain.run(ctx, list(current.vulnerabilities if current else []))
            elif stage == "report_gen":
                fresh_task = STATE.get_task(task_id)
                fresh_project = STATE.get_project(project.id)
                if fresh_task is None or fresh_project is None:
                    raise RuntimeError("报告生成时任务数据丢失")
                paths = save_reports(fresh_project, fresh_task)
                STATE.set_report_paths(task_id, paths)
                emit(
                    ctx,
                    stage,
                    "info",
                    "评估报告已生成（Markdown / HTML / PDF 打印版）",
                    detail=paths,
                    event_type="report",
                )
            STATE.update_stage(task_id, stage, status="completed")
            emit_stage(ctx, stage, "completed")
            completed += 1
            if stage != stage_names[-1] and not cancel_event.is_set():
                time.sleep(0.12)
        except InterruptedError:
            STATE.update_stage(task_id, stage, status="stopped")
            emit_stage(ctx, stage, "stopped")
            break
        except Exception as exc:  # noqa: BLE001
            STATE.update_stage(task_id, stage, status="failed", message=str(exc))
            emit_stage(ctx, stage, "failed", str(exc))
            emit(ctx, stage, "error", f"{type(exc).__name__}: {exc}", event_type="error")
            emit(ctx, stage, "error", traceback.format_exc(limit=3))
            raise
    return completed


def task_status(task_id: str) -> dict[str, Any]:
    with _LOCK:
        running = RUNNING.get(task_id)
        return {
            "running": bool(running and running.thread.is_alive()),
            "stop_requested": bool(running and running.cancel_event.is_set()),
        }
