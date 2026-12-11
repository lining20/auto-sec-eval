"""deepagents 工具集。

所有会改变状态的动作都先落盘为确定性证据，模型只在证据之上做判断与文案。
工具持有 AgentContext 闭包，天然带上 user_id / task_id 租户边界。
"""

from __future__ import annotations

import difflib
import json
from typing import Any, Callable

from app.agents.base import AgentContext, check_cancel, emit
from app.agents.poc import probe_raw
from app.analysis.patch import FIX_TEMPLATES
from app.analysis.taint import analyze
from app.core.models import Vulnerability
from app.core.state import STATE
from app.ingress.detector import detect


def _public_finding(finding: Any) -> dict[str, Any]:
    if isinstance(finding, dict):
        data = dict(finding)
    else:
        data = {
            "id": getattr(finding, "id", ""),
            "title": getattr(finding, "title", ""),
            "category": getattr(finding, "category", ""),
            "severity": getattr(finding, "severity", ""),
            "file": getattr(finding, "file", ""),
            "line": getattr(finding, "line", 0),
            "source": getattr(finding, "source", ""),
            "taint_path": getattr(finding, "taint_path", []),
            "sink": getattr(finding, "sink", ""),
            "function": getattr(finding, "function", ""),
            "verified": getattr(finding, "verified", False),
            "static_confirmed": getattr(finding, "static_confirmed", False),
            "status": getattr(finding, "status", "Unverified"),
        }
    return data


def _diff_for(finding: Any, fixed_lines: list[str], files: dict[str, bytes]) -> str:
    raw = files.get(finding.file, b"")
    original = raw.decode("utf-8", errors="replace").splitlines()
    if not original:
        return ""
    index = max(0, min(int(finding.line) - 1, len(original) - 1))
    updated = list(original)
    indent = original[index][: len(original[index]) - len(original[index].lstrip())]
    updated[index] = indent + "; ".join(part.strip() for part in fixed_lines if part.strip())
    return "\n".join(
        difflib.unified_diff(
            original,
            updated,
            fromfile=f"a/{finding.file}",
            tofile=f"b/{finding.file}",
            lineterm="",
            n=2,
        )
    ) + "\n"


def build_tools(ctx: AgentContext) -> list[Callable[..., Any]]:
    """创建绑定当前任务的全部工具。"""

    def detect_stack() -> str:
        """读取已上传源码的文件特征，返回技术栈、依赖、文件数与代码行数。"""
        check_cancel(ctx, "recon")
        info = ctx.tech_stack or detect(ctx.files)
        payload = {
            "language": info.language,
            "framework": info.framework,
            "dependencies": info.dependencies,
            "total_files": info.total_files,
            "total_loc": info.total_loc,
            "warnings": info.warnings,
            "sandbox_backend": ctx.sandbox.backend_name,
        }
        emit(ctx, "recon", "info", "deepagents 工具 detect_stack 完成", detail=payload, event_type="recon")
        return json.dumps(payload, ensure_ascii=False)

    def run_taint_scan() -> str:
        """执行确定性 AST 污点分析，返回 Source→Sink 候选漏洞及精确行号。"""
        check_cancel(ctx, "code_audit")
        findings = analyze(ctx.files, prefix=ctx.project_id[:4].upper())
        payload = [_public_finding(item) for item in findings]
        emit(
            ctx,
            "code_audit",
            "info",
            f"deepagents 工具 run_taint_scan 完成，候选 {len(payload)} 个",
            detail={"count": len(payload)},
            event_type="finding_summary",
        )
        return json.dumps(payload, ensure_ascii=False)

    def run_static_audit() -> str:
        """执行并落盘完整静态审计（污点分析+补丁草案），返回写入的漏洞列表；复核与验证前必须调用。"""
        from app.agents.code_audit import run as deterministic_audit

        check_cancel(ctx, "code_audit")
        findings = deterministic_audit(ctx)
        payload = [_public_finding(item) for item in findings]
        emit(
            ctx,
            "code_audit",
            "info",
            f"deepagents 编排工具 run_static_audit 完成，落盘 {len(payload)} 个候选漏洞",
            detail={"count": len(payload)},
            event_type="finding_summary",
        )
        return json.dumps(payload, ensure_ascii=False)

    def run_deterministic_verification() -> str:
        """在沙箱对全部漏洞执行无害探针，落盘 Verified/StaticConfirmed/Unverified 三态；判定前必须调用。"""
        from app.agents.poc import run as deterministic_poc

        check_cancel(ctx, "poc_verify")
        task = STATE.get_task(ctx.task_id)
        if task is None or not task.vulnerabilities:
            emit(ctx, "poc_verify", "warning", "无已落盘漏洞，先调用 run_static_audit", event_type="verification_summary")
            return json.dumps({"verified": 0, "static_confirmed": 0, "unverified": 0, "total": 0}, ensure_ascii=False)
        emit(
            ctx,
            "poc_verify",
            "info",
            f"deepagents 编排工具 run_deterministic_verification 接管（{ctx.sandbox.backend_name}），Verified 仅依据真实探针响应",
            event_type="verification_summary",
        )
        updated = deterministic_poc(ctx, list(task.vulnerabilities))
        payload = {
            "verified": sum(1 for item in updated if item.verified),
            "static_confirmed": sum(1 for item in updated if item.static_confirmed),
            "unverified": sum(1 for item in updated if not item.verified and not item.static_confirmed),
            "total": len(updated),
        }
        return json.dumps(payload, ensure_ascii=False)

    def run_deterministic_chain() -> str:
        """基于已验证漏洞确定性组装攻击路径 DAG 并落盘；补充利用说明前必须调用。"""
        from app.agents.chain import run as deterministic_chain_run

        check_cancel(ctx, "exploit_chain")
        task = STATE.get_task(ctx.task_id)
        findings = list(task.vulnerabilities) if task else []
        paths = deterministic_chain_run(ctx, findings)
        payload = [{"id": path.id, "name": path.name, "nodes": len(path.nodes)} for path in paths]
        emit(
            ctx,
            "exploit_chain",
            "info",
            f"deepagents 编排工具 run_deterministic_chain 完成，生成 {len(payload)} 条攻击路径",
            detail={"count": len(payload)},
            event_type="attack_path",
        )
        return json.dumps(payload, ensure_ascii=False)

    def list_findings() -> str:
        """列出当前任务已写入的漏洞，包含验证状态与证据。"""
        check_cancel(ctx, "code_audit")
        task = STATE.get_task(ctx.task_id)
        findings = [_public_finding(v) for v in (task.vulnerabilities if task else [])]
        for finding in findings:
            finding["verified"] = getattr(finding, "verified", False)
        return json.dumps(findings, ensure_ascii=False)

    def run_sandbox_probe(vulnerability_id: str) -> str:
        """在隔离沙箱执行无害探针，返回原始请求、响应和退出码；判定前必须调用。"""
        check_cancel(ctx, "poc_verify")
        finding = STATE.get_vulnerability(ctx.task_id, vulnerability_id)
        if finding is None:
            raise ValueError(f"漏洞不存在: {vulnerability_id}")
        payload = probe_raw(ctx, finding)
        emit(
            ctx,
            "poc_verify",
            "info",
            f"探针执行完成 [{vulnerability_id}]，等待模型判定",
            detail=payload,
            event_type="verification",
        )
        return json.dumps(payload, ensure_ascii=False)

    def record_verification(
        vulnerability_id: str, verified: bool, rationale: str, severity: str = ""
    ) -> str:
        """基于探针原始响应记录模型判定；verified 必须为 true/false，理由必填。"""
        check_cancel(ctx, "poc_verify")
        finding = STATE.get_vulnerability(ctx.task_id, vulnerability_id)
        if finding is None:
            raise ValueError(f"漏洞不存在: {vulnerability_id}")
        if not finding.poc_response:
            raise ValueError("尚未执行探针，不能判定 Verified")
        if not rationale.strip():
            raise ValueError("必须给出判定理由")
        valid_severity = severity if severity in {"critical", "high", "medium", "low"} else finding.severity
        changes: dict[str, Any] = {
            "verified": bool(verified),
            "poc_detail": f"deepagents 模型判定：{rationale.strip()}",
            "severity": valid_severity,
            "evidence": finding.evidence + [f"模型判定：{rationale.strip()}"],
        }
        updated = STATE.update_vulnerability(ctx.task_id, vulnerability_id, **changes)
        emit(
            ctx,
            "poc_verify",
            "info" if verified else "warning",
            f"[{vulnerability_id}] 模型判定 {'Verified' if verified else 'Unverified'}：{rationale.strip()}",
            detail={"id": vulnerability_id, "verified": bool(verified)},
            event_type="verification",
        )
        return json.dumps(_public_finding(updated or finding), ensure_ascii=False)

    def record_patch(vulnerability_id: str, fixed_code: str) -> str:
        """根据模型给出的修复代码生成 unified diff；fixed_code 为修复后的单行实现。"""
        check_cancel(ctx, "code_audit")
        finding = STATE.get_vulnerability(ctx.task_id, vulnerability_id)
        if finding is None:
            raise ValueError(f"漏洞不存在: {vulnerability_id}")
        parts = [part.strip() for part in fixed_code.splitlines() if part.strip()]
        if not parts:
            parts = [FIX_TEMPLATES.get(finding.category, "# 请人工补充修复实现")]
        diff = _diff_for(finding, parts, ctx.files)
        STATE.update_vulnerability(ctx.task_id, vulnerability_id, patch_diff=diff)
        return diff

    def list_attack_paths() -> str:
        """列出当前攻击路径 DAG 的节点与边。"""
        check_cancel(ctx, "exploit_chain")
        task = STATE.get_task(ctx.task_id)
        return json.dumps([p for p in (task.attack_paths if task else [])], ensure_ascii=False, default=lambda o: o.__dict__)

    def record_attack_narrative(path_id: str, narrative: str) -> str:
        """为指定攻击路径补充模型生成的利用过程说明。"""
        check_cancel(ctx, "exploit_chain")
        task = STATE.get_task(ctx.task_id)
        if task is None:
            raise RuntimeError("任务不存在")
        for path in task.attack_paths:
            if path.id == path_id:
                path.impact = narrative.strip() or path.impact
                STATE.set_attack_paths(ctx.task_id, task.attack_paths)
                return path.impact
        raise ValueError(f"攻击路径不存在: {path_id}")

    def record_executive_summary(summary: str) -> str:
        """写入报告的执行摘要，内容应基于已验证漏洞与风险评分。"""
        check_cancel(ctx, "report_gen")
        STATE.update_task(ctx.task_id, llm_summary=summary.strip())
        emit(ctx, "report_gen", "info", "模型生成执行摘要已写入报告", event_type="report")
        return summary.strip()

    def get_report_facts() -> str:
        """返回报告所需的确定性事实：漏洞、攻击链、风险评分。"""
        from app.reporting.builder import build_context

        check_cancel(ctx, "report_gen")
        task = STATE.get_task(ctx.task_id)
        project = STATE.get_project(ctx.project_id)
        if task is None or project is None:
            raise RuntimeError("任务或项目不存在")
        context = build_context(project, task)
        return json.dumps(context["summary"], ensure_ascii=False)

    return [
        detect_stack,
        run_taint_scan,
        run_static_audit,
        list_findings,
        run_deterministic_verification,
        run_sandbox_probe,
        record_verification,
        record_patch,
        run_deterministic_chain,
        list_attack_paths,
        record_attack_narrative,
        record_executive_summary,
        get_report_facts,
    ]
