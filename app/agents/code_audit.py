"""静态代码审计 Agent：污点追踪、疑似漏洞提取与补丁草案。"""

from __future__ import annotations

from app.agents.base import AgentContext, emit
from app.analysis.patch import generate_patch
from app.analysis.taint import analyze
from app.core.models import Vulnerability
from app.core.state import STATE


def run(ctx: AgentContext) -> list[Vulnerability]:
    stage = "code_audit"
    prefix = ctx.project_id[:4].upper()
    findings = analyze(ctx.files, prefix=prefix)
    emit(
        ctx,
        stage,
        "info",
        f"污点分析完成，发现 {len(findings)} 个疑似风险点，等待动态验证",
        detail={"count": len(findings)},
        event_type="finding_summary",
    )

    vulnerabilities: list[Vulnerability] = []
    for index, finding in enumerate(findings, start=1):
        patch_diff = generate_patch(finding, ctx.files)
        vulnerability = Vulnerability(
            id=finding.id,
            project_id=ctx.project_id,
            title=finding.title,
            category=finding.category,
            severity=finding.severity,
            cvss=finding.cvss,
            verified=False,
            file=finding.file,
            line=finding.line,
            source=finding.source,
            taint_path=finding.taint_path,
            sink=finding.sink,
            function=finding.function,
            patch_path=finding.file,
            patch_diff=patch_diff,
            evidence=finding.evidence,
        )
        vulnerabilities.append(vulnerability)
        emit(
            ctx,
            stage,
            "info",
            f"[{vulnerability.id}] {vulnerability.title} · {vulnerability.file}:{vulnerability.line} · Unverified",
            detail={
                "id": vulnerability.id,
                "category": vulnerability.category,
                "severity": vulnerability.severity,
                "file": vulnerability.file,
                "line": vulnerability.line,
            },
            event_type="vulnerability",
        )

    STATE.set_vulnerabilities(ctx.task_id, vulnerabilities)
    return vulnerabilities
