"""Markdown 报告生成。"""

from __future__ import annotations

import time
from typing import Any

from app.reporting.builder import build_context


def build_markdown(project: Any, task: Any) -> str:
    ctx = build_context(project, task)
    summary = ctx["summary"]
    tech = project.tech_stack
    stage_lines = []
    for stage in task.stages:
        duration = ""
        if stage.started_at and stage.finished_at:
            duration = f"{stage.finished_at - stage.started_at:.1f}s"
        stage_lines.append(
            f"- `{stage.name}`：{stage.status} {duration} {stage.message}".rstrip()
        )

    lines = [
        "# 自动化安全评估报告",
        "",
        "## 1. 项目概况与执行信息",
        "",
        f"- 项目名称：{project.name}",
        f"- 项目编号：{project.id}",
        f"- 源码类型：{project.source_type} / {project.source_ref}",
        f"- 技术栈：{tech.language} · {tech.framework}",
        f"- 依赖清单：{', '.join(tech.dependencies) if tech.dependencies else '无第三方依赖'}",
        f"- 扫描规模：{tech.total_files} 个文件 / {tech.total_loc} 行代码",
        f"- 评估时间：{time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(task.started_at or project.created_at))} ~ "
        f"{time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(task.finished_at or time.time()))}",
        f"- 沙箱后端：{task.sandbox_backend}",
        f"- 评估引擎：{getattr(task, 'agent_mode', 'deterministic')}",
        "",
        "### 多 Agent 执行摘要",
        "",
        *stage_lines,
        "",
    ]
    if getattr(task, "llm_summary", ""):
        lines.extend(["### 模型执行摘要", "", task.llm_summary, ""])
    lines.extend([
        "## 2. 安全评分与风险大盘",
        "",
        f"- 综合安全评分：**{summary['score']} / 100**",
        f"- 综合风险等级：**{summary['level']}**",
        f"- 漏洞总数：{summary['total']}，动态验证：{summary['verified_total']}，"
        f"静态确认：{summary.get('static_confirmed_total', 0)}",
        f"- 严重度分布：{summary['counts']}",
        f"- 漏洞类型分布：{summary['type_counts']}",
        "",
        "## 3. 漏洞清单",
        "",
    ])

    if not task.vulnerabilities:
        lines.append("未发现漏洞。")
    for index, vuln in enumerate(task.vulnerabilities, start=1):
        lines.extend(
            [
                f"### {index}. [{vuln.id}] {vuln.title}",
                "",
                f"- 严重等级：{vuln.severity.upper()} · CVSS {vuln.cvss}",
                f"- 验证状态：**{vuln.status_label}**",
                f"- 源码位置：`{vuln.file}:{vuln.line}`",
                f"- 污点路径：{' → '.join(vuln.taint_path)}",
                f"- 汇聚点：{vuln.sink}",
                f"- PoC 请求：{vuln.poc_request or '静态发现，未执行动态探针'}",
                f"- PoC 响应：{vuln.poc_response or '无'}",
                f"- 验证说明：{vuln.poc_detail or '未执行'}",
                "",
                "**修复补丁（Diff）**",
                "",
                "```diff",
                vuln.patch_diff or "# 暂无可用补丁模板，建议人工修复",
                "```",
                "",
            ]
        )

    lines.extend(["## 4. 多步攻击路径推演", ""])
    if not task.attack_paths:
        lines.append("没有足够证据组装攻击链。")
    for path in task.attack_paths:
        lines.extend(
            [
                f"### {path.name}",
                "",
                "阶段顺序："
                + " → ".join(node.label for node in path.nodes),
                "",
                f"潜在业务危害：{path.impact}",
                "",
                "| 节点 | 类型 | 关联漏洞 |",
                "| --- | --- | --- |",
            ]
        )
        for node in path.nodes:
            lines.append(
                f"| {node.label} | {node.kind} | {node.vulnerability_id or '-'} |"
            )
        lines.append("")

    lines.extend(["## 5. 安全整改建议", "", *ctx["actions"], ""])
    return "\n".join(lines)
