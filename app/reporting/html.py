"""HTML 报告与打印版 PDF 生成。

PDF 不引入系统级依赖：导出按钮打开带打印样式的 HTML，浏览器“另存为 PDF”
即可获得完整中文报告，避免标准字体无法嵌入中文的问题。
"""

from __future__ import annotations

import html
import time
from pathlib import Path
from typing import Any

from app.core.config import DATA_DIR
from app.reporting.builder import build_context
from app.reporting.markdown import build_markdown

PRINT_CSS = """
body { font-family: 'Microsoft YaHei', 'PingFang SC', sans-serif; color: #1f2937; line-height: 1.7; margin: 32px; }
h1 { font-size: 24px; border-bottom: 2px solid #2563eb; padding-bottom: 10px; }
h2 { font-size: 18px; margin-top: 28px; border-left: 4px solid #2563eb; padding-left: 10px; }
h3 { font-size: 15px; margin-top: 20px; }
table { border-collapse: collapse; width: 100%; margin: 12px 0; }
th, td { border: 1px solid #d1d5db; padding: 6px 10px; text-align: left; font-size: 13px; }
th { background: #f3f4f6; }
pre { background: #0f172a; color: #e2e8f0; padding: 12px; border-radius: 6px; white-space: pre-wrap; font-size: 12px; }
.meta { color: #6b7280; font-size: 13px; }
@page { size: A4; margin: 16mm; }
@media print { body { margin: 0; } .no-print { display: none; } }
"""


def _escape(value: Any) -> str:
    return html.escape(str(value), quote=True)


def build_html(project: Any, task: Any, *, for_print: bool = False) -> str:
    ctx = build_context(project, task)
    summary = ctx["summary"]
    tech = project.tech_stack
    parts = [
        "<!DOCTYPE html><html lang='zh-CN'><head><meta charset='utf-8'>",
        "<title>安全评估报告</title>",
        f"<style>{PRINT_CSS}</style></head><body>",
        "<h1>自动化安全评估报告</h1>",
        "<p class='meta'>生成时间："
        + time.strftime("%Y-%m-%d %H:%M:%S", time.localtime())
        + "</p>",
        "<h2>1. 项目概况与执行信息</h2>",
        f"<p>项目名称：{_escape(project.name)}　项目编号：{_escape(project.id)}</p>",
        f"<p>技术栈：{_escape(tech.language)} · {_escape(tech.framework)}；"
        f"规模：{tech.total_files} 个文件 / {tech.total_loc} 行代码</p>",
        f"<p>沙箱后端：{_escape(task.sandbox_backend)}；评估状态：{_escape(task.status)}</p>",
        f"<p>评估引擎：{_escape(getattr(task, 'agent_mode', 'deterministic'))}</p>",
        "<h2>2. 安全评分与风险大盘</h2>",
        f"<p>综合安全评分：<strong>{summary['score']}/100</strong>；"
        f"风险等级：<strong>{summary['level']}</strong>；"
        f"动态验证：{summary['verified_total']} · 静态确认：{summary.get('static_confirmed_total', 0)} · "
        f"漏洞总数：{summary['total']}</p>",
        "<table><tr><th>严重度</th><th>数量</th><th>已验证</th></tr>",
    ]
    for severity in ("critical", "high", "medium", "low"):
        parts.append(
            f"<tr><td>{severity}</td><td>{summary['counts'].get(severity, 0)}</td>"
            f"<td>{summary['verified_counts'].get(severity, 0)}</td></tr>"
        )
    parts.append("</table>")
    llm_summary = getattr(task, "llm_summary", "")
    if llm_summary:
        parts.append("<h3>模型执行摘要</h3>")
        parts.append("<p>" + _escape(llm_summary).replace("\n", "<br>") + "</p>")
    parts.append("<h2>3. 漏洞清单</h2>")
    for vuln in task.vulnerabilities:
        parts.extend(
            [
                f"<h3>[{_escape(vuln.id)}] {_escape(vuln.title)}</h3>",
                f"<p>{_escape(vuln.severity.upper())} · CVSS {vuln.cvss} · "
                f"{_escape(vuln.status_label)} · "
                f"{_escape(vuln.file)}:{vuln.line}</p>",
                f"<p>污点路径：{_escape(' → '.join(vuln.taint_path))}</p>",
                f"<p>PoC 请求：{_escape(vuln.poc_request or '未执行')}</p>",
                f"<p>PoC 响应：{_escape(vuln.poc_response or '无')}</p>",
                "<pre>" + _escape(vuln.patch_diff or "# 暂无补丁模板") + "</pre>",
            ]
        )
    parts.append("<h2>4. 多步攻击路径推演</h2>")
    for path in task.attack_paths:
        parts.append(f"<h3>{_escape(path.name)}</h3>")
        parts.append(
            "<p>" + _escape(" → ".join(node.label for node in path.nodes)) + "</p>"
        )
        parts.append(f"<p>潜在危害：{_escape(path.impact)}</p>")
    parts.append("<h2>5. 安全整改建议</h2><ol>")
    for action in ctx["actions"]:
        parts.append(f"<li>{_escape(action)}</li>")
    parts.append("</ol>")
    if for_print:
        parts.append(
            "<div class='no-print'><button onclick='window.print()'>打印 / 另存为 PDF</button></div>"
            "<script>window.addEventListener('load', function(){ setTimeout(function(){ window.print(); }, 300); });</script>"
        )
    parts.append("</body></html>")
    return "".join(parts)


def save_reports(project: Any, task: Any) -> dict[str, str]:
    """生成并保存三种格式，返回可通过 /data/... 访问的相对路径。"""
    report_dir = DATA_DIR / "reports" / task.id
    report_dir.mkdir(parents=True, exist_ok=True)
    markdown_path = report_dir / "report.md"
    html_path = report_dir / "report.html"
    pdf_path = report_dir / "report.pdf.html"
    markdown_path.write_text(build_markdown(project, task), encoding="utf-8")
    html_path.write_text(build_html(project, task), encoding="utf-8")
    pdf_path.write_text(build_html(project, task, for_print=True), encoding="utf-8")
    return {
        "md": f"reports/{task.id}/report.md",
        "html": f"reports/{task.id}/report.html",
        "pdf": f"reports/{task.id}/report.pdf.html",
    }
