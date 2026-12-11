"""报告数据汇总：评分、风险大盘与整改优先级。"""

from __future__ import annotations

from collections import Counter
from typing import Any

from app.core.models import AssessmentTask, Project, Vulnerability

WEIGHTS = {"critical": 30, "high": 18, "medium": 8, "low": 3}


def risk_summary(vulnerabilities: list[Vulnerability]) -> dict[str, Any]:
    counts = Counter(item.severity for item in vulnerabilities)
    verified_counts = Counter(
        item.severity for item in vulnerabilities if item.verified
    )
    score = 100
    for severity, weight in WEIGHTS.items():
        score -= counts.get(severity, 0) * weight
        score -= verified_counts.get(severity, 0) * (weight // 2)
    score = max(0, min(100, score))
    if counts.get("critical") or counts.get("high"):
        level = "高危"
    elif counts.get("medium"):
        level = "中危"
    elif counts.get("low"):
        level = "低危"
    else:
        level = "安全"
    if score >= 85 and level == "安全":
        level = "安全"
    type_counts = Counter(item.category for item in vulnerabilities)
    return {
        "score": score,
        "level": level,
        "counts": dict(counts),
        "verified_counts": dict(verified_counts),
        "type_counts": dict(type_counts),
        "total": len(vulnerabilities),
        "verified_total": sum(1 for item in vulnerabilities if item.verified),
        "static_confirmed_total": sum(
            1 for item in vulnerabilities if getattr(item, "static_confirmed", False)
        ),
    }


def priority_actions(vulnerabilities: list[Vulnerability]) -> list[str]:
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    sorted_items = sorted(
        vulnerabilities,
        key=lambda item: (order.get(item.severity, 9), not item.verified, item.cvss),
        reverse=False,
    )
    actions: list[str] = []
    for index, item in enumerate(sorted_items, start=1):
        if item.verified:
            state = "动态已验证"
        elif getattr(item, "static_confirmed", False):
            state = "静态确认（未实测）"
        else:
            state = "待复核"
        actions.append(
            f"{index}. [{item.severity.upper()}] {item.title} — {item.file}:{item.line}；"
            f"{state}；建议：应用补丁模板并补充人工复审。"
        )
    return actions or ["1. 当前未发现需要处理的安全问题。"]


def build_context(
    project: Project,
    task: AssessmentTask,
) -> dict[str, Any]:
    return {
        "project": project,
        "task": task,
        "summary": risk_summary(task.vulnerabilities),
        "actions": priority_actions(task.vulnerabilities),
    }
