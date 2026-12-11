"""确定性修复补丁生成。

需求中的“AI 生成补丁”在未配置大模型时无法调用外部推理，这里用规则模板生成
标准 unified diff，并在 UI/报告中标注“模板生成，需人工复核”。如后续接入 LLM，
只需替换 generate_patch 的实现，接口保持不变。
"""

from __future__ import annotations

import difflib
from pathlib import Path

from app.analysis.rules import TaintFinding

FIX_TEMPLATES = {
    "sqli": "cur.execute(\"SELECT * FROM orders WHERE id = ?\", (order_id,))  # 参数化查询",
    "rce": "result = SAFE_ACTIONS.get(action, lambda: None)()  # 禁止直接 eval 用户输入",
    "upload": "path = UPLOAD_DIR / safe_filename(filename)  # 白名单文件名 + 固定目录",
    "idor": "if current_user.id != user_id: return {'error': 'forbidden'}  # 增加鉴权",
    "leak": "return {'debug': 'redacted'}  # 移除敏感配置回显",
    "deserialization": "data = json.loads(payload)  # 使用安全反序列化",
}


def _indent(line: str) -> str:
    return line[: len(line) - len(line.lstrip())]


def generate_patch(finding: TaintFinding, files: dict[str, bytes]) -> str:
    """为单个漏洞生成 unified diff。"""
    raw = files.get(finding.file, b"")
    original = raw.decode("utf-8", errors="replace").splitlines()
    if not original:
        return ""
    line_index = max(0, min(finding.line - 1, len(original) - 1))
    old_line = original[line_index]
    replacement = FIX_TEMPLATES.get(finding.category)
    if replacement is None:
        return ""
    new_line = _indent(old_line) + replacement.strip()
    updated = list(original)
    updated[line_index] = new_line
    diff = difflib.unified_diff(
        original,
        updated,
        fromfile=f"a/{finding.file}",
        tofile=f"b/{finding.file}",
        lineterm="",
        n=2,
    )
    return "\n".join(diff) + "\n"


def patch_summary(finding: TaintFinding, files: dict[str, bytes]) -> str:
    """给出补丁的简短说明，便于报告与前端展示。"""
    if not generate_patch(finding, files):
        return "暂无可用模板，请人工评估。"
    return f"在 {Path(finding.file).name}:{finding.line} 应用 {finding.category} 修复模板。"
