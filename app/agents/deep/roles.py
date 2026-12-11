"""五 Agent 角色的单一来源：名称、选人描述与提示词文件。

新增或调整角色只需改这里的 ROLES 与 prompts/<role>.md，装配代码不用动。
"""

from pathlib import Path

PROMPTS_DIR = Path(__file__).resolve().parent / "prompts"

# description 是主 Agent 通过 task(subagent_type=...) 选人的依据，
# 必须写清“什么时候该选我”，否则主 Agent 无法动态分配。
ROLES: dict[str, dict[str, str]] = {
    "recon": {
        "name": "recon-agent",
        "description": "清点源码技术栈、依赖清单与沙箱后端；需要了解项目技术栈或规模时调用。",
    },
    "code_audit": {
        "name": "code-audit-agent",
        "description": "执行 AST 污点分析、复核候选漏洞并生成修复代码；需要审计源码或产出补丁时调用。",
    },
    "poc": {
        "name": "poc-agent",
        "description": "在沙箱执行无害 PoC 探针并落盘三态验证；需要判断漏洞真伪时调用。",
    },
    "chain": {
        "name": "chain-agent",
        "description": "基于已验证漏洞组装攻击路径 DAG 并补充利用说明；需要串联攻击链时调用。",
    },
    "report": {
        "name": "report-agent",
        "description": "汇总评分数据并撰写报告执行摘要；需要生成报告文案时调用。",
    },
}


def load_prompt(role: str) -> str:
    """导入期读取静态提示词，缺文件应尽早暴露。"""
    return (PROMPTS_DIR / f"{role}.md").read_text(encoding="utf-8").strip()
