"""deepagents 编排层：主 Agent + 五个阶段子 Agent。

按用户模型配置创建 ChatOpenAI(DeepSeek)，确定性能力以工具形式暴露。
依赖缺失或未配置 key 时由调用方回退到确定性流水线。
"""

from __future__ import annotations

from app.agents.base import AgentContext

__all__ = ["run", "available"]


def available() -> bool:
    try:
        import deepagents  # noqa: F401
        import langchain_openai  # noqa: F401
    except ImportError:
        return False
    return True


def run(ctx: AgentContext) -> dict:
    """运行 deepagents 流水线；结果写入 STATE，返回摘要。"""
    from app.agents.deep.pipeline import run_pipeline

    return run_pipeline(ctx)
