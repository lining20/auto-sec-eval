"""沙箱后端工厂：云端 Docker 优先，失败可回退本地进程沙箱。"""

from __future__ import annotations

from typing import Any

from app.core.config import load_config
from app.sandbox_adapter.docker import DockerSandboxExecutor, DockerSandboxUnavailable
from app.sandbox_adapter.local import LocalProcessSandbox
from app.sandbox_adapter.protocol import SandboxExecutor


def create_sandbox(
    session_id: str,
    config: dict[str, Any] | None = None,
) -> SandboxExecutor:
    config = config or load_config()
    sandbox_config = config.get("sandbox", {})
    mode = str(sandbox_config.get("mode", "docker")).lower()
    timeout = int(sandbox_config.get("command_timeout_seconds", 60))

    if mode in {"docker", "cloud", "remote"}:
        try:
            return DockerSandboxExecutor(session_id, config)
        except DockerSandboxUnavailable:
            if not sandbox_config.get("fallback_to_local", True):
                raise
    return LocalProcessSandbox(session_id, timeout=timeout)


def prepare_sandbox(
    executor: SandboxExecutor,
    source_files: dict[str, bytes],
    session_id: str,
    config: dict[str, Any] | None = None,
) -> tuple[SandboxExecutor, str]:
    """准备沙箱；云端连接失败时按配置回退并返回提示信息。"""
    config = config or load_config()
    try:
        executor.prepare(source_files)
        return executor, ""
    except DockerSandboxUnavailable as exc:
        if not config.get("sandbox", {}).get("fallback_to_local", True):
            raise
        fallback = LocalProcessSandbox(
            session_id,
            timeout=int(config.get("sandbox", {}).get("command_timeout_seconds", 60)),
        )
        fallback.prepare(source_files)
        return fallback, f"云端 Docker 沙箱不可用，已回退本地进程沙箱：{exc}"
