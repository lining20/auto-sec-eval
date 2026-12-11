"""沙箱执行器抽象接口。"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Sequence


@dataclass
class SandboxResult:
    argv: list[str]
    exit_code: int | None
    stdout: str
    stderr: str
    duration_ms: int
    timed_out: bool = False
    error: str = ""

    @property
    def ok(self) -> bool:
        return self.exit_code == 0 and not self.timed_out and not self.error


@dataclass
class SandboxSession:
    session_id: str
    source_root: Path
    runtime_root: Path
    backend_name: str = "local-process"
    environment: dict[str, str] = field(default_factory=dict)


def shell_join(argv: Sequence[str]) -> str:
    """把 argv 转成便于日志和 Docker exec 使用的 shell 命令。"""
    import shlex

    return " ".join(shlex.quote(str(part)) for part in argv)


class SandboxExecutor:
    """本地进程与云端 Docker 沙箱共用的最小执行契约。"""

    backend_name = "base"

    def prepare(self, source_files: dict[str, bytes]) -> None:
        raise NotImplementedError

    def run(
        self,
        argv: Sequence[str],
        *,
        timeout: int = 60,
        env: dict[str, str] | None = None,
    ) -> SandboxResult:
        started = time.monotonic()
        try:
            return self._run(argv, timeout=timeout, env=env)
        finally:
            _ = started

    def _run(
        self,
        argv: Sequence[str],
        *,
        timeout: int,
        env: dict[str, str] | None,
    ) -> SandboxResult:
        raise NotImplementedError

    def write_file(self, relative_path: str, content: bytes) -> Path:
        raise NotImplementedError

    def read_file(self, relative_path: str) -> bytes:
        raise NotImplementedError

    def list_files(self) -> list[str]:
        raise NotImplementedError

    def kill(self) -> None:
        """立即终止当前会话中的测试进程，保留已落盘证据。"""
        raise NotImplementedError

    def close(self) -> None:
        raise NotImplementedError
