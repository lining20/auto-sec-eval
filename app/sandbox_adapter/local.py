"""本地受控进程沙箱：零外部依赖，用于离线验证与 Docker 不可用时的回退。

隔离手段：独立会话目录、源码只读副本、子进程组、CPU/文件大小限制、执行超时、
停止时按进程组终止。它不提供内核级网络隔离，因此 PoC 载荷全部是无害的本地探针。
"""

from __future__ import annotations

import os
import signal
import stat
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Sequence

from app.core.config import DATA_DIR
from app.sandbox_adapter.protocol import SandboxExecutor, SandboxResult


class LocalProcessSandbox(SandboxExecutor):
    backend_name = "local-process"

    def __init__(self, session_id: str, *, timeout: int = 60) -> None:
        self.session_id = session_id
        self.timeout = timeout
        base = DATA_DIR / "sessions" / session_id
        self.session_root = base
        self.source_root = base / "source"
        self.runtime_root = base / "runtime"
        self._lock = threading.RLock()
        self._processes: set[subprocess.Popen] = set()
        self._closed = False

    @property
    def source_path(self) -> str:
        """返回沙箱内源码根目录，供 PoC 脚本设置导入路径。"""
        return str(self.source_root)

    def prepare(self, source_files: dict[str, bytes]) -> None:
        for root in (self.session_root, self.source_root, self.runtime_root):
            root.mkdir(parents=True, exist_ok=True)
        for relative, content in source_files.items():
            self._safe_write(self.source_root / relative, content, readonly=True)
        (self.runtime_root / "poc").mkdir(parents=True, exist_ok=True)

    def _safe_path(self, base: Path, relative: str) -> Path:
        candidate = (base / relative).resolve()
        root = base.resolve()
        if candidate != root and root not in candidate.parents:
            raise ValueError(f"路径越界: {relative}")
        return candidate

    def _safe_write(self, path: Path, content: bytes, *, readonly: bool = False) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        # 重跑同一任务时，上次写入的副本是只读的；先恢复可写，避免 PermissionError。
        if path.exists():
            try:
                mode = path.stat().st_mode
                path.chmod(mode | stat.S_IWUSR)
            except OSError:
                pass
        path.write_bytes(content)
        if readonly:
            mode = path.stat().st_mode
            path.chmod(mode & ~stat.S_IWUSR & ~stat.S_IWGRP & ~stat.S_IWOTH)

    def _run(
        self,
        argv: Sequence[str],
        *,
        timeout: int,
        env: dict[str, str] | None,
    ) -> SandboxResult:
        if self._closed:
            return SandboxResult(list(argv), None, "", "", 0, error="沙箱已关闭")
        command = [str(part) for part in argv]
        started = time.monotonic()
        process_env = os.environ.copy()
        process_env.update(
            {
                "HOME": str(self.runtime_root),
                "TMPDIR": str(self.runtime_root),
                "PYTHONPATH": str(self.source_root),
                "SEC_EVAL_SESSION": self.session_id,
            }
        )
        if env:
            process_env.update(env)

        def limits() -> None:
            """在子进程中设置资源上限；Windows 上不可用则跳过。"""
            try:
                import resource

                resource.setrlimit(resource.RLIMIT_CPU, (timeout, timeout))
                resource.setrlimit(resource.RLIMIT_FSIZE, (64 * 1024 * 1024,) * 2)
            except (ImportError, OSError, ValueError):
                return

        try:
            popen = subprocess.Popen(
                command,
                cwd=str(self.runtime_root),
                env=process_env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                start_new_session=True,
                preexec_fn=limits if os.name == "posix" else None,
            )
        except OSError as exc:
            elapsed = int((time.monotonic() - started) * 1000)
            return SandboxResult(command, None, "", "", elapsed, error=str(exc))

        with self._lock:
            self._processes.add(popen)
        timed_out = False
        error = ""
        try:
            stdout_raw, stderr_raw = popen.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            self._terminate(popen)
            stdout_raw, stderr_raw = popen.communicate()
            error = f"命令超时（{timeout}s）"
        except OSError as exc:
            self._terminate(popen)
            stdout_raw, stderr_raw = b"", b""
            error = str(exc)
        finally:
            with self._lock:
                self._processes.discard(popen)
        elapsed = int((time.monotonic() - started) * 1000)
        return SandboxResult(
            argv=command,
            exit_code=popen.returncode,
            stdout=stdout_raw.decode("utf-8", errors="replace"),
            stderr=stderr_raw.decode("utf-8", errors="replace"),
            duration_ms=elapsed,
            timed_out=timed_out,
            error=error,
        )

    def _terminate(self, popen: subprocess.Popen) -> None:
        if popen.poll() is not None:
            return
        try:
            if os.name == "posix":
                os.killpg(popen.pid, signal.SIGKILL)
            else:
                subprocess.run(
                    ["taskkill", "/PID", str(popen.pid), "/T", "/F"],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    check=False,
                )
        except (OSError, ProcessLookupError):
            popen.kill()

    def write_file(self, relative_path: str, content: bytes) -> Path:
        target = self._safe_path(self.runtime_root, relative_path)
        self._safe_write(target, content)
        return target

    def read_file(self, relative_path: str) -> bytes:
        for base in (self.runtime_root, self.source_root):
            try:
                path = self._safe_path(base, relative_path)
            except ValueError:
                continue
            if path.exists() and path.is_file():
                mode = path.stat().st_mode
                path.chmod(mode | stat.S_IREAD)
                return path.read_bytes()
        raise FileNotFoundError(relative_path)

    def list_files(self) -> list[str]:
        result: list[str] = []
        for path in self.source_root.rglob("*"):
            if path.is_file():
                result.append(path.relative_to(self.source_root).as_posix())
        return sorted(result)

    def kill(self) -> None:
        with self._lock:
            processes = list(self._processes)
        for popen in processes:
            self._terminate(popen)

    def close(self) -> None:
        self.kill()
        self._closed = True
