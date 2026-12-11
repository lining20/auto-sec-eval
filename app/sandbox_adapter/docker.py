"""云端 Docker 沙箱适配器。

复用仓库根目录 sandbox/ 的实现：通过 docker_base_url 连接云服务器 Docker，
通过 redis_url 做跨进程租约。依赖或连接不可用时抛 DockerSandboxUnavailable，
由工厂决定是否回退到本地进程沙箱。
"""

from __future__ import annotations

import asyncio
import shlex
import uuid
from typing import Any, Sequence

from app.sandbox_adapter.protocol import SandboxExecutor, SandboxResult


class DockerSandboxUnavailable(RuntimeError):
    """Docker 沙箱依赖缺失或连接失败。"""


class DockerSandboxExecutor(SandboxExecutor):
    backend_name = "docker-cloud"

    def __init__(self, session_id: str, config: dict[str, Any]) -> None:
        self.session_id = session_id
        self.config = config.get("sandbox", {})
        self._manager: Any | None = None
        self._backend: Any | None = None
        self._tag = f"sec_eval_{session_id}"

    @property
    def source_path(self) -> str:
        """返回沙箱内源码根目录，供 PoC 脚本设置导入路径。"""
        if self._backend is None:
            return "source"
        return f"{self._backend.workspace_dir}/source"

    def _load_package(self) -> Any:
        try:
            import app.sandbox as sandbox_package
        except Exception as exc:  # noqa: BLE001
            raise DockerSandboxUnavailable(
                "Docker 沙箱依赖不可用（docker/redis/deepagents 等），可改用本地沙箱"
            ) from exc
        return sandbox_package

    def prepare(self, source_files: dict[str, bytes]) -> None:
        package = self._load_package()
        conversation_id = uuid.uuid5(uuid.NAMESPACE_DNS, self.session_id)
        user_id = uuid.uuid5(uuid.NAMESPACE_DNS, f"user-{self.session_id}").int % 100000

        async def setup() -> tuple[Any, Any]:
            manager = package.DockerSandboxManager()
            await manager.init(start_cleanup=False)
            backend = await manager.get_backend(user_id, conversation_id)
            return manager, backend

        try:
            self._manager, self._backend = asyncio.run(setup())
        except Exception as exc:  # noqa: BLE001
            raise DockerSandboxUnavailable(f"连接云端 Docker 沙箱失败: {exc}") from exc

        source_dir = f"{self._backend.workspace_dir}/source"
        uploads = [
            (f"{source_dir}/{relative}", content)
            for relative, content in source_files.items()
        ]
        if uploads:
            responses = self._backend.upload_files(uploads)
            failed = [item.error for item in responses if getattr(item, "error", None)]
            if failed:
                raise DockerSandboxUnavailable(f"上传源码到沙箱失败: {failed[0]}")
        self._backend.execute(f"chmod -R a-w {shlex.quote(source_dir)}")
        self._backend.execute(
            f"mkdir -p {shlex.quote(self._backend.workspace_dir)}/runtime/poc"
        )

    def _path(self, relative: str) -> str:
        if relative.startswith("/"):
            raise ValueError("沙箱文件路径必须是相对路径")
        return f"{self._backend.workspace_dir}/{relative}"

    def _run(
        self,
        argv: Sequence[str],
        *,
        timeout: int,
        env: dict[str, str] | None,
    ) -> SandboxResult:
        if self._backend is None:
            return SandboxResult(list(argv), None, "", "", 0, error="沙箱尚未准备")
        command = "exec env SEC_EVAL_TAG=" + self._tag + " " + shlex.join(
            [str(part) for part in argv]
        )
        response = self._backend.execute(command, timeout=timeout)
        return SandboxResult(
            argv=list(argv),
            exit_code=response.exit_code,
            stdout=response.output or "",
            stderr="",
            duration_ms=0,
            error="" if response.exit_code is not None else "无法取得沙箱退出码",
        )

    def write_file(self, relative_path: str, content: bytes) -> str:
        import io

        response = self._backend.upload_fileobj(
            self._path(f"runtime/{relative_path}"), io.BytesIO(content)
        )
        if getattr(response, "error", None):
            raise OSError(response.error)
        return self._path(f"runtime/{relative_path}")

    def read_file(self, relative_path: str) -> bytes:
        candidates = [f"runtime/{relative_path}", f"source/{relative_path}"]
        for candidate in candidates:
            responses = self._backend.download_files([self._path(candidate)])
            response = responses[0]
            if not getattr(response, "error", None):
                return response.content
        raise FileNotFoundError(relative_path)

    def list_files(self) -> list[str]:
        result = self._backend.execute(
            f"find {shlex.quote(self._backend.workspace_dir + '/source')} -type f"
        )
        prefix = self._backend.workspace_dir + "/source/"
        return [
            line[len(prefix) :]
            for line in (result.output or "").splitlines()
            if line.startswith(prefix)
        ]

    def kill(self) -> None:
        if self._backend is None:
            return
        try:
            self._backend.execute(f"pkill -f {shlex.quote(self._tag)} || true")
        except Exception:
            pass

    def close(self) -> None:
        self.kill()
