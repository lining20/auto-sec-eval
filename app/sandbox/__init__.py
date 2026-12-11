"""把仓库根目录的 sandbox/ 源码按 app.sandbox.* 名称加载。

现有沙箱代码内部固定使用 `from app.sandbox import ...`，直接 import 根目录
sandbox 包会在其 __init__ 中回环。这里按依赖顺序把各子模块挂到 app.sandbox
命名空间，避免修改沙箱源码本身。
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

_SANDBOX_ROOT = Path(__file__).resolve().parents[2] / "sandbox"
_MODULE_ORDER = [
    "constants",
    "errors",
    "paths",
    "docker_stream",
    "ownership",
    "runtime_pool",
    "archive",
    "scripts",
    "shell_runner",
    "backend",
    "manager",
]


def _load_modules() -> None:
    if globals().get("_LOADED"):
        return
    for name in _MODULE_ORDER:
        full_name = f"{__name__}.{name}"
        if full_name in sys.modules:
            globals()[name] = sys.modules[full_name]
            continue
        path = _SANDBOX_ROOT / f"{name}.py"
        spec = importlib.util.spec_from_file_location(full_name, path)
        if spec is None or spec.loader is None:
            raise ImportError(f"无法加载沙箱模块: {name}")
        module = importlib.util.module_from_spec(spec)
        sys.modules[full_name] = module
        spec.loader.exec_module(module)
        globals()[name] = module
    globals()["DockerSandboxBackend"] = sys.modules[
        f"{__name__}.backend"
    ].DockerSandboxBackend
    globals()["DockerSandboxManager"] = sys.modules[
        f"{__name__}.manager"
    ].DockerSandboxManager
    globals()["_LOADED"] = True


_load_modules()

__all__ = ["DockerSandboxBackend", "DockerSandboxManager", "constants"]
