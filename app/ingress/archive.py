"""源码接入与安全解包。

支持内置靶场、工作区内本地目录、zip 包和 Git 地址。所有路径都做越界校验，
避免 zip-slip 或把工作区外的个人文件拖进评估任务。
"""

from __future__ import annotations

import shutil
import subprocess
import tempfile
import time
import zipfile
from pathlib import Path

from app.core.config import PROJECT_ROOT, TARGETS_DIR, load_config

EXCLUDED_DIRS = {".git", "__pycache__", "node_modules", ".venv", "venv", "data"}
EXCLUDED_SUFFIXES = {".pyc", ".png", ".jpg", ".jpeg", ".gif", ".pdf", ".zip", ".woff", ".woff2"}


def _is_allowed(path: Path) -> bool:
    parts = set(path.parts)
    return not (parts & EXCLUDED_DIRS) and path.suffix.lower() not in EXCLUDED_SUFFIXES


def _read_tree(root: Path, limits: dict[str, int]) -> tuple[dict[str, bytes], list[str]]:
    files: dict[str, bytes] = {}
    warnings: list[str] = []
    total_loc = 0
    for path in sorted(root.rglob("*")):
        if not path.is_file() or not _is_allowed(path):
            continue
        relative = path.relative_to(root).as_posix()
        try:
            content = path.read_bytes()
        except OSError as exc:
            warnings.append(f"跳过不可读文件 {relative}: {exc}")
            continue
        if len(files) >= int(limits.get("max_files", 5000)):
            warnings.append("文件数超过扫描上限，后续文件已跳过")
            break
        total_loc += content.count(b"\n") + 1
        if total_loc > int(limits.get("max_loc", 200000)):
            warnings.append("代码行数超过扫描上限，后续文件已跳过")
            break
        files[relative] = content
    return files, warnings


def _safe_zip_extract(archive: Path, destination: Path) -> None:
    destination.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(archive) as source:
        for member in source.infolist():
            name = member.filename
            if name.startswith("/") or ".." in Path(name).parts or "\\" in name:
                raise ValueError(f"压缩包包含不安全路径: {name}")
            target = (destination / name).resolve()
            if destination.resolve() not in target.parents and target != destination.resolve():
                raise ValueError(f"压缩包路径越界: {name}")
            if member.is_dir():
                target.mkdir(parents=True, exist_ok=True)
            else:
                target.parent.mkdir(parents=True, exist_ok=True)
                with source.open(member) as stream, target.open("wb") as output:
                    shutil.copyfileobj(stream, output)


def collect_source(
    source_type: str,
    source_ref: str,
    target_key: str,
) -> tuple[dict[str, bytes], list[str]]:
    """返回 {相对路径: 字节内容} 与告警列表。"""
    limits = load_config().get("scan", {})
    warnings: list[str] = []

    if source_type == "builtin":
        root = TARGETS_DIR / target_key
        if not root.is_dir():
            raise FileNotFoundError(f"内置靶场不存在: {target_key}")
        return _read_tree(root, limits)

    if source_type == "local":
        root = Path(source_ref).expanduser().resolve()
        if root != PROJECT_ROOT.resolve() and PROJECT_ROOT.resolve() not in root.parents:
            raise ValueError("本地源码必须位于当前项目目录内")
        if not root.is_dir():
            raise FileNotFoundError(f"本地目录不存在: {source_ref}")
        return _read_tree(root, limits)

    if source_type == "zip":
        archive = Path(source_ref).expanduser().resolve()
        if not archive.is_file():
            raise FileNotFoundError(f"源码包不存在: {source_ref}")
        with tempfile.TemporaryDirectory(prefix="sec-eval-zip-") as temp:
            destination = Path(temp) / "source"
            _safe_zip_extract(archive, destination)
            return _read_tree(destination, limits)

    if source_type == "git":
        # 评估沙箱禁网，克隆在沙箱外进行；失败时给出明确提示，不静默伪装成功。
        with tempfile.TemporaryDirectory(prefix="sec-eval-git-") as temp:
            result = subprocess.run(
                ["git", "clone", "--depth", "1", source_ref, temp],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=60,
                check=False,
            )
            if result.returncode != 0:
                detail = result.stderr.decode("utf-8", errors="replace").strip()
                raise RuntimeError(f"Git 克隆失败（评估沙箱禁网，请确认地址可达）: {detail[:300]}")
            return _read_tree(Path(temp), limits)

    raise ValueError(f"不支持的源码类型: {source_type}")
