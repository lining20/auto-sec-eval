"""技术栈与依赖识别。"""

from __future__ import annotations

import json
import re
from collections import Counter
from pathlib import Path

from app.core.models import SourceInfo

LANGUAGE_EXTENSIONS = {
    ".py": "Python",
    ".js": "JavaScript",
    ".ts": "TypeScript",
    ".jsx": "JavaScript",
    ".tsx": "TypeScript",
    ".java": "Java",
    ".go": "Go",
    ".php": "PHP",
    ".rb": "Ruby",
}

# Python 标准库顶层模块名：import 扫描兜底时排除，避免把标准库当第三方依赖桩掉。
_STDLIB_TOPLEVEL = {
    "abc", "argparse", "array", "ast", "asyncio", "base64", "binascii", "bisect",
    "builtins", "bz2", "calendar", "collections", "concurrent", "configparser",
    "contextlib", "copy", "csv", "ctypes", "dataclasses", "datetime", "decimal",
    "difflib", "email", "enum", "errno", "functools", "gc", "getpass", "gettext",
    "glob", "hashlib", "heapq", "hmac", "html", "http", "importlib", "inspect",
    "io", "ipaddress", "itertools", "json", "keyword", "linecache", "locale",
    "logging", "lzma", "math", "mimetypes", "multiprocessing", "operator", "os",
    "pathlib", "pickle", "pkgutil", "platform", "pprint", "queue", "random", "re",
    "secrets", "select", "selectors", "shlex", "shutil", "signal", "socket",
    "sqlite3", "ssl", "stat", "statistics", "string", "struct", "subprocess",
    "sys", "sysconfig", "tarfile", "tempfile", "textwrap", "threading", "time",
    "timeit", "token", "tokenize", "traceback", "types", "typing", "unicodedata",
    "unittest", "urllib", "uuid", "warnings", "weakref", "xml", "xmlrpc", "zipfile",
    "zlib", "__future__",
}

# 从源码 import 语句里忽略的本地/相对模块前缀。
_LOCAL_PREFIXES = ("app", "src", "tests", "test", "config", "conf", "core", "utils", "common")

_IMPORT_RE = re.compile(
    r"^\s*(?:from\s+([A-Za-z_][\w.]*)\s+import\b|import\s+([A-Za-z_][\w.]*))",
    re.MULTILINE,
)


def _extract_names(text: str) -> list[str]:
    """从 import 语句提取顶层模块名。"""
    names: list[str] = []
    for from_mod, import_mod in _IMPORT_RE.findall(text):
        target = from_mod or import_mod
        if not target:
            continue
        top = target.split(".")[0]
        if top and not top.startswith("_"):
            names.append(top)
    return names


def _parse_pyproject(text: str) -> list[str]:
    """解析 pyproject.toml 的 dependencies（PEP621 与 Poetry 两种写法）。"""
    deps: list[str] = []
    in_deps = False
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        lower = line.lower()
        # PEP621: dependencies = [ ... ]
        if lower.startswith("dependencies") and "=" in line:
            in_deps = True
            rest = line.split("=", 1)[1].strip()
            for token in re.findall(r'"([^"]+)"|\'([^\']+)\'', rest):
                dep = token[0] or token[1]
                if dep:
                    deps.append(dep)
            if rest.endswith("]"):
                in_deps = False
            continue
        # Poetry: [tool.poetry.dependencies] 段
        if lower.startswith("[") and lower.endswith("]"):
            in_deps = "dependencies" in lower and (
                "poetry" in lower or "project" in lower or "dependency-group" in lower
            )
            continue
        if in_deps and "=" in line:
            name = line.split("=", 1)[0].strip().strip('"\'')
            if name and name.lower() != "python":
                deps.append(name)
        elif in_deps and line.startswith(('"', "'")):
            dep = line.strip('"\'')
            if dep:
                deps.append(dep)
    return deps


def _parse_lock_names(text: str) -> list[str]:
    """从 uv.lock / poetry.lock 提取包名（形如 name = "xxx" 的条目）。"""
    return re.findall(r'^\s*(?:name|package)\s*=\s*"([^"]+)"', text, re.MULTILINE)


def _parse_setup(text: str) -> list[str]:
    """解析 setup.py / setup.cfg 的 install_requires。"""
    deps = re.findall(r'install_requires\s*=\s*\[([^\]]*)\]', text, re.DOTALL)
    names: list[str] = []
    for block in deps:
        for token in re.findall(r'"([^"]+)"|\'([^\']+)\'', block):
            dep = token[0] or token[1]
            if dep:
                names.append(dep)
    # setup.cfg: 每行 = pkg
    for line in text.splitlines():
        m = re.match(r'^\s*[\w.-]+\s*=\s*([\w.-]+)', line)
        if m and m.group(1) not in names:
            names.append(m.group(1))
    return names


def detect(files: dict[str, bytes]) -> SourceInfo:
    extensions = Counter(Path(name).suffix.lower() for name in files)
    language = "Unknown"
    for extension, count in extensions.most_common():
        if extension in LANGUAGE_EXTENSIONS:
            language = LANGUAGE_EXTENSIONS[extension]
            break

    dependencies: list[str] = []
    framework = "标准库"
    joined = "\n".join(
        value.decode("utf-8", errors="replace") for value in files.values()
    ).lower()
    if "requirements.txt" in files:
        dependencies.extend(
            line.strip()
            for line in files["requirements.txt"]
            .decode("utf-8", errors="replace")
            .splitlines()
            if line.strip() and not line.startswith("#")
        )
    if "package.json" in files:
        try:
            package = json.loads(files["package.json"].decode("utf-8", errors="replace"))
            dependencies.extend(
                f"{name}@{version}"
                for name, version in {
                    **package.get("dependencies", {}),
                    **package.get("devDependencies", {}),
                }.items()
            )
        except (json.JSONDecodeError, AttributeError):
            pass
    if "go.mod" in files:
        dependencies.extend(
            line.strip()
            for line in files["go.mod"].decode("utf-8", errors="replace").splitlines()
            if line.strip().startswith("require")
        )

    # Python 生态常见清单：pyproject.toml / uv.lock / poetry.lock / Pipfile / setup.py / setup.cfg
    pyproject = next((n for n in files if n.endswith("pyproject.toml")), None)
    if pyproject:
        dependencies.extend(
            _parse_pyproject(files[pyproject].decode("utf-8", errors="replace"))
        )
    for lock_name in ("uv.lock", "poetry.lock"):
        if lock_name in files:
            dependencies.extend(
                _parse_lock_names(files[lock_name].decode("utf-8", errors="replace"))
            )
    if "Pipfile" in files:
        text = files["Pipfile"].decode("utf-8", errors="replace")
        for line in text.splitlines():
            m = re.match(r'^\s*([A-Za-z_][\w.-]*)\s*=\s*["\']', line)
            if m:
                dependencies.append(m.group(1))
    for setup_name in ("setup.py", "setup.cfg"):
        if setup_name in files:
            dependencies.extend(
                _parse_setup(files[setup_name].decode("utf-8", errors="replace"))
            )

    # 兜底：扫描源码 import 提取第三方模块名。
    # 清单缺失或漏写时仍能拿到依赖；排除标准库、项目自身模块与相对导入。
    if language == "Python":
        for name, raw in files.items():
            if not name.endswith(".py"):
                continue
            text = raw.decode("utf-8", errors="replace")
            for top in _extract_names(text):
                if top in _STDLIB_TOPLEVEL or top in _LOCAL_PREFIXES:
                    continue
                dependencies.append(top)

    if "flask" in joined or "from flask" in joined:
        framework = "Flask"
    elif "django" in joined:
        framework = "Django"
    elif "express" in joined:
        framework = "Express"
    elif "spring" in joined:
        framework = "Spring"
    elif "http.server" in joined:
        framework = "Python http.server"

    total_loc = sum(value.count(b"\n") + 1 for value in files.values())
    # 归一化依赖名：去掉版本约束与 extras，只保留裸模块名，供依赖桩精确匹配。
    normalized: set[str] = set()
    for dep in dependencies:
        name = dep.strip().lower()
        name = re.split(r"[=<>!~\[;]", name, maxsplit=1)[0].strip()
        if name:
            normalized.add(name)
    return SourceInfo(
        kind="source-tree",
        language=language,
        framework=framework,
        dependencies=sorted(normalized)[:100],
        total_files=len(files),
        total_loc=total_loc,
    )
