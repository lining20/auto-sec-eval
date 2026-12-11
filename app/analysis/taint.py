"""基于 AST 的轻量污点分析。

覆盖：跨文件函数参数传播、Source→Sink 路径、净化函数识别、IDOR/信息泄露模式。
深度不及商业 SAST，但对内置靶场与常见 Python Web 模式可给出可复现的定位结果。
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field
from pathlib import Path

from app.analysis.rules import (
    AUTH_HINTS,
    DESERIALIZE_SINKS,
    LEAK_HINTS,
    RCE_SINKS,
    SANITIZER_NAMES,
    SENSITIVE_PARAMS,
    SOURCE_CALL_NAMES,
    SOURCE_CALL_SUFFIXES,
    SQL_SINKS,
    UPLOAD_SINKS,
    TaintFinding,
)


@dataclass
class FunctionInfo:
    name: str
    file: str
    node: ast.FunctionDef
    params: list[str] = field(default_factory=list)
    tainted_params: set[int] = field(default_factory=set)
    tainted_vars: set[str] = field(default_factory=set)
    paths: dict[str, list[str]] = field(default_factory=dict)


def call_name(node: ast.AST) -> str:
    if isinstance(node, ast.Call):
        target = node.func
    else:
        target = node
    if isinstance(target, ast.Name):
        return target.id
    if isinstance(target, ast.Attribute):
        prefix = call_name(target.value)
        return f"{prefix}.{target.attr}" if prefix else target.attr
    return ""


def name_parts(node: ast.AST) -> set[str]:
    return {
        child.id
        for child in ast.walk(node)
        if isinstance(child, ast.Name)
    }


def is_source(node: ast.AST) -> bool:
    name = call_name(node)
    return (
        any(name.endswith(suffix) for suffix in SOURCE_CALL_SUFFIXES)
        or name in SOURCE_CALL_NAMES
        or name.split(".")[-1] in SOURCE_CALL_NAMES
    )


def is_sanitizer(node: ast.AST) -> bool:
    name = call_name(node)
    return name in SANITIZER_NAMES or name.split(".")[-1] in SANITIZER_NAMES


def _literal_string(node: ast.AST) -> str:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return ""


def _line(text: str, number: int) -> str:
    lines = text.splitlines()
    return lines[number - 1].strip() if 0 < number <= len(lines) else ""


def _collect_functions(files: dict[str, bytes]) -> dict[str, FunctionInfo]:
    functions: dict[str, FunctionInfo] = {}
    for path, content in files.items():
        if not path.endswith(".py"):
            continue
        text = content.decode("utf-8", errors="replace")
        try:
            tree = ast.parse(text)
        except SyntaxError:
            continue
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                info = FunctionInfo(name=node.name, file=path, node=node)
                all_args = list(node.args.args) + list(node.args.kwonlyargs)
                info.params = [arg.arg for arg in all_args]
                functions[node.name] = info
    return functions


def _tainted_expr(
    node: ast.AST,
    info: FunctionInfo,
    functions: dict[str, FunctionInfo],
) -> tuple[bool, list[str]]:
    if is_source(node):
        return True, [call_name(node)]
    if is_sanitizer(node):
        return False, []
    names = name_parts(node)
    for name in names:
        if name in info.tainted_vars:
            return True, [name]
        if name in info.params:
            index = info.params.index(name)
            if index in info.tainted_params:
                return True, [name]
    # 调用那些已被污染参数标记的用户函数，其返回值也视为污染
    for call in (child for child in ast.walk(node) if isinstance(child, ast.Call)):
        callee = call_name(call).split(".")[-1]
        target = functions.get(callee)
        if target and target.tainted_params:
            return True, [f"{callee}()"]
    return False, []


def _propagate(files: dict[str, bytes], functions: dict[str, FunctionInfo]) -> None:
    """迭代传播：调用方污染实参 → 被调函数参数污染 → 函数内局部变量污染。"""
    for _ in range(4):
        changed = False
        for info in functions.values():
            for call in ast.walk(info.node):
                if not isinstance(call, ast.Call):
                    continue
                callee = call_name(call).split(".")[-1]
                target = functions.get(callee)
                if target is None:
                    continue
                for index, argument in enumerate(call.args):
                    tainted, path = _tainted_expr(argument, info, functions)
                    if not tainted:
                        continue
                    if index not in target.tainted_params:
                        target.tainted_params.add(index)
                        target.paths[target.params[index]] = path + [callee]
                        changed = True
        for info in functions.values():
            for node in ast.walk(info.node):
                if not isinstance(node, (ast.Assign, ast.AnnAssign)):
                    continue
                value = node.value
                if value is None:
                    continue
                tainted, path = _tainted_expr(value, info, functions)
                if not tainted:
                    continue
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                for target in targets:
                    if isinstance(target, ast.Name) and target.id not in info.tainted_vars:
                        info.tainted_vars.add(target.id)
                        info.paths[target.id] = path + [target.id]
                        changed = True
        if not changed:
            break


def analyze(files: dict[str, bytes], prefix: str = "F") -> list[TaintFinding]:
    """分析源码并返回疑似漏洞集合（均未验证）。"""
    functions = _collect_functions(files)
    _propagate(files, functions)
    findings: list[TaintFinding] = []
    counter = 0

    def add(category: str, info: FunctionInfo, node: ast.AST, path: list[str], evidence: str) -> None:
        nonlocal counter
        counter += 1
        findings.append(
            TaintFinding(
                id=f"{prefix}-{counter:03d}",
                category=category,
                file=info.file,
                line=getattr(node, "lineno", 1),
                source=" → ".join(path) or "外部输入",
                taint_path=path,
                sink=call_name(node) or "return",
                function=info.name,
                evidence=[evidence],
            )
        )

    for info in functions.values():
        text = files[info.file].decode("utf-8", errors="replace")
        for node in ast.walk(info.node):
            if not isinstance(node, ast.Call):
                continue
            name = call_name(node)
            short = name.split(".")[-1]
            tainted, path = _tainted_expr(node, info, functions)
            if not tainted or not node.args:
                continue
            snippet = _line(text, getattr(node, "lineno", 1))
            category = ""
            if short in SQL_SINKS:
                category = "sqli"
            elif short in RCE_SINKS:
                category = "rce"
            elif short in DESERIALIZE_SINKS:
                category = "deserialization"
            elif short in UPLOAD_SINKS or name in UPLOAD_SINKS:
                mode = " ".join(_literal_string(arg) for arg in node.args)
                if short == "open" and "w" not in mode:
                    category = ""
                else:
                    category = "upload"
            if category:
                add(category, info, node, path + [name], snippet)

        # IDOR：参数可控且返回含敏感字段，且函数名/装饰器无鉴权语义
        returns_sensitive = False
        for child in ast.walk(info.node):
            if isinstance(child, ast.Return) and child.value is not None:
                returned = ast.unparse(child.value).lower()
                if any(hint in returned for hint in ("email", "ssn", "profile", "phone")):
                    returns_sensitive = True
        auth_present = any(hint in info.name.lower() for hint in AUTH_HINTS) or any(
            any(hint in call_name(dec).lower() for hint in AUTH_HINTS)
            for dec in info.node.decorator_list
        )
        if returns_sensitive and not auth_present:
            for index in info.tainted_params:
                param = info.params[index]
                line = getattr(info.node, "lineno", 1)
                counter += 1
                findings.append(
                    TaintFinding(
                        id=f"{prefix}-{counter:03d}",
                        category="idor",
                        file=info.file,
                        line=line,
                        source=" → ".join(info.paths.get(param, [param])) or param,
                        taint_path=info.paths.get(param, [param]) + [info.name],
                        sink="return sensitive profile",
                        function=info.name,
                        evidence=[_line(text, line)],
                    )
                )
                break

        # 敏感信息泄露：污染值进入返回值/打印且名称含敏感关键字
        for child in ast.walk(info.node):
            if not isinstance(child, (ast.Return, ast.Expr)):
                continue
            value = child.value
            if value is None or isinstance(value, ast.Constant):
                continue
            tainted, path = _tainted_expr(value, info, functions)
            names = name_parts(value)
            name_hint = any(
                any(hint in name.lower() for hint in LEAK_HINTS) for name in names
            ) or any(hint in info.name.lower() for hint in LEAK_HINTS)
            hardcoded_secret = (
                isinstance(child, ast.Return)
                and bool(
                    re.search(
                        r"[A-Z_]*(secret|token|password|api_key)[A-Z_]*\s*=\s*['\"]", text, re.IGNORECASE
                    )
                )
                and any(hint in info.name.lower() for hint in LEAK_HINTS)
            )
            if not (tainted and name_hint) and not hardcoded_secret:
                continue
            add(
                "leak",
                info,
                child,
                (path or ["硬编码敏感配置"]) + ["return"],
                _line(text, getattr(child, "lineno", 1)),
            )

    # JavaScript/TypeScript 简易正则兜底
    for path, content in files.items():
        if not path.endswith((".js", ".ts", ".jsx", ".tsx")):
            continue
        text = content.decode("utf-8", errors="replace")
        source_pattern = re.compile(r"req\.(query|body|params|cookies)\b")
        sink_pattern = re.compile(r"\b(eval|exec|query|readFile|writeFile)\s*\(")
        for index, line in enumerate(text.splitlines(), start=1):
            if source_pattern.search(line) and sink_pattern.search(line):
                counter += 1
                findings.append(
                    TaintFinding(
                        id=f"{prefix}-{counter:03d}",
                        category="rce",
                        file=path,
                        line=index,
                        source="req.query / req.body",
                        taint_path=["HTTP 参数", line.strip()],
                        sink="eval/exec",
                        function="<module>",
                        evidence=[line.strip()],
                    )
                )

    # 同一行同一类别去重
    unique: dict[tuple[str, str, int], TaintFinding] = {}
    for finding in findings:
        unique.setdefault((finding.category, finding.file, finding.line), finding)
    return sorted(unique.values(), key=lambda item: (item.file, item.line, item.category))
