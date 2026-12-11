"""污点分析规则：外部输入 Source、敏感 Sink、净化函数与漏洞元数据。"""

from __future__ import annotations

from dataclasses import dataclass, field

SOURCE_CALL_SUFFIXES = (
    "args.get",
    "form.get",
    "get_json",
    "headers.get",
    "cookies.get",
    "get_parameter",
    "query.get",
)
SOURCE_CALL_NAMES = {"input", "sys.argv", "environ.get", "getenv"}

SENSITIVE_PARAMS = {
    "order_id",
    "user_id",
    "filename",
    "file_name",
    "payload",
    "query",
    "keyword",
    "name",
    "id",
    "token",
}

SQL_SINKS = {"execute", "executemany", "execute_sql", "raw_query", "query"}
RCE_SINKS = {"eval", "exec", "system", "popen", "call", "run", "Popen", "check_output"}
DESERIALIZE_SINKS = {"loads", "load", "deserialize"}
UPLOAD_SINKS = {"write", "write_bytes", "writelines", "open", "save", "send_file"}
LEAK_HINTS = ("secret", "token", "password", "debug", "credential", "api_key")
AUTH_HINTS = ("auth", "login", "permission", "authorize", "verify_token")
SANITIZER_NAMES = {
    "int",
    "float",
    "escape",
    "quote",
    "html_escape",
    "parameterize",
    "allowlist",
    "safe_join",
}

SEVERITY_CVSS = {
    "critical": 9.1,
    "high": 8.1,
    "medium": 5.9,
    "low": 3.7,
}

CATEGORY_META = {
    "sqli": ("SQL 注入", "high", "注入攻击"),
    "rce": ("远程代码执行", "critical", "命令执行"),
    "upload": ("任意文件上传路径", "high", "文件写入"),
    "idor": ("平行越权访问（IDOR）", "high", "越权访问"),
    "leak": ("敏感信息泄露", "medium", "敏感信息泄露"),
    "deserialization": ("不安全反序列化", "critical", "反序列化"),
}


@dataclass
class TaintFinding:
    id: str
    category: str
    file: str
    line: int
    source: str
    taint_path: list[str]
    sink: str
    function: str
    evidence: list[str] = field(default_factory=list)

    @property
    def title(self) -> str:
        return CATEGORY_META.get(self.category, ("未知风险", "low", "其他"))[0]

    @property
    def severity(self) -> str:
        return CATEGORY_META.get(self.category, ("未知风险", "low", "其他"))[1]

    @property
    def cvss(self) -> float:
        from app.analysis.rules import SEVERITY_CVSS

        return SEVERITY_CVSS.get(self.severity, 3.7)
