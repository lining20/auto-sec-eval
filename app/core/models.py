"""核心数据结构。

所有结构都能直接 JSON 序列化，便于状态持久化、接口返回与报告汇编共用。
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


def to_dict(obj: Any) -> Any:
    """递归把 dataclass 转成普通字典。"""
    if hasattr(obj, "__dataclass_fields__"):
        data = {k: to_dict(v) for k, v in asdict(obj).items()}
        # 派生状态（property）不在 asdict 里，前端展示需要，显式补上。
        if isinstance(obj, Vulnerability):
            data["status"] = obj.status
            data["status_label"] = obj.status_label
        return data
    if isinstance(obj, dict):
        return {k: to_dict(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [to_dict(v) for v in obj]
    return obj


@dataclass
class StageState:
    name: str
    status: str = "pending"
    started_at: float | None = None
    finished_at: float | None = None
    message: str = ""
    metrics: dict[str, Any] = field(default_factory=dict)


@dataclass
class SourceInfo:
    kind: str = ""
    language: str = ""
    framework: str = ""
    dependencies: list[str] = field(default_factory=list)
    total_files: int = 0
    total_loc: int = 0
    warnings: list[str] = field(default_factory=list)


@dataclass
class Vulnerability:
    id: str
    project_id: str
    title: str
    category: str
    severity: str
    cvss: float
    verified: bool
    file: str
    line: int
    source: str
    taint_path: list[str]
    sink: str
    function: str = ""
    poc_request: str = ""
    poc_response: str = ""
    poc_detail: str = ""
    patch_path: str = ""
    patch_diff: str = ""
    evidence: list[str] = field(default_factory=list)
    # 沙箱缺依赖导致探针无法执行时，若静态污点链完整则标记为"静态确认"：
    # 有 source→sink 证据但未动态实测，严重度不降级，与 Unverified 区分。
    static_confirmed: bool = False

    @property
    def status(self) -> str:
        if self.verified:
            return "Verified"
        if self.static_confirmed:
            return "StaticConfirmed"
        return "Unverified"

    @property
    def status_label(self) -> str:
        """报告/界面展示用的中文验证状态。"""
        if self.verified:
            return "Verified（动态验证）"
        if self.static_confirmed:
            return "静态确认（污点链完整，环境缺依赖未实测）"
        return "Unverified（潜在隐患）"


@dataclass
class AttackNode:
    id: str
    label: str
    kind: str
    vulnerability_id: str | None = None
    detail: str = ""


@dataclass
class AttackEdge:
    source: str
    target: str
    label: str = ""


@dataclass
class AttackPath:
    id: str
    name: str
    nodes: list[AttackNode]
    edges: list[AttackEdge]
    impact: str = ""


@dataclass
class LogEntry:
    ts: float
    stage: str
    level: str
    message: str


@dataclass
class Project:
    id: str
    name: str
    source_type: str
    source_ref: str
    target_key: str
    status: str
    created_at: float
    updated_at: float
    tech_stack: SourceInfo = field(default_factory=SourceInfo)
    failure_reason: str = ""
    owner_id: str = ""


@dataclass
class AssessmentTask:
    id: str
    project_id: str
    status: str
    stages: list[StageState]
    started_at: float | None = None
    finished_at: float | None = None
    vulnerabilities: list[Vulnerability] = field(default_factory=list)
    attack_paths: list[AttackPath] = field(default_factory=list)
    logs: list[LogEntry] = field(default_factory=list)
    report_paths: dict[str, str] = field(default_factory=dict)
    sandbox_backend: str = ""
    owner_id: str = ""
    agent_mode: str = "deterministic"
    llm_summary: str = ""
    llm_notes: dict[str, str] = field(default_factory=dict)
