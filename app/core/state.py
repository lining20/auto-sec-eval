"""内存状态与 JSON 持久化。

任务线程和 HTTP 线程共享同一份状态，所有更新都在锁内完成并落盘，停止任务后
已产出的阶段性漏洞数据不会丢失。
"""

from __future__ import annotations

import json
import threading
import time
import uuid
from pathlib import Path
from typing import Any

from app.core.config import DATA_DIR
from app.core.models import (
    AssessmentTask,
    AttackPath,
    LogEntry,
    Project,
    SourceInfo,
    StageState,
    Vulnerability,
    to_dict,
)

STAGES = ["recon", "code_audit", "poc_verify", "exploit_chain", "report_gen"]
STATE_PATH = DATA_DIR / "state.json"


class StateStore:
    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._projects: dict[str, Project] = {}
        self._tasks: dict[str, AssessmentTask] = {}
        self._sessions: dict[str, Any] = {}
        self._role = "auditor"
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        self._load()

    def _load(self) -> None:
        if not STATE_PATH.exists():
            return
        try:
            payload = json.loads(STATE_PATH.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return
        self._role = payload.get("role", self._role)
        for raw in payload.get("projects", []):
            project = Project(**raw)
            project.tech_stack = SourceInfo(**raw.get("tech_stack", {}))
            self._projects[project.id] = project
        for raw in payload.get("tasks", []):
            task = AssessmentTask(
                id=raw["id"],
                project_id=raw["project_id"],
                status=raw["status"],
                stages=[StageState(**s) for s in raw.get("stages", [])],
                started_at=raw.get("started_at"),
                finished_at=raw.get("finished_at"),
                vulnerabilities=[
                    Vulnerability(**v) for v in raw.get("vulnerabilities", [])
                ],
                attack_paths=[AttackPath(**p) for p in raw.get("attack_paths", [])],
                logs=[LogEntry(**entry) for entry in raw.get("logs", [])],
                report_paths=raw.get("report_paths", {}),
                sandbox_backend=raw.get("sandbox_backend", ""),
                owner_id=raw.get("owner_id", ""),
                agent_mode=raw.get("agent_mode", "deterministic"),
                llm_summary=raw.get("llm_summary", ""),
                llm_notes=raw.get("llm_notes", {}),
            )
            self._tasks[task.id] = task

    def _persist(self) -> None:
        payload = {
            "role": self._role,
            "projects": [to_dict(p) for p in self._projects.values()],
            "tasks": [to_dict(t) for t in self._tasks.values()],
        }
        tmp = STATE_PATH.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        tmp.replace(STATE_PATH)

    @property
    def role(self) -> str:
        with self._lock:
            return self._role

    def set_role(self, role: str) -> str:
        with self._lock:
            if role not in {"auditor", "developer", "admin"}:
                raise ValueError("未知角色")
            self._role = role
            self._persist()
            return role

    def create_project(
        self,
        name: str,
        source_type: str,
        source_ref: str,
        target_key: str,
        owner_id: str = "",
        agent_mode: str = "deterministic",
    ) -> tuple[Project, AssessmentTask]:
        with self._lock:
            now = time.time()
            project_id = uuid.uuid4().hex[:12]
            task_id = uuid.uuid4().hex[:12]
            project = Project(
                id=project_id,
                name=name or target_key or "未命名项目",
                source_type=source_type,
                source_ref=source_ref,
                target_key=target_key,
                status="created",
                created_at=now,
                updated_at=now,
                owner_id=owner_id,
            )
            task = AssessmentTask(
                id=task_id,
                project_id=project_id,
                status="created",
                stages=[StageState(name=stage) for stage in STAGES],
                owner_id=owner_id,
                agent_mode=agent_mode,
            )
            self._projects[project_id] = project
            self._tasks[task_id] = task
            self._persist()
            return project, task

    def get_project(self, project_id: str) -> Project | None:
        with self._lock:
            return self._projects.get(project_id)

    def list_projects(self, owner_id: str | None = None) -> list[dict[str, Any]]:
        """按归属过滤项目；owner_id 为 None 时返回全部（管理员）。"""
        with self._lock:
            result = []
            projects = self._projects.values()
            if owner_id is not None:
                projects = [p for p in projects if p.owner_id == owner_id or not p.owner_id]
            for project in sorted(projects, key=lambda p: p.updated_at, reverse=True):
                task = self.latest_task(project.id)
                counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
                if task:
                    for finding in task.vulnerabilities:
                        counts[finding.severity] = counts.get(finding.severity, 0) + 1
                item = to_dict(project)
                item["latest_task_id"] = task.id if task else None
                item["counts"] = counts
                result.append(item)
            return result

    def latest_task(self, project_id: str) -> AssessmentTask | None:
        with self._lock:
            tasks = [t for t in self._tasks.values() if t.project_id == project_id]
            tasks.sort(key=lambda t: t.started_at or 0, reverse=True)
            return tasks[0] if tasks else None

    def get_task(self, task_id: str) -> AssessmentTask | None:
        with self._lock:
            return self._tasks.get(task_id)

    def update_project(self, project_id: str, **changes: Any) -> None:
        with self._lock:
            project = self._projects.get(project_id)
            if project is None:
                return
            for key, value in changes.items():
                setattr(project, key, value)
            project.updated_at = time.time()
            self._persist()

    def update_task(self, task_id: str, **changes: Any) -> None:
        with self._lock:
            task = self._tasks.get(task_id)
            if task is None:
                return
            for key, value in changes.items():
                setattr(task, key, value)
            self._persist()

    def update_stage(
        self,
        task_id: str,
        stage: str,
        *,
        status: str,
        message: str = "",
        metrics: dict[str, Any] | None = None,
    ) -> None:
        with self._lock:
            task = self._tasks.get(task_id)
            if task is None:
                return
            for current in task.stages:
                if current.name == stage:
                    current.status = status
                    current.message = message
                    if status == "running" and current.started_at is None:
                        current.started_at = time.time()
                    if status in {"completed", "failed", "stopped"}:
                        current.finished_at = time.time()
                    if metrics:
                        current.metrics.update(metrics)
                    break
            self._persist()

    def append_log(self, task_id: str, stage: str, level: str, message: str) -> None:
        with self._lock:
            task = self._tasks.get(task_id)
            if task is None:
                return
            task.logs.append(LogEntry(time.time(), stage, level, message))
            if len(task.logs) > 2000:
                task.logs = task.logs[-2000:]
            self._persist()

    def set_vulnerabilities(
        self, task_id: str, vulnerabilities: list[Vulnerability]
    ) -> None:
        with self._lock:
            task = self._tasks.get(task_id)
            if task is None:
                return
            task.vulnerabilities = vulnerabilities
            self._persist()

    def update_vulnerability(
        self, task_id: str, vuln_id: str, **changes: Any
    ) -> Vulnerability | None:
        with self._lock:
            task = self._tasks.get(task_id)
            if task is None:
                return None
            for finding in task.vulnerabilities:
                if finding.id == vuln_id:
                    for key, value in changes.items():
                        setattr(finding, key, value)
                    self._persist()
                    return finding
            return None

    def get_vulnerability(self, task_id: str, vuln_id: str) -> Vulnerability | None:
        with self._lock:
            task = self._tasks.get(task_id)
            if task is None:
                return None
            for finding in task.vulnerabilities:
                if finding.id == vuln_id:
                    return finding
            return None

    def set_attack_paths(self, task_id: str, paths: list[AttackPath]) -> None:
        with self._lock:
            task = self._tasks.get(task_id)
            if task is None:
                return
            task.attack_paths = paths
            self._persist()

    def set_report_paths(self, task_id: str, paths: dict[str, str]) -> None:
        with self._lock:
            task = self._tasks.get(task_id)
            if task is None:
                return
            task.report_paths = paths
            self._persist()

    def register_session(self, session_id: str, session: Any) -> None:
        with self._lock:
            self._sessions[session_id] = session

    def get_session(self, session_id: str) -> Any | None:
        with self._lock:
            return self._sessions.get(session_id)

    def remove_session(self, session_id: str) -> None:
        with self._lock:
            self._sessions.pop(session_id, None)


STATE = StateStore()
