"""攻击路径推演 Agent：基于已验证漏洞组装有向无环图。"""

from __future__ import annotations

import uuid

from app.agents.base import AgentContext, emit
from app.core.models import AttackEdge, AttackNode, AttackPath, Vulnerability
from app.core.state import STATE


def _node(label: str, kind: str, vulnerability_id: str | None = None, detail: str = "") -> AttackNode:
    return AttackNode(
        id=uuid.uuid4().hex[:8],
        label=label,
        kind=kind,
        vulnerability_id=vulnerability_id,
        detail=detail,
    )


def build_paths(vulnerabilities: list[Vulnerability]) -> list[AttackPath]:
    """按资产权限跃迁规则串联漏洞，只使用已验证节点作为攻击起点。"""
    by_category: dict[str, list[Vulnerability]] = {}
    for finding in vulnerabilities:
        if finding.verified:
            by_category.setdefault(finding.category, []).append(finding)
    paths: list[AttackPath] = []

    sqli = by_category.get("sqli", [])
    upload = by_category.get("upload", [])
    rce = by_category.get("rce", [])
    if sqli and (upload or rce):
        n1 = _node("SQL 注入读取凭证", "vulnerability", sqli[0].id, sqli[0].title)
        n2 = _node("管理员凭证", "asset", detail="从订单表拼接查询获取管理员会话")
        nodes = [n1, n2]
        edges = [AttackEdge(n1.id, n2.id, "提取凭证")]
        if upload:
            n3 = _node("后台任意文件上传", "vulnerability", upload[0].id, upload[0].title)
            nodes.append(n3)
            edges.append(AttackEdge(n2.id, n3.id, "进入后台"))
        else:
            n3 = None
        n4 = _node("宿主机命令执行", "goal", rce[0].id if rce else None, "获得执行权")
        nodes.append(n4)
        edges.append(AttackEdge((n3 or n2).id, n4.id, "解析恶意文件"))
        paths.append(
            AttackPath(
                id=uuid.uuid4().hex[:8],
                name="注入取凭证 → 后台上传 → 命令执行",
                nodes=nodes,
                edges=edges,
                impact="攻击者可获得后台权限并进一步控制宿主机执行环境",
            )
        )

    idor = by_category.get("idor", [])
    leak = by_category.get("leak", [])
    if idor and leak:
        n1 = _node("平行越权 IDOR", "vulnerability", idor[0].id, idor[0].title)
        n2 = _node("敏感数据泄露", "vulnerability", leak[0].id, leak[0].title)
        paths.append(
            AttackPath(
                id=uuid.uuid4().hex[:8],
                name="越权遍历 → 敏感数据泄露",
                nodes=[n1, n2],
                edges=[AttackEdge(n1.id, n2.id, "遍历用户标识")],
                impact="未授权遍历用户标识可批量获取他人敏感资料",
            )
        )
    elif idor:
        n1 = _node("平行越权 IDOR", "vulnerability", idor[0].id, idor[0].title)
        n2 = _node("他人账户数据", "goal", detail="可遍历用户标识读取他人资料")
        paths.append(
            AttackPath(
                id=uuid.uuid4().hex[:8],
                name="越权访问链路",
                nodes=[n1, n2],
                edges=[AttackEdge(n1.id, n2.id, "绕过授权")],
                impact="未授权读取他人账户数据",
            )
        )

    if not paths and vulnerabilities:
        verified = [item for item in vulnerabilities if item.verified]
        if verified:
            n1 = _node(verified[0].title, "vulnerability", verified[0].id)
            n2 = _node("目标资产受影响", "goal")
            paths.append(
                AttackPath(
                    id=uuid.uuid4().hex[:8],
                    name="单点漏洞利用链",
                    nodes=[n1, n2],
                    edges=[AttackEdge(n1.id, n2.id, "直接利用")],
                    impact="单点漏洞可影响目标资产",
                )
            )
    return paths


def run(ctx: AgentContext, vulnerabilities: list[Vulnerability]) -> list[AttackPath]:
    stage = "exploit_chain"
    paths = build_paths(vulnerabilities)
    STATE.set_attack_paths(ctx.task_id, paths)
    for path in paths:
        emit(
            ctx,
            stage,
            "info",
            f"生成攻击路径：{path.name}（{len(path.nodes)} 个节点）",
            detail={"id": path.id, "nodes": len(path.nodes), "edges": len(path.edges)},
            event_type="attack_path",
        )
    if not paths:
        emit(ctx, stage, "warning", "没有足够证据组装多步攻击链")
    return paths
