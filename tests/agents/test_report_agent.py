"""报告生成 Agent / 报告阶段单元测试。"""

from __future__ import annotations

import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from app.core.models import (
    AssessmentTask,
    AttackEdge,
    AttackNode,
    AttackPath,
    Project,
    SourceInfo,
    StageState,
    Vulnerability,
)
from app.reporting.builder import priority_actions, risk_summary
from app.reporting.html import save_reports
from app.reporting.markdown import build_markdown


def build_fixture() -> tuple[Project, AssessmentTask]:
    now = time.time()
    project = Project(
        id="p1",
        name="报告 Agent 测试",
        source_type="builtin",
        source_ref="vulnerable_shop",
        target_key="vulnerable_shop",
        status="completed",
        created_at=now,
        updated_at=now,
        tech_stack=SourceInfo(
            kind="source-tree",
            language="Python",
            framework="Flask",
            dependencies=["flask==3.0.0"],
            total_files=5,
            total_loc=120,
        ),
    )
    task = AssessmentTask(
        id="t1",
        project_id="p1",
        status="completed",
        stages=[StageState(name=name, status="completed") for name in
                ("recon", "code_audit", "poc_verify", "exploit_chain", "report_gen")],
        started_at=now,
        finished_at=now + 2,
        sandbox_backend="fake-sandbox",
        agent_mode="deterministic",
        llm_summary="模型摘要：发现 1 个已验证高危漏洞。",
    )
    task.vulnerabilities.append(
        Vulnerability(
            id="V-001",
            project_id="p1",
            title="SQL 注入",
            category="sqli",
            severity="high",
            cvss=8.1,
            verified=True,
            file="db.py",
            line=7,
            source="request.args.get",
            taint_path=["request.args.get", "sql", "cursor.execute"],
            sink="cursor.execute",
            poc_request="1' UNION SELECT 'POC_SQLI_OK','admin'--",
            poc_response="[('POC_SQLI_OK', 'admin')]",
            poc_detail="沙箱返回预期特征，验证成功",
            patch_diff="--- a/db.py\n+++ b/db.py\n@@ -5 +5 @@\n- cursor.execute(sql)\n+ 参数化查询\n",
        )
    )
    task.attack_paths.append(
        AttackPath(
            id="AP-1",
            name="注入取凭证 → 命令执行",
            nodes=[
                AttackNode("N1", "SQL 注入读取凭证", "vulnerability", "V-001"),
                AttackNode("N2", "宿主机命令执行", "goal"),
            ],
            edges=[AttackEdge("N1", "N2", "直接利用")],
            impact="攻击者可获得后台权限并进一步控制执行环境",
        )
    )
    return project, task


class ReportAgentTests(unittest.TestCase):
    def test_markdown_contains_evidence_and_attack_path(self) -> None:
        project, task = build_fixture()

        text = build_markdown(project, task)

        for section in (
            "1. 项目概况与执行信息",
            "2. 安全评分与风险大盘",
            "3. 漏洞清单",
            "4. 多步攻击路径推演",
            "5. 安全整改建议",
        ):
            self.assertIn(section, text)
        self.assertIn("模型摘要：发现 1 个已验证高危漏洞。", text)
        self.assertIn("V-001", text)
        self.assertIn("POC_SQLI_OK", text)
        self.assertIn("参数化查询", text)
        self.assertIn("注入取凭证 → 命令执行", text)

    def test_risk_summary_and_priority_actions(self) -> None:
        _project, task = build_fixture()

        summary = risk_summary(task.vulnerabilities)
        self.assertEqual(summary["total"], 1)
        self.assertEqual(summary["verified_total"], 1)
        self.assertEqual(summary["level"], "高危")
        actions = priority_actions(task.vulnerabilities)
        self.assertEqual(len(actions), 1)
        self.assertIn("动态已验证", actions[0])

    def test_save_reports_writes_markdown_html_and_print_version(self) -> None:
        project, task = build_fixture()
        with tempfile.TemporaryDirectory() as tmp:
            with patch("app.reporting.html.DATA_DIR", Path(tmp)):
                paths = save_reports(project, task)

            self.assertEqual(set(paths), {"md", "html", "pdf"})
            for relative in paths.values():
                self.assertTrue((Path(tmp) / relative).is_file())

            html = (Path(tmp) / paths["html"]).read_text(encoding="utf-8")
            pdf_html = (Path(tmp) / paths["pdf"]).read_text(encoding="utf-8")
            self.assertIn("自动化安全评估报告", html)
            self.assertIn("POC_SQLI_OK", html)
            self.assertIn("window.print()", pdf_html)
            self.assertIn("@media print", pdf_html)


if __name__ == "__main__":
    unittest.main()
