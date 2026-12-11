"""报告内容测试。"""

from __future__ import annotations

import unittest

from app.reporting.builder import risk_summary
from app.reporting.markdown import build_markdown
from app.core.models import Vulnerability


class ReportTests(unittest.TestCase):
    def test_markdown_sections(self) -> None:
        from app.core.models import Project, AssessmentTask, StageState

        project = Project(id="p1", name="报告测试", source_type="builtin", source_ref="x", target_key="x", status="completed", created_at=0, updated_at=0)
        task = AssessmentTask(
            id="t1",
            project_id="p1",
            status="completed",
            stages=[StageState(name=name, status="completed") for name in ("recon", "code_audit", "poc_verify", "exploit_chain", "report_gen")],
        )
        task.vulnerabilities.append(
            Vulnerability(
                id="V-001", project_id="p1", title="SQL 注入", category="sqli",
                severity="high", cvss=8.1, verified=True, file="db.py", line=12,
                source="request", taint_path=["request", "execute"], sink="execute",
                poc_request="probe", poc_response="marker", patch_diff="--- a/db.py\n+++ b/db.py\n",
            )
        )
        text = build_markdown(project, task)
        for section in ("1. 项目概况", "2. 安全评分", "3. 漏洞清单", "4. 多步攻击路径", "5. 安全整改建议"):
            self.assertIn(section, text)
        self.assertIn("V-001", text)
        self.assertIn("Verified", text)
        self.assertEqual(risk_summary(task.vulnerabilities)["level"], "高危")


if __name__ == "__main__":
    unittest.main()
