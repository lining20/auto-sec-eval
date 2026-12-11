"""静态审计 Agent 单元测试。"""

from __future__ import annotations

import unittest

from app.agents import code_audit
from app.core.state import STATE
from tests.agents.harness import (
    FakeSandbox,
    event_types,
    isolated_state,
    make_context,
    sample_tech,
)


VULNERABLE_SOURCE = b'''from flask import request


def order(cursor):
    order_id = request.args.get("id")
    sql = "SELECT * FROM orders WHERE id = " + order_id
    cursor.execute(sql)
    return "ok"
'''

SANITIZED_SOURCE = b'''from flask import request


def order(cursor):
    order_id = int(request.args.get("id"))
    cursor.execute("SELECT * FROM orders WHERE id = ?", (order_id,))
    return "ok"
'''


class CodeAuditAgentTests(unittest.TestCase):
    def setUp(self) -> None:
        self._state = isolated_state()
        self._state.__enter__()
        self.addCleanup(self._state.__exit__, None, None, None)

    def _context(self, source: bytes):
        return make_context(
            files={"db.py": source},
            tech=sample_tech(),
            sandbox=FakeSandbox(),
        )

    def test_creates_unverified_finding_with_taint_path_and_patch(self) -> None:
        ctx, project, task = self._context(VULNERABLE_SOURCE)

        findings = code_audit.run(ctx)

        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertEqual(finding.id, f"{project.id[:4].upper()}-001")
        self.assertEqual(finding.category, "sqli")
        self.assertEqual(finding.file, "db.py")
        self.assertEqual(finding.line, 7)
        self.assertEqual(finding.function, "order")
        self.assertIn("sql", finding.source)
        self.assertIn("cursor.execute", finding.source)
        self.assertEqual(finding.taint_path, ["sql", "cursor.execute"])
        self.assertFalse(finding.verified)

        persisted = STATE.get_task(task.id).vulnerabilities
        self.assertEqual(len(persisted), 1)
        self.assertEqual(persisted[0].severity, "high")
        self.assertEqual(persisted[0].cvss, 8.1)
        self.assertIn("--- a/db.py", persisted[0].patch_diff)
        self.assertIn("+++ b/db.py", persisted[0].patch_diff)
        self.assertIn("参数化查询", persisted[0].patch_diff)

    def test_emits_summary_and_finding_events(self) -> None:
        ctx, _project, task = self._context(VULNERABLE_SOURCE)

        code_audit.run(ctx)

        logs = [entry.message for entry in STATE.get_task(task.id).logs]
        self.assertTrue(any("污点分析完成" in message for message in logs))
        self.assertTrue(
            any("SQL 注入" in message and "Unverified" in message for message in logs)
        )

        types = event_types(task.id)
        self.assertIn("finding_summary", types)
        self.assertIn("vulnerability", types)

    def test_sanitized_flow_is_not_reported(self) -> None:
        ctx, _project, task = self._context(SANITIZED_SOURCE)

        findings = code_audit.run(ctx)

        self.assertEqual(findings, [])
        self.assertEqual(STATE.get_task(task.id).vulnerabilities, [])
        logs = [entry.message for entry in STATE.get_task(task.id).logs]
        self.assertTrue(any("发现 0 个疑似风险点" in message for message in logs))


if __name__ == "__main__":
    unittest.main()
