"""PoC 验证 Agent 单元测试：用假沙箱覆盖三态判定。"""

from __future__ import annotations

import json
import unittest

from app.agents import poc
from app.core.models import Vulnerability
from app.core.state import STATE
from app.sandbox_adapter.protocol import SandboxResult
from tests.agents.harness import (
    FakeSandbox,
    event_types,
    isolated_state,
    make_context,
    sample_tech,
)


SOURCE = b'''from flask import request


def order(cursor):
    order_id = request.args.get("id")
    sql = "SELECT * FROM orders WHERE id = " + order_id
    cursor.execute(sql)
    return "ok"
'''


def probe_result(verified: bool, response: str, error_type: str = "") -> SandboxResult:
    payload = {
        "verified": verified,
        "request": "probe",
        "response": response,
        "error_type": error_type,
    }
    return SandboxResult(
        argv=[],
        exit_code=0,
        stdout=json.dumps(payload),
        stderr="",
        duration_ms=0,
    )


def make_vuln(identifier: str) -> Vulnerability:
    return Vulnerability(
        id=identifier,
        project_id="p",
        title="SQL 注入",
        category="sqli",
        severity="high",
        cvss=8.1,
        verified=False,
        file="db.py",
        line=7,
        source="request.args.get",
        taint_path=["request.args.get", "sql", "cursor.execute"],
        sink="cursor.execute",
        function="order",
    )


class PoCAgentTests(unittest.TestCase):
    def setUp(self) -> None:
        self._state = isolated_state()
        self._state.__enter__()
        self.addCleanup(self._state.__exit__, None, None, None)

        self.sandbox = FakeSandbox(
            results=[
                probe_result(True, "POC_SQLI_OK"),
                probe_result(False, "ModuleNotFoundError: No module named flask", "ModuleNotFoundError"),
                probe_result(False, "no marker"),
            ]
        )
        self.ctx, _project, self.task = make_context(
            files={"db.py": SOURCE},
            tech=sample_tech(),
            sandbox=self.sandbox,
        )
        self.vulns = [make_vuln("V-001"), make_vuln("V-002"), make_vuln("V-003")]
        STATE.set_vulnerabilities(self.task.id, self.vulns)
        self.updated = {item.id: item for item in poc.run(self.ctx, self.vulns)}

    def persisted(self, identifier: str) -> Vulnerability:
        finding = STATE.get_vulnerability(self.task.id, identifier)
        assert finding is not None
        return finding

    def test_three_verification_states(self) -> None:
        verified = self.persisted("V-001")
        self.assertTrue(verified.verified)
        self.assertFalse(verified.static_confirmed)
        self.assertEqual(verified.status, "Verified")
        self.assertEqual(verified.severity, "high")
        self.assertIn("POC_SQLI_OK", verified.poc_response)

        static = self.persisted("V-002")
        self.assertFalse(static.verified)
        self.assertTrue(static.static_confirmed)
        self.assertEqual(static.status, "StaticConfirmed")
        self.assertEqual(static.severity, "high")
        self.assertIn("静态确认", static.poc_detail)

        unverified = self.persisted("V-003")
        self.assertFalse(unverified.verified)
        self.assertFalse(unverified.static_confirmed)
        self.assertEqual(unverified.status, "Unverified")
        self.assertEqual(unverified.severity, "medium")
        self.assertIn("未命中预期特征", unverified.poc_detail)

    def test_probes_are_written_and_executed_in_sandbox(self) -> None:
        self.assertEqual(len(self.sandbox.calls), 3)
        for call in self.sandbox.calls:
            self.assertIn("-B", call["argv"])
            self.assertEqual(call["env"]["PYTHONDONTWRITEBYTECODE"], "1")
        self.assertIn("stubs/_bootstrap.py", self.sandbox.files)
        for identifier in ("V-001", "V-002", "V-003"):
            self.assertIn(f"poc/{identifier}.py", self.sandbox.files)

    def test_summary_and_events(self) -> None:
        logs = [entry.message for entry in STATE.get_task(self.task.id).logs]
        self.assertTrue(
            any(
                "验证完成：1 个 Verified（动态实测）、1 个静态确认" in message
                for message in logs
            )
        )
        types = event_types(self.task.id)
        self.assertIn("verification", types)
        self.assertIn("verification_summary", types)


if __name__ == "__main__":
    unittest.main()
