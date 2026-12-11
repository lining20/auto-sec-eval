"""攻击推演 Agent 单元测试。"""

from __future__ import annotations

import unittest

from app.agents import chain
from app.core.models import Vulnerability
from app.core.state import STATE
from tests.agents.harness import (
    FakeSandbox,
    event_types,
    isolated_state,
    make_context,
    sample_tech,
)


def vuln(identifier: str, category: str, *, verified: bool = True) -> Vulnerability:
    return Vulnerability(
        id=identifier,
        project_id="p",
        title=category,
        category=category,
        severity="high",
        cvss=8.1,
        verified=verified,
        file="db.py",
        line=7,
        source="request",
        taint_path=["request", "sink"],
        sink="sink",
    )


class ChainAgentTests(unittest.TestCase):
    def setUp(self) -> None:
        self._state = isolated_state()
        self._state.__enter__()
        self.addCleanup(self._state.__exit__, None, None, None)
        self.ctx, _project, self.task = make_context(
            files={"db.py": b"pass\n"},
            tech=sample_tech(),
            sandbox=FakeSandbox(),
        )

    def test_builds_combined_attack_path_from_verified_findings(self) -> None:
        findings = [
            vuln("V-1", "sqli"),
            vuln("V-2", "upload"),
            vuln("V-3", "rce"),
        ]

        paths = chain.run(self.ctx, findings)

        self.assertEqual(len(paths), 1)
        path = paths[0]
        self.assertIn("注入取凭证", path.name)
        self.assertIn("命令执行", path.name)
        self.assertEqual(len(path.nodes), 4)
        self.assertEqual(len(path.edges), 3)
        self.assertTrue(path.impact)
        self.assertEqual(STATE.get_task(self.task.id).attack_paths, paths)
        self.assertIn("attack_path", event_types(self.task.id))

    def test_builds_idor_and_leak_chain(self) -> None:
        paths = chain.build_paths([vuln("V-1", "idor"), vuln("V-2", "leak")])

        self.assertEqual(len(paths), 1)
        self.assertEqual(len(paths[0].nodes), 2)
        self.assertEqual(len(paths[0].edges), 1)

    def test_unverified_findings_are_not_used_as_chain_nodes(self) -> None:
        findings = [
            vuln("V-1", "sqli"),
            vuln("V-2", "upload"),
            vuln("V-3", "rce"),
            vuln("V-4", "idor", verified=False),
        ]

        paths = chain.build_paths(findings)

        self.assertEqual(len(paths), 1)
        linked_ids = {node.vulnerability_id for node in paths[0].nodes}
        self.assertIn("V-1", linked_ids)
        self.assertIn("V-2", linked_ids)
        self.assertIn("V-3", linked_ids)
        self.assertNotIn("V-4", linked_ids)

    def test_no_paths_when_nothing_is_verified(self) -> None:
        paths = chain.run(
            self.ctx,
            [vuln("V-1", "sqli", verified=False), vuln("V-2", "rce", verified=False)],
        )

        self.assertEqual(paths, [])
        logs = [entry.message for entry in STATE.get_task(self.task.id).logs]
        self.assertTrue(any("没有足够证据组装多步攻击链" in message for message in logs))


if __name__ == "__main__":
    unittest.main()
