"""环境侦察 Agent 单元测试。"""

from __future__ import annotations

import unittest

from app.agents import recon
from app.core.state import STATE
from tests.agents.harness import (
    FakeSandbox,
    event_types,
    isolated_state,
    make_context,
    sample_files,
    sample_tech,
)


class ReconAgentTests(unittest.TestCase):
    def setUp(self) -> None:
        self._state = isolated_state()
        self._state.__enter__()
        self.addCleanup(self._state.__exit__, None, None, None)

        self.ctx, self.project, self.task = make_context(
            files=sample_files(),
            tech=sample_tech(warnings=["依赖清单已识别"]),
            sandbox=FakeSandbox(),
        )

    def test_writes_tech_stack_to_project(self) -> None:
        recon.run(self.ctx)

        project = STATE.get_project(self.project.id)
        self.assertIsNotNone(project)
        assert project is not None
        self.assertEqual(project.tech_stack.language, "Python")
        self.assertEqual(project.tech_stack.framework, "Flask")
        self.assertIn("flask==3.0.0", project.tech_stack.dependencies)
        self.assertEqual(project.tech_stack.total_files, 3)
        self.assertEqual(project.tech_stack.total_loc, 4)

    def test_emits_recon_and_sandbox_events(self) -> None:
        recon.run(self.ctx)

        messages = [entry.message for entry in STATE.get_task(self.task.id).logs]
        self.assertTrue(any("识别到 Python / Flask" in message for message in messages))
        self.assertTrue(any("沙箱后端：fake-sandbox" in message for message in messages))
        self.assertTrue(any("依赖清单已识别" in message for message in messages))

        types = event_types(self.task.id)
        self.assertIn("recon", types)
        self.assertIn("sandbox", types)

    def test_missing_tech_stack_raises(self) -> None:
        ctx, _project, task = make_context(
            files=sample_files(),
            tech=None,
            sandbox=FakeSandbox(),
        )

        with self.assertRaises(RuntimeError):
            recon.run(ctx)

        messages = [entry.message for entry in STATE.get_task(task.id).logs]
        self.assertTrue(any("缺少技术栈识别结果" in message for message in messages))


if __name__ == "__main__":
    unittest.main()
