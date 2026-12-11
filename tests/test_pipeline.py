"""端到端流水线测试：两个靶场 + 停止语义。"""

from __future__ import annotations

import time
import unittest

from app.agents.orchestrator import start_task, stop_task
from app.core.config import DATA_DIR
from app.core.state import STATE

TIMEOUT_SECONDS = 60


def wait_for(task_id: str) -> None:
    deadline = time.monotonic() + TIMEOUT_SECONDS
    while time.monotonic() < deadline:
        task = STATE.get_task(task_id)
        if task and task.status in {"completed", "failed", "stopped"}:
            return
        time.sleep(0.1)
    raise AssertionError("任务在超时时间内未结束")


class PipelineTests(unittest.TestCase):
    def run_target(self, target_key: str) -> object:
        _project, task = STATE.create_project("测试-" + target_key, "builtin", target_key, target_key)
        self.assertTrue(start_task(task.id))
        wait_for(task.id)
        return STATE.get_task(task.id)

    def test_shop_end_to_end(self) -> None:
        task = self.run_target("vulnerable_shop")
        self.assertEqual(task.status, "completed")
        self.assertEqual([stage.status for stage in task.stages], ["completed"] * 5)
        verified = {item.category for item in task.vulnerabilities if item.verified}
        self.assertTrue({"sqli", "upload", "rce"}.issubset(verified))
        self.assertTrue(task.attack_paths)
        self.assertGreaterEqual(len(task.attack_paths[0].nodes), 3)
        self.assertTrue(task.report_paths)
        for relative in task.report_paths.values():
            self.assertTrue((DATA_DIR / relative.lstrip("/")).is_file())

    def test_user_center_end_to_end(self) -> None:
        task = self.run_target("user_center")
        self.assertEqual(task.status, "completed")
        verified = {item.category for item in task.vulnerabilities if item.verified}
        self.assertIn("idor", verified)
        self.assertIn("leak", verified)
        self.assertTrue(task.attack_paths)

    def test_stop_keeps_task_terminal_state(self) -> None:
        _project, task = STATE.create_project("停止测试", "builtin", "vulnerable_shop", "vulnerable_shop")
        self.assertTrue(start_task(task.id))
        self.assertTrue(stop_task(task.id))
        wait_for(task.id)
        final = STATE.get_task(task.id)
        self.assertEqual(final.status, "stopped")


if __name__ == "__main__":
    unittest.main()
