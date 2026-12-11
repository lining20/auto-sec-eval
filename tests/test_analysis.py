"""静态分析、补丁与攻击链单元测试。"""

from __future__ import annotations

import unittest

from app.analysis.patch import generate_patch
from app.analysis.taint import analyze
from app.agents.chain import build_paths
from app.core.models import Vulnerability
from app.ingress.archive import collect_source


class AnalysisTests(unittest.TestCase):
    def test_shop_findings(self) -> None:
        files, _ = collect_source("builtin", "", "vulnerable_shop")
        categories = {finding.category for finding in analyze(files, "T")}
        self.assertTrue({"sqli", "upload", "rce", "leak"}.issubset(categories))

    def test_user_center_findings(self) -> None:
        files, _ = collect_source("builtin", "", "user_center")
        categories = {finding.category for finding in analyze(files, "U")}
        self.assertIn("idor", categories)
        self.assertIn("leak", categories)

    def test_patch_diff(self) -> None:
        files, _ = collect_source("builtin", "", "vulnerable_shop")
        finding = next(item for item in analyze(files, "P") if item.category == "sqli")
        diff = generate_patch(finding, files)
        self.assertIn("--- a/", diff)
        self.assertIn("+++ b/", diff)
        self.assertIn("@@", diff)

    def test_attack_chain_dag(self) -> None:
        def vuln(identifier: str, category: str) -> Vulnerability:
            return Vulnerability(
                id=identifier,
                project_id="p",
                title=category,
                category=category,
                severity="high",
                cvss=8.1,
                verified=True,
                file="x.py",
                line=1,
                source="request",
                taint_path=["request"],
                sink="sink",
            )

        paths = build_paths(
            [vuln("1", "sqli"), vuln("2", "upload"), vuln("3", "rce")]
        )
        self.assertEqual(len(paths), 1)
        self.assertEqual(len(paths[0].nodes), 4)
        self.assertEqual(len(paths[0].edges), 3)
        node_ids = {node.id for node in paths[0].nodes}
        for edge in paths[0].edges:
            self.assertIn(edge.source, node_ids)
            self.assertIn(edge.target, node_ids)


if __name__ == "__main__":
    unittest.main()
