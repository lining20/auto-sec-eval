"""侦察阶段依赖提取测试：清单文件 + import 扫描兜底。"""
import unittest

from app.ingress.detector import detect


class DetectDependenciesTest(unittest.TestCase):
    def test_pyproject_and_import_scan(self):
        """pyproject + 源码 import 都能提取，标准库与版本号被正确处理。"""
        files = {
            "pyproject.toml": (
                b'[project]\ndependencies = ["fastapi>=0.100", "sqlalchemy==2.0", "pydantic-settings"]\n'
            ),
            "app/main.py": b"from fastapi import FastAPI\nimport redis\nfrom sqlalchemy import text\nimport os\n",
        }
        info = detect(files)
        self.assertIn("fastapi", info.dependencies)
        self.assertIn("sqlalchemy", info.dependencies)
        self.assertIn("redis", info.dependencies)
        self.assertIn("pydantic-settings", info.dependencies)
        self.assertNotIn("os", info.dependencies)  # 标准库被排除
        self.assertFalse(any("==" in d or ">=" in d for d in info.dependencies))  # 版本号被剥离

    def test_uv_lock_and_pipfile(self):
        """uv.lock 与 Pipfile 的依赖也能提取。"""
        files = {
            "uv.lock": b'[[package]]\nname = "httpx"\nversion = "0.27"\n',
            "Pipfile": b'[packages]\nrequests = "*"\n',
            "app.py": b"import os\n",
        }
        info = detect(files)
        self.assertIn("httpx", info.dependencies)
        self.assertIn("requests", info.dependencies)
        self.assertNotIn("os", info.dependencies)

    def test_no_manifest_import_fallback(self):
        """没有任何清单文件时，import 扫描兜底仍拿到第三方依赖。"""
        files = {
            "core.py": b"import pymysql\nfrom redis import Redis\nimport json\n",
        }
        info = detect(files)
        self.assertIn("pymysql", info.dependencies)
        self.assertIn("redis", info.dependencies)
        self.assertNotIn("json", info.dependencies)


if __name__ == "__main__":
    unittest.main()
