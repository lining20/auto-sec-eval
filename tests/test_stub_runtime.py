"""PoC 虚拟运行时桩测试：验证依赖注入与标记透传判定。"""
from __future__ import annotations

import re
import unittest
from pathlib import Path


def _load_stub_source() -> dict:
    """从 poc.py 提取 _STUB_SOURCE 并在隔离命名空间执行。"""
    src = (Path(__file__).resolve().parents[1] / "app" / "agents" / "poc.py").read_text(
        encoding="utf-8"
    )
    match = re.search(r"_STUB_SOURCE = r'''(.*?)'''", src, re.DOTALL)
    assert match, "未找到 _STUB_SOURCE"
    ns: dict = {"__name__": "_bootstrap_test"}
    exec(compile(match.group(1), "_bootstrap.py", "exec"), ns)
    return ns


class StubRuntimeTest(unittest.TestCase):
    def test_install_stubs_injects_missing(self):
        ns = _load_stub_source()
        installed = ns["install_stubs"](["sqlalchemy", "fastapi"])
        self.assertIn("sqlalchemy", installed)
        self.assertIn("fastapi", installed)

    def test_sqli_concatenation_is_verified(self):
        """字符串拼接使标记进入 SQL 文本 -> fetchall 返回标记行 -> Verified。"""
        ns = _load_stub_source()
        ns["install_stubs"](["sqlalchemy"])
        from sqlalchemy import create_engine, text

        engine = create_engine("sqlite://")
        with engine.connect() as conn:
            sql = "SELECT * FROM orders WHERE id = '" + "1' UNION SELECT 'POC_SQLI_OK','admin'--" + "'"
            rows = conn.execute(text(sql)).fetchall()
        self.assertTrue(any("POC_SQLI_OK" in str(row) for row in rows))

    def test_parameterized_query_not_verified(self):
        """参数化查询标记只在参数里、不进 SQL 文本 -> 不返回标记 -> 不误报。"""
        ns = _load_stub_source()
        ns["install_stubs"](["sqlalchemy"])
        from sqlalchemy import create_engine, text

        engine = create_engine("sqlite://")
        with engine.connect() as conn:
            rows = conn.execute(
                text("SELECT * FROM orders WHERE id = :id"),
                {"id": "1' POC_SQLI_OK"},
            ).fetchall()
        self.assertFalse(any("POC_SQLI_OK" in str(row) for row in rows))

    def test_orm_submodule_import_ok(self):
        """from sqlalchemy.orm import sessionmaker 不应报 not a package。"""
        ns = _load_stub_source()
        ns["install_stubs"](["sqlalchemy"])
        from sqlalchemy.orm import sessionmaker  # noqa: F401

        self.assertTrue(True)


if __name__ == "__main__":
    unittest.main()
