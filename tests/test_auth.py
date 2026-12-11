"""账号体系与密钥加密测试。"""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from app.core import auth
from app.core.crypto import mask_secret, seal, unseal


class CryptoTests(unittest.TestCase):
    def test_seal_unseal(self) -> None:
        token = seal("sk-deepseek-test-key")
        self.assertNotIn("deepseek", token)
        self.assertEqual(unseal(token), "sk-deepseek-test-key")

    def test_mask_secret(self) -> None:
        masked = mask_secret("sk-1234567890abcd")
        self.assertTrue(masked.startswith("sk-"))
        self.assertTrue(masked.endswith("abcd"))
        self.assertNotIn("1234567890", masked)


class AuthTests(unittest.TestCase):
    def test_password_and_profile(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            user_path = Path(temp) / "users.json"
            with patch.object(auth, "USER_PATH", user_path), patch.dict(
                os.environ, {"SEC_EVAL_MASTER_KEY": "unit-test-master-key"}
            ):
                auth._persist({})
                created = auth.create_user("alice", "secret-123", "auditor")
                user = auth.authenticate("alice", "secret-123")
                self.assertIsNotNone(user)
                self.assertEqual(user.id, created.id)
                self.assertIsNone(auth.authenticate("alice", "wrong"))

                profile = auth.update_llm(
                    created.id,
                    {
                        "api_key": "sk-abcdefghijklmnop",
                        "model": "deepseek-reasoner",
                        "base_url": "https://api.deepseek.com/v1",
                    },
                )
                self.assertTrue(profile["has_key"])
                self.assertNotIn("abcdefghijklmnop", profile["api_key"])
                self.assertEqual(profile["model"], "deepseek-reasoner")

                # 掩码回传不得覆盖真实 key
                auth.update_llm(created.id, {"api_key": "__masked__"})
                self.assertEqual(auth.get_user(created.id).llm.api_key(), "sk-abcdefghijklmnop")

                session = auth.create_session(created.id)
                self.assertEqual(auth.session_user(session).id, created.id)


if __name__ == "__main__":
    unittest.main()
