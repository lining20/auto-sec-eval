"""本地演示级密钥保护与会话签名。

主密钥来自环境变量（默认 SEC_EVAL_MASTER_KEY），未设置时生成到 data/.master_key
并设置 0600 权限。加密采用 HMAC-SHA256 计数器模式派生的流密钥 + HMAC 校验，
用于防止 API key 在配置文件中明文可见；这不是硬件级密钥管理，生产环境应接入 KMS。
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets
from pathlib import Path

from app.core.config import DATA_DIR, load_config

_SALT = b"sec-eval-master-v1"
_MASKED = "__masked__"


def is_masked(value: object) -> bool:
    return isinstance(value, str) and value.strip() == _MASKED


def mask_secret(value: str) -> str:
    """只保留前缀和后缀，用于前端回显，绝不返回完整 key。"""
    if not value:
        return ""
    if len(value) <= 8:
        return value[:2] + "****" + value[-2:]
    return value[:3] + "****" + value[-4:]


def _master_key() -> bytes:
    config = load_config()["auth"]
    env_name = str(config.get("master_key_env") or "SEC_EVAL_MASTER_KEY")
    raw = os.environ.get(env_name, "").strip()
    if not raw:
        key_path = DATA_DIR / ".master_key"
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        if key_path.exists():
            raw = key_path.read_text(encoding="utf-8").strip()
        else:
            raw = secrets.token_hex(32)
            key_path.write_text(raw, encoding="utf-8")
            try:
                key_path.chmod(0o600)
            except OSError:
                pass
    return hashlib.scrypt(raw.encode("utf-8"), salt=_SALT, n=2**14, r=8, p=1, dklen=32)


def _keystream(key: bytes, nonce: bytes, length: int) -> bytes:
    blocks: list[bytes] = []
    counter = 0
    produced = 0
    while produced < length:
        blocks.append(hmac.new(key, nonce + counter.to_bytes(8, "big"), hashlib.sha256).digest())
        produced += 32
        counter += 1
    return b"".join(blocks)[:length]


def seal(value: str) -> str:
    """加密字符串，返回 URL-safe base64 文本。"""
    key = _master_key()
    nonce = os.urandom(12)
    plain = value.encode("utf-8")
    cipher = bytes(a ^ b for a, b in zip(plain, _keystream(key, nonce, len(plain))))
    tag = hmac.new(key, nonce + cipher, hashlib.sha256).digest()
    return base64.urlsafe_b64encode(nonce + tag + cipher).decode("ascii")


def unseal(token: str) -> str:
    """解密；格式或校验失败时抛 ValueError。"""
    try:
        raw = base64.urlsafe_b64decode(token.encode("ascii"))
    except Exception as exc:  # noqa: BLE001
        raise ValueError("密钥密文格式错误") from exc
    if len(raw) < 44:
        raise ValueError("密钥密文长度不足")
    nonce, tag, cipher = raw[:12], raw[12:44], raw[44:]
    key = _master_key()
    expected = hmac.new(key, nonce + cipher, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected):
        raise ValueError("密钥密文校验失败")
    plain = bytes(a ^ b for a, b in zip(cipher, _keystream(key, nonce, len(cipher))))
    return plain.decode("utf-8")


def sign(payload: bytes) -> str:
    """给会话载荷签名。"""
    digest = hmac.new(_master_key(), payload, hashlib.sha256).digest()
    return base64.urlsafe_b64encode(payload).decode("ascii") + "." + base64.urlsafe_b64encode(digest).decode("ascii")


def verify(token: str) -> bytes | None:
    """校验签名并返回原始载荷，失败返回 None。"""
    try:
        encoded, signature = token.split(".", 1)
        payload = base64.urlsafe_b64decode(encoded.encode("ascii"))
        expected = hmac.new(_master_key(), payload, hashlib.sha256).digest()
        given = base64.urlsafe_b64decode(signature.encode("ascii"))
    except Exception:  # noqa: BLE001
        return None
    return payload if hmac.compare_digest(expected, given) else None
