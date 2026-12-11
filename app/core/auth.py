"""本地账号体系。

首次启动若没有用户，会创建 admin 账号：密码来自环境变量
SEC_EVAL_ADMIN_PASSWORD；未设置则随机生成，只在创建时打印一次到控制台。
密码用 PBKDF2-HMAC-SHA256 加盐哈希，API key 用 crypto.seal 加密后落盘。
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from app.core.config import DATA_DIR, load_config
from app.core.crypto import is_masked, mask_secret, seal, sign, unseal, verify

USER_PATH = DATA_DIR / "users.json"
ROLES = {"auditor", "developer", "admin"}
_LOCK = threading.RLock()


@dataclass
class LLMProfile:
    base_url: str = "https://api.deepseek.com/v1"
    model: str = "deepseek-chat"
    api_key_enc: str = ""
    temperature: float = 0.1
    max_tokens: int = 2048

    def public(self) -> dict[str, Any]:
        key = ""
        if self.api_key_enc:
            try:
                key = mask_secret(unseal(self.api_key_enc))
            except ValueError:
                key = "****"
        return {
            "base_url": self.base_url,
            "model": self.model,
            "api_key": key,
            "has_key": bool(self.api_key_enc),
            "temperature": self.temperature,
            "max_tokens": self.max_tokens,
        }

    def api_key(self) -> str:
        if not self.api_key_enc:
            return ""
        try:
            return unseal(self.api_key_enc)
        except ValueError:
            return ""


@dataclass
class User:
    id: str
    username: str
    password_hash: str
    salt: str
    role: str = "auditor"
    created_at: float = field(default_factory=time.time)
    llm: LLMProfile = field(default_factory=LLMProfile)

    def public(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "username": self.username,
            "role": self.role,
            "created_at": self.created_at,
            "llm": self.llm.public(),
        }


def _hash_password(password: str, salt: str) -> str:
    return hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt.encode("utf-8"), 240_000
    ).hex()


def _load() -> dict[str, User]:
    if not USER_PATH.exists():
        return {}
    try:
        payload = json.loads(USER_PATH.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    users: dict[str, User] = {}
    for raw in payload.get("users", []):
        profile = raw.get("llm", {})
        users[raw["username"].lower()] = User(
            id=raw["id"],
            username=raw["username"],
            password_hash=raw["password_hash"],
            salt=raw["salt"],
            role=raw.get("role", "auditor"),
            created_at=raw.get("created_at", time.time()),
            llm=LLMProfile(
                base_url=profile.get("base_url", "https://api.deepseek.com/v1"),
                model=profile.get("model", "deepseek-chat"),
                api_key_enc=profile.get("api_key_enc", ""),
                temperature=profile.get("temperature", 0.1),
                max_tokens=profile.get("max_tokens", 2048),
            ),
        )
    return users


def _persist(users: dict[str, User]) -> None:
    payload = {
        "users": [
            {
                "id": user.id,
                "username": user.username,
                "password_hash": user.password_hash,
                "salt": user.salt,
                "role": user.role,
                "created_at": user.created_at,
                "llm": {
                    "base_url": user.llm.base_url,
                    "model": user.llm.model,
                    "api_key_enc": user.llm.api_key_enc,
                    "temperature": user.llm.temperature,
                    "max_tokens": user.llm.max_tokens,
                },
            }
            for user in users.values()
        ]
    }
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    tmp = USER_PATH.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    tmp.replace(USER_PATH)
    try:
        USER_PATH.chmod(0o600)
    except OSError:
        pass


def init_users() -> str:
    """确保至少有一个管理员；返回首次生成的临时密码（否则为空）。"""
    with _LOCK:
        users = _load()
        if users:
            return ""
        username = os.environ.get("SEC_EVAL_ADMIN_USER", "admin").strip() or "admin"
        password = os.environ.get("SEC_EVAL_ADMIN_PASSWORD", "").strip()
        generated = ""
        if not password:
            password = secrets.token_urlsafe(12)
            generated = password
        salt = secrets.token_hex(16)
        users[username.lower()] = User(
            id=uuid.uuid4().hex[:12],
            username=username,
            salt=salt,
            password_hash=_hash_password(password, salt),
            role="admin",
        )
        _persist(users)
        return generated


def authenticate(username: str, password: str) -> User | None:
    with _LOCK:
        user = _load().get(username.strip().lower())
        if user is None:
            # 防止用户名枚举时的时间差异
            _hash_password(password, "dummy-salt")
            return None
        expected = _hash_password(password, user.salt)
        return user if hmac.compare_digest(expected, user.password_hash) else None


def get_user(user_id: str) -> User | None:
    with _LOCK:
        for user in _load().values():
            if user.id == user_id:
                return user
        return None


def get_user_by_name(username: str) -> User | None:
    with _LOCK:
        return _load().get(username.strip().lower())


def list_users() -> list[dict[str, Any]]:
    with _LOCK:
        return [user.public() for user in sorted(_load().values(), key=lambda u: u.created_at)]


def create_user(username: str, password: str, role: str = "auditor") -> User:
    username = username.strip()
    if not username or not password:
        raise ValueError("用户名和密码不能为空")
    if role not in ROLES:
        raise ValueError("未知角色")
    with _LOCK:
        users = _load()
        if username.lower() in users:
            raise ValueError("用户名已存在")
        salt = secrets.token_hex(16)
        user = User(
            id=uuid.uuid4().hex[:12],
            username=username,
            salt=salt,
            password_hash=_hash_password(password, salt),
            role=role,
        )
        users[username.lower()] = user
        _persist(users)
        return user


def set_role(user_id: str, role: str) -> User:
    if role not in ROLES:
        raise ValueError("未知角色")
    with _LOCK:
        users = _load()
        for user in users.values():
            if user.id == user_id:
                user.role = role
                _persist(users)
                return user
        raise ValueError("用户不存在")


def update_llm(user_id: str, changes: dict[str, Any]) -> dict[str, Any]:
    with _LOCK:
        users = _load()
        for user in users.values():
            if user.id != user_id:
                continue
            llm = user.llm
            if "base_url" in changes:
                base_url = str(changes["base_url"]).strip()
                if not base_url.startswith(("http://", "https://")):
                    raise ValueError("base_url 必须是 http(s) 地址")
                llm.base_url = base_url
            if "model" in changes:
                llm.model = str(changes["model"]).strip() or "deepseek-chat"
            if "temperature" in changes:
                llm.temperature = max(0.0, min(2.0, float(changes["temperature"])))
            if "max_tokens" in changes:
                llm.max_tokens = max(256, min(32000, int(changes["max_tokens"])))
            key = changes.get("api_key")
            if key is not None and not is_masked(key):
                key = str(key).strip()
                llm.api_key_enc = seal(key) if key else ""
            _persist(users)
            return llm.public()
        raise ValueError("用户不存在")


def create_session(user_id: str) -> str:
    ttl = int(load_config()["auth"].get("session_ttl_seconds", 86400))
    payload = json.dumps(
        {"uid": user_id, "exp": time.time() + ttl}, separators=(",", ":")
    ).encode("utf-8")
    return sign(payload)


def session_user(token: str) -> User | None:
    payload = verify(token)
    if payload is None:
        return None
    try:
        data = json.loads(payload.decode("utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError):
        return None
    if float(data.get("exp", 0)) <= time.time():
        return None
    return get_user(str(data.get("uid", "")))
