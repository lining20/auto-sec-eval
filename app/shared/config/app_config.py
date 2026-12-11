"""sandbox/constants.py 期望的配置对象形状。"""

from __future__ import annotations

from app.core.config import load_config


class _Secret:
    """最小 SecretStr 替代品，只暴露 get_secret_value。"""

    def __init__(self, value: str) -> None:
        self._value = value

    def get_secret_value(self) -> str:
        return self._value


class _SandboxConfig:
    def __init__(self, raw: dict) -> None:
        base_url = raw.get("docker_base_url")
        self.docker_base_url = base_url if isinstance(base_url, str) and base_url else None
        self.redis_url = _Secret(str(raw.get("redis_url") or "redis://127.0.0.1:6379/0"))


class _AppConfig:
    def __init__(self) -> None:
        config = load_config()
        self.sandbox = _SandboxConfig(config.get("sandbox", {}))


cfg = _AppConfig()
