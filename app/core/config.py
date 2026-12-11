"""应用配置加载与保存。

配置文件只放连接地址、限额和演示开关，不放密钥本身；云服务器凭据通过环境变量
或服务器上的 SSH 配置提供。
"""

from __future__ import annotations

import json
import threading
from copy import deepcopy
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[2]
CONFIG_PATH = PROJECT_ROOT / "config" / "app.json"
DATA_DIR = PROJECT_ROOT / "data"
TARGETS_DIR = PROJECT_ROOT / "targets"
WEB_DIR = PROJECT_ROOT / "web"

DEFAULT_CONFIG: dict[str, Any] = {
    "server": {"host": "127.0.0.1", "port": 8765},
    "sandbox": {
        "mode": "docker",
        "docker_base_url": "",
        "redis_url": "redis://127.0.0.1:6379/0",
        "image": "dataagent-sandbox:latest",
        "network_mode": "none",
        "memory_limit": "2g",
        "nano_cpus": 2000000000,
        "pids_limit": 256,
        "command_timeout_seconds": 60,
        "max_running_containers": 8,
        "max_file_bytes": 52428800,
        "fallback_to_local": True,
    },
    "scan": {"max_files": 5000, "max_loc": 200000},
    "auth": {
        "enabled": True,
        "session_ttl_seconds": 86400,
        "cookie_name": "sec_eval_session",
        "master_key_env": "SEC_EVAL_MASTER_KEY",
    },
    "llm": {
        "mode": "deepagents",
        "base_url": "https://api.deepseek.com/v1",
        "model": "deepseek-chat",
        "temperature": 0.1,
        "max_tokens": 2048,
        "timeout_seconds": 120,
        "max_retries": 1,
        "stages": {
            "recon": True,
            "code_audit": True,
            "poc_verify": True,
            "exploit_chain": True,
            "report_gen": True,
        },
    },
    "demo": {"default_role": "auditor"},
}

_LOCK = threading.RLock()
_CACHED: dict[str, Any] | None = None


def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    result = deepcopy(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(result.get(key), dict):
            result[key] = _deep_merge(result[key], value)
        else:
            result[key] = value
    return result


def load_config(*, refresh: bool = False) -> dict[str, Any]:
    """读取配置；文件缺失或非法时使用默认配置。"""
    global _CACHED
    with _LOCK:
        if _CACHED is not None and not refresh:
            return deepcopy(_CACHED)
        raw: dict[str, Any] = {}
        if CONFIG_PATH.exists():
            try:
                raw = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                raw = {}
        _CACHED = _deep_merge(DEFAULT_CONFIG, raw if isinstance(raw, dict) else {})
        return deepcopy(_CACHED)


def save_config(config: dict[str, Any]) -> dict[str, Any]:
    """写回配置并使缓存失效。"""
    global _CACHED
    with _LOCK:
        merged = _deep_merge(load_config(refresh=True), config)
        CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)
        CONFIG_PATH.write_text(
            json.dumps(merged, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        _CACHED = merged
        return deepcopy(merged)
