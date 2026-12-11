"""用户中心接口（故意保留越权与信息泄露缺陷）。"""

from __future__ import annotations

USERS = {
    1: {"name": "alice", "email": "alice@example.com"},
    2: {"name": "victim", "email": "victim@example.com", "ssn": "000-00-0000"},
}


class _Request:
    def __init__(self) -> None:
        self.args: dict[str, str] = {}
        self.headers: dict[str, str] = {}


request = _Request()


def get_profile(user_id):
    """直接按传入 id 返回用户资料，没有校验当前登录身份。"""
    profile = USERS.get(int(user_id), {})
    return {"id": user_id, **profile}


def profile_handler():
    uid = request.args.get("id", "1")
    return get_profile(uid)
