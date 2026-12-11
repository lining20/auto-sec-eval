"""sandbox/errors.py 期望 ProblemError 具备三个类属性与 detail 参数。"""

from __future__ import annotations

from http import HTTPStatus


class ProblemError(Exception):
    """RFC 9457 风格的应用错误最小实现。"""

    type = "application-error"
    title = "应用错误"
    status = HTTPStatus.INTERNAL_SERVER_ERROR

    def __init__(self, detail: str | None = None) -> None:
        self.detail = detail or self.title
        super().__init__(self.detail)
