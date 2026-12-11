"""后台文件上传与模板渲染（故意保留路径穿越与代码执行缺陷）。"""

from __future__ import annotations

from pathlib import Path

UPLOAD_DIR = Path("uploads")


def save_upload(filename, content):
    """按用户提供的文件名写入上传目录，未做白名单与路径校验。"""
    UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
    path = UPLOAD_DIR / str(filename)
    path.write_bytes(content)
    return str(path)


def render_upload(filename):
    """把上传内容当成模板表达式求值，形成代码执行汇聚点。"""
    text = Path(filename).read_text(encoding="utf-8")
    return eval(text)
