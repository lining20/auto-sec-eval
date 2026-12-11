"""用户中心配置（包含故意暴露的演示密钥）。"""

SECRET_KEY = "sec_eval_demo_secret_POC_LEAK_OK"


def debug_payload():
    """未鉴权的调试接口回显完整配置。"""
    return {"token": SECRET_KEY, "env": "demo"}
