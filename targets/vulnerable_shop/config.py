"""靶场配置（包含故意暴露的演示密钥）。"""

DEBUG_SECRET = "sec_eval_demo_secret_POC_LEAK_OK"


def debug_payload():
    """调试接口返回完整配置，未做脱敏。"""
    return {"debug_token": DEBUG_SECRET, "mode": "demo"}
