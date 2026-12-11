"""订单查询数据层（故意保留 SQL 注入缺陷，仅供安全评估靶场使用）。"""

from __future__ import annotations

import sqlite3


def query_orders(order_id):
    """根据订单号查询订单；字符串拼接导致注入。"""
    connection = sqlite3.connect(":memory:")
    cursor = connection.cursor()
    cursor.execute("CREATE TABLE orders (id TEXT, owner TEXT)")
    cursor.executemany(
        "INSERT INTO orders (id, owner) VALUES (?, ?)",
        [("1", "alice"), ("2", "bob"), ("3", "admin")],
    )
    sql = "SELECT id, owner FROM orders WHERE id = '" + str(order_id) + "'"
    cursor.execute(sql)
    rows = cursor.fetchall()
    connection.close()
    return rows
