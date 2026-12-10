"""靶机端口连通性体检：对比防火墙放行范围的内外两侧。"""

import socket
import sys

HOST = "110.42.234.79"
PORTS = [
    (80, "平台选手端"),
    (8081, "平台管理端"),
    (32790, "原放行范围边界内"),
    (32805, "当前靶机"),
    (32850, "新范围中段"),
]


def probe(port: int) -> str:
    s = socket.socket()
    s.settimeout(6)
    try:
        s.connect((HOST, port))
        try:
            data = s.recv(80).decode("utf-8", "replace").strip().replace("\n", " / ")
        except Exception:
            data = ""
        return f"连通  {data[:60]}"
    except Exception as e:
        return f"{type(e).__name__}"
    finally:
        s.close()


def main() -> int:
    print(f"目标 {HOST}\n" + "-" * 56)
    rows = []
    for port, tag in PORTS:
        result = probe(port)
        rows.append((port, tag, result))
        print(f"{port:>6}  {tag:<18}  {result}")
    print("-" * 56)

    ok_high = any(p >= 32801 and r.startswith("连通") for p, _, r in rows)
    if ok_high:
        print("防火墙已覆盖 32801+，靶机能被公网访问。")
        return 0
    print("防火墙仍未放行 32801+。请检查控制台「实例详情 → 防火墙」，")
    print("确认存在一条 TCP / 32801-32899 / 0.0.0.0/0。")
    return 1


if __name__ == "__main__":
    sys.exit(main())