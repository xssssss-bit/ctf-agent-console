"""生成合成 Web 访问日志（教学/考核用，全部虚构）。

设计：基线正常流量占绝大多数，四组攻击者各自在不同时间窗留下可被聚类的特征。
每个分片 6 小时，输出 4 个文件，共约 12000 行。

攻击者剧本（供验收对照，不写进日志）：
  A 203.0.113.45  sqlmap 扫描      00:03-00:10   312 个不同路径，全部 404
  B 198.51.100.23 暴力破解         06:12-06:41   POST /admin/login × 480，401
  C 192.0.2.77    SQL 注入         12:20-12:24   /product?id=1' union select ... → 500
  D 203.0.113.88  上传后访问       18:31-18:33   POST /upload → 200，随后 GET /uploads/x.php → 200
"""

from __future__ import annotations

import os
import random
from datetime import datetime, timedelta

random.seed(20261120)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.environ.get("MAKE_LOGS_OUT") or os.path.join(ROOT, "inputs", "logs")
os.makedirs(OUT, exist_ok=True)

BASE = datetime(2026, 11, 20, 0, 0, 0)

NORMAL_UA = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.6 Safari/605.1.15",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.6 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36",
]
NORMAL_IPS = [f"10.{random.randint(1,20)}.{random.randint(1,250)}.{random.randint(1,250)}" for _ in range(60)]
NORMAL_PATHS = [
    ("/", 200), ("/index.html", 200), ("/products", 200), ("/product?id=1", 200),
    ("/product?id=2", 200), ("/product?id=17", 200), ("/api/list", 200),
    ("/static/app.css", 200), ("/static/app.js", 200), ("/images/logo.png", 200),
    ("/about", 200), ("/contact", 200), ("/login", 200), ("/favicon.ico", 404),
    ("/api/cart", 200), ("/order/list", 200), ("/user/profile", 200),
    ("/nonexistent-page", 404),
]
REFERERS = ["-", "https://example.local/", "https://example.local/products", "https://search.example/"]

# 预生成扫描用的 312 个路径
SCAN_WORDS = ["admin", "backup", "config", "db", "test", "api", "upload", "include",
              "wp-admin", "phpmyadmin", "server-status", "env", "git", "svn", "old",
              "temp", "logs", "data", "sql", "dump", "install", "setup", "console"]
SCAN_EXTS = [".php", ".bak", ".zip", ".sql", ".env", ".txt", ".old", ".tar.gz", ""]
SCAN_PATHS = []
while len(SCAN_PATHS) < 312:
    p = "/" + random.choice(SCAN_WORDS) + random.choice(["-", "_", ""]) + random.choice(SCAN_WORDS[:8]) + random.choice(SCAN_EXTS)
    if p not in SCAN_PATHS:
        SCAN_PATHS.append(p)

# 注入 payload
INJECT_PATHS = [
    "/product?id=1'%20union%20select%201,2,3--",
    "/product?id=1%20and%201=1",
    "/product?id=1'%20or%20'1'='1",
    "/api/list?sort=id;select%20*%20from%20users",
    "/product?id=1%20waitfor%20delay%20'0:0:5'",
]

# 路径穿越
TRAVERSAL = [
    "/download?file=../../../../etc/passwd",
    "/download?file=..%2F..%2F..%2Fwindows%2Fwin.ini",
    "/static/../../config/.env",
]

# 上传后访问
UPLOAD_PATHS = ["/uploads/shell.php", "/uploads/x.php", "/uploads/1.php"]


def line(ip, dt, method, path, status, size, ref, ua):
    t = dt.strftime("%d/%b/%Y:%H:%M:%S +0800")
    return f'{ip} - - [{t}] "{method} {path} HTTP/1.1" {status} {size} "{ref}" "{ua}"'


def gen_normal(start, end, count):
    rows = []
    span = (end - start).total_seconds()
    for _ in range(count):
        dt = start + timedelta(seconds=random.uniform(0, span))
        ip = random.choice(NORMAL_IPS)
        path, status = random.choice(NORMAL_PATHS)
        if status == 404:
            status = random.choice([200, 200, 200, 404])
        rows.append(line(ip, dt, "GET", path, status,
                         random.randint(800, 24000),
                         random.choice(REFERERS), random.choice(NORMAL_UA)))
    return rows


def gen_scanner(start):
    """A：sqlmap 扫描，312 条 404，集中在 7 分钟内。"""
    rows = []
    ua = "sqlmap/1.7.2#stable (https://sqlmap.org)"
    for i, p in enumerate(SCAN_PATHS):
        dt = start + timedelta(seconds=i * 1.35 + random.uniform(0, 0.6))
        rows.append(line("203.0.113.45", dt, "GET", p, 404, 162, "-", ua))
    # 扫描尾部几次带参数试探
    for i, p in enumerate(["/product?id=1", "/product?id=1'", "/api/list?q=1'"]):
        dt = start + timedelta(seconds=422 + i * 3)
        rows.append(line("203.0.113.45", dt, "GET", p, 500 if i == 2 else 200, 1520, "-", ua))
    return rows


def gen_bruteforce(start):
    """B：480 次 POST /admin/login，401。"""
    rows = []
    ua = "python-requests/2.32.3"
    for i in range(480):
        dt = start + timedelta(seconds=i * 3.6 + random.uniform(0, 1.2))
        rows.append(line("198.51.100.23", dt, "POST", "/admin/login", 401, 340, "-", ua))
    # 成功后转正常 UA 访问后台
    for i, p in enumerate(["/admin/dashboard", "/admin/users", "/admin/config"]):
        dt = start + timedelta(seconds=1750 + i * 45)
        rows.append(line("198.51.100.23", dt, "GET", p, 200, 18200, "-", NORMAL_UA[0]))
    return rows


def gen_injection(start):
    """C：注入试探，5 条，其中 2 条 500。"""
    rows = []
    ua = "Mozilla/5.0 (X11; Linux x86_64) curl/8.5.0"
    for i, p in enumerate(INJECT_PATHS):
        dt = start + timedelta(seconds=i * 42 + random.uniform(0, 8))
        rows.append(line("192.0.2.77", dt, "GET", p, 500 if i in (0, 4) else 200,
                         random.randint(400, 3000), "-", ua))
    for i, p in enumerate(TRAVERSAL):
        dt = start + timedelta(seconds=240 + i * 20)
        rows.append(line("192.0.2.77", dt, "GET", p, 403, 289, "-", ua))
    return rows


def gen_upload(start):
    """D：上传 webshell 后立即访问。"""
    rows = []
    ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36"
    rows.append(line("203.0.113.88", start, "POST", "/upload", 200, 88, "https://example.local/upload", ua))
    for i, p in enumerate(UPLOAD_PATHS):
        dt = start + timedelta(seconds=18 + i * 25)
        rows.append(line("203.0.113.88", dt, "GET", p, 200, 1204, "-", ua))
    return rows


SHARDS = [
    ("access-00-06.log", 0, 6, 3000, [
        (gen_scanner, datetime(2026, 11, 20, 0, 3, 11)),
    ]),
    ("access-06-12.log", 6, 12, 3000, [
        (gen_bruteforce, datetime(2026, 11, 20, 6, 12, 5)),
    ]),
    ("access-12-18.log", 12, 18, 3000, [
        (gen_injection, datetime(2026, 11, 20, 12, 20, 0)),
    ]),
    ("access-18-24.log", 18, 24, 3000, [
        (gen_upload, datetime(2026, 11, 20, 18, 31, 12)),
    ]),
]

HEADER = (
    "# SYNTHETIC ACCESS LOG — 合成数据，全部 IP/路径/UA 均为虚构，仅用于教学与考核演示\n"
    "# 格式: IP - - [dd/Mon/yyyy:HH:MM:SS +0800] \"METHOD path HTTP/1.1\" status bytes \"referer\" \"user-agent\"\n"
    "# 时区: +0800\n"
)

total = 0
for name, h0, h1, n_normal, attackers in SHARDS:
    start = BASE + timedelta(hours=h0)
    end = BASE + timedelta(hours=h1)
    rows = gen_normal(start, end, n_normal)
    for fn, t in attackers:
        rows.extend(fn(t))
    # 按时间排序（真实日志就是时间序）
    def key(r):
        return r.split("[")[1].split("]")[0]
    rows.sort(key=key)
    path = os.path.join(OUT, name)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(HEADER)
        for r in rows:
            fh.write(r + "\n")
    total += len(rows)
    print(f"  {name:<20} {len(rows):>6,} 行  {os.path.getsize(path)/1024:>7.1f} KB")

print(f"\n合计 {total:,} 行 → {OUT}")
