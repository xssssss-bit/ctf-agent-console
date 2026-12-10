#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""一分钟战报：读 state + log，输出 UTF-8 文本文件供指挥中枢读取。"""
import json, os, sys, subprocess, datetime

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.chdir(HERE)
OUT = os.path.join(HERE, "work_digest.txt")

lines = []
now = datetime.datetime.now().strftime("%H:%M:%S")
lines.append("时间 " + now)

# 进程状态
try:
    st = subprocess.run([sys.executable, "tools/monitor.py", "--status"],
                        capture_output=True, text=True, timeout=30).stdout.strip()
except Exception as e:
    st = "STATUS_ERR " + str(e)
lines.append("监控 " + st)

def load_state():
    p = os.path.join(HERE, ".cf_monitor_state.json")
    if not os.path.exists(p):
        return {}
    with open(p, encoding="utf-8") as f:
        return json.load(f).get("tasks", {})

tasks = load_state()

# 平台进度（谁交成功了）
try:
    prog = subprocess.run([sys.executable, "tools/cf.py", "status"],
                          capture_output=True, timeout=60)
    raw = prog.stdout
    for enc in ("utf-8", "gbk", "latin-1"):
        try:
            prog_txt = raw.decode(enc)
            break
        except Exception:
            continue
    solved = [l for l in prog_txt.splitlines() if "SOLVED" in l or "AC" in l.split()]
    lines.append("平台进度 " + (prog_txt.strip().splitlines()[-1] if prog_txt.strip() else "?"))
    if solved:
        lines.append("已解 " + " | ".join(s.split()[-1] if len(s.split()) > 3 else s for s in solved))
except Exception as e:
    lines.append("平台进度读取失败 " + str(e))

# flag 落盘
flags = []
for root, dirs, files in os.walk(os.path.join(HERE, "challenges")):
    dirs[:] = [d for d in dirs if d != "work"]
    if "flag.txt" in files:
        p = os.path.join(root, "flag.txt")
        try:
            v = open(p, encoding="utf-8", errors="replace").read().strip()
        except Exception:
            continue
        flags.append(os.path.basename(root) + " => " + v)
lines.append("已落盘 flag: " + (" ; ".join(flags) if flags else "无"))

groups = {"running": [], "solved": [], "wrong-answer": [], "failed": [], "pending": []}
for rid, t in tasks.items():
    s = t.get("status", "?")
    groups.setdefault(s, []).append("%s(%s)" % (t.get("name", rid), rid))
for k in ("running", "solved", "wrong-answer", "failed", "pending"):
    v = groups.get(k) or []
    lines.append("%s[%d]: %s" % (k, len(v), " | ".join(v) if v else "-"))

# 最近日志
lp = os.path.join(HERE, "monitor.log")
if os.path.exists(lp):
    raw = open(lp, "rb").read()
    txt = None
    for enc in ("utf-8", "gbk"):
        try:
            txt = raw.decode(enc)
            break
        except Exception:
            continue
    if txt is None:
        txt = raw.decode("utf-8", errors="replace")
    tail = [l for l in txt.splitlines() if l.strip()][-8:]
    lines.append("--- 最近日志 ---")
    lines.extend(tail)

with open(OUT, "w", encoding="utf-8", newline="\n") as f:
    f.write("\n".join(lines) + "\n")

# 控制台也尽量输出
try:
    sys.stdout.reconfigure(encoding="utf-8")
except Exception:
    pass
print("\n".join(lines))