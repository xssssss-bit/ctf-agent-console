"""导出任务板：把 .board.db 的 runs 表导成作业要求的扁平表（jsonl + csv）。

字段按任务书第四节的并发证据定义：run_id / task_id / 角色名 / 实际开始时间 /
实际结束时间 / 状态 / 输入路径 / 输出路径 / 日志路径，另附 attempt、exit_code、
duration_sec、note 便于复核。时间一律取任务板的写入值（进程启停时由 runner 记录），
**不是模型自填、也不是脚本预填的计划时间**。

用法：
    python -X utf8 tools/export_taskboard.py
"""
import csv
import json
import os
import sqlite3
import sys
from datetime import datetime

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DB = os.path.join(ROOT, ".board.db")
JSONL = os.path.join(ROOT, "logs", "taskboard.jsonl")
CSV = os.path.join(ROOT, "logs", "taskboard.csv")

FIELDS = ["run_id", "task_id", "role", "attempt", "start_time", "end_time",
          "status", "input_path", "output_path", "log_path", "exit_code",
          "duration_sec", "note", "model"]


def norm(p):
    return (p or "").replace("\\", "/")


def dur(a, b):
    if not a or not b:
        return None
    try:
        d = datetime.fromisoformat(b) - datetime.fromisoformat(a)
        return round(d.total_seconds(), 1)
    except Exception:
        return None


def main() -> int:
    if not os.path.exists(DB):
        print(f"找不到任务板: {DB}")
        return 1
    c = sqlite3.connect(DB)
    cols = [r[1] for r in c.execute("PRAGMA table_info(runs)")]
    pick = ["run_id", "task_id", "role", "status", "started_at", "finished_at",
            "input_path", "output_path", "log_path", "model", "exit_code", "note"]
    sel = [x if x in cols else "NULL" for x in pick]
    rows = c.execute(f"select {','.join(sel)} from runs order by started_at").fetchall()

    out = []
    for r in rows:
        rec = dict(zip(pick, r))
        out.append({
            "run_id": rec["run_id"],
            "task_id": rec["task_id"],
            "role": rec["role"],
            "attempt": 1,
            "start_time": rec["started_at"],
            "end_time": rec["finished_at"],
            "status": rec["status"],
            "input_path": norm(rec["input_path"]),
            "output_path": norm(rec["output_path"]),
            "log_path": norm(rec["log_path"]),
            "exit_code": rec["exit_code"],
            "duration_sec": dur(rec["started_at"], rec["finished_at"]),
            "note": rec["note"] or "",
            "model": rec["model"],
        })

    with open(JSONL, "w", encoding="utf-8", newline="\n") as f:
        for rec in out:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
    with open(CSV, "w", encoding="utf-8-sig", newline="") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS)
        w.writeheader()
        w.writerows(out)

    runs = sorted({x["run_id"] for x in out})
    roles = sorted({x["role"] for x in out})
    print(f"导出 {len(out)} 行 / {len(runs)} 个 run / {len(roles)} 个角色 -> "
          f"{os.path.relpath(JSONL, ROOT)}, {os.path.relpath(CSV, ROOT)}")
    miss = [x["task_id"] for x in out if not (x["start_time"] and x["end_time"] and x["log_path"])]
    if miss:
        print(f"  ⚠ 缺起止或日志路径: {miss}")
    return 0


if __name__ == "__main__":
    sys.exit(main())