"""共享任务板：并发与证据的唯一真相来源。

设计要点（对应考核要求第四、五条）：

1. 每个子任务一行，记录 run_id / task_id / role / 起止时间 / 状态 / 输入输出日志路径。
2. 时间统一用本机时钟（datetime.now().astimezone()），ISO8601 带时区偏移，精确到秒。
3. 防重复执行：同一 task_id 只允许一个 running 行（唯一部分索引）。
4. 防覆盖：产物路径一旦被写死，重复写入同一 task 会先比对内容哈希，不一致则拒绝。
5. 只 append 不 update 关键字段：started_at 写入后不可改；finished_at 只允许从 NULL 填一次。

表结构：
    runs(run_id, task_id, role, status, started_at, finished_at,
         input_path, output_path, log_path, model, exit_code, note)
    artifacts(artifact_id, run_id, task_id, path, sha256, size, created)
"""

from __future__ import annotations

import hashlib
import os
import sqlite3
import uuid
from datetime import datetime, timezone, timedelta

# 统一时钟：本机时区，精确到秒
TZ = timezone(timedelta(hours=8))
DB_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), ".board.db")

SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    run_id      TEXT NOT NULL,
    task_id     TEXT NOT NULL,
    role        TEXT NOT NULL,
    status      TEXT NOT NULL,          -- running | done | failed | timeout | aborted
    started_at  TEXT NOT NULL,
    finished_at TEXT,
    input_path  TEXT DEFAULT '',
    output_path TEXT DEFAULT '',
    log_path    TEXT DEFAULT '',
    model       TEXT DEFAULT '',
    exit_code   INTEGER,
    note        TEXT DEFAULT '',
    PRIMARY KEY (run_id, task_id)
);

-- 同一 run 内同一 task 只允许一个未结束的行：防重复执行
CREATE UNIQUE INDEX IF NOT EXISTS idx_one_running
    ON runs(task_id) WHERE status = 'running';

CREATE TABLE IF NOT EXISTS artifacts (
    artifact_id TEXT PRIMARY KEY,
    run_id      TEXT NOT NULL,
    task_id     TEXT NOT NULL,
    path        TEXT NOT NULL,
    sha256      TEXT NOT NULL,
    size        INTEGER NOT NULL,
    created     TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_runs_started ON runs(started_at);
CREATE INDEX IF NOT EXISTS idx_runs_task    ON runs(task_id);
CREATE INDEX IF NOT EXISTS idx_art_task     ON artifacts(task_id);
"""


def now_iso() -> str:
    """本机时钟，ISO8601 带 +08:00，精确到秒。"""
    return datetime.now(TZ).replace(microsecond=0).isoformat()


def new_run_id() -> str:
    return uuid.uuid4().hex[:12]


def connect() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.executescript(SCHEMA)
    return conn


def sha256_file(path: str) -> tuple[str, int]:
    h = hashlib.sha256()
    size = 0
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
            size += len(chunk)
    return h.hexdigest(), size


def claim(run_id: str, task_id: str, role: str, input_path: str,
          output_path: str, log_path: str, model: str = "") -> str:
    """占位一个任务。返回 started_at。

    唯一索引会拦截"同一 task 已有 running 行"的情况，抛 sqlite3.IntegrityError，
    由调用方决定是跳过还是视为错误。
    """
    started = now_iso()
    with connect() as conn:
        conn.execute(
            "INSERT INTO runs(run_id, task_id, role, status, started_at,"
            " input_path, output_path, log_path, model)"
            " VALUES (?,?,?,?,?,?,?,?,?)",
            (run_id, task_id, role, "running", started,
             input_path, output_path, log_path, model),
        )
    return started


def finish(run_id: str, task_id: str, status: str, exit_code: int | None = None,
           note: str = "") -> str:
    """收尾。finished_at 只允许从 NULL 填一次，重复调用不改。"""
    finished = now_iso()
    with connect() as conn:
        conn.execute(
            "UPDATE runs SET finished_at=?, status=?, exit_code=?, note=?"
            " WHERE run_id=? AND task_id=? AND finished_at IS NULL",
            (finished, status, exit_code, note, run_id, task_id),
        )
    return finished


def record_artifact(run_id: str, task_id: str, path: str) -> dict:
    """登记产物。若同一 task 同一路径已有不同哈希的记录，拒绝覆盖并报错。"""
    if not os.path.exists(path):
        return {"ok": False, "reason": "missing", "path": path}
    digest, size = sha256_file(path)
    with connect() as conn:
        prev = conn.execute(
            "SELECT sha256, size FROM artifacts WHERE task_id=? AND path=?",
            (task_id, path)).fetchone()
        if prev and prev["sha256"] != digest:
            # 已存在同路径不同内容 → 视为覆盖写入，拒绝
            return {"ok": False, "reason": "overwrite_denied",
                    "path": path, "old": prev["sha256"][:12], "new": digest[:12]}
        if prev:
            return {"ok": True, "reason": "unchanged", "path": path,
                    "sha256": digest[:12], "size": size}
        conn.execute(
            "INSERT INTO artifacts(artifact_id, run_id, task_id, path, sha256, size, created)"
            " VALUES (?,?,?,?,?,?,?)",
            (uuid.uuid4().hex[:12], run_id, task_id, path, digest, size, now_iso()))
    return {"ok": True, "reason": "new", "path": path, "sha256": digest[:12], "size": size}


def overlaps(run_id: str | None = None) -> list[dict]:
    """查所有已完成任务两两之间的真实时间重叠。

    判定与考核要求第四节一致：
        max(started_A, started_B) < min(finished_A, finished_B)
    字符串比较即可，因为 ISO8601 同时区同格式天然可比。
    """
    where = "WHERE status='done' AND finished_at IS NOT NULL"
    params: tuple = ()
    if run_id:
        where += " AND run_id=?"
        params = (run_id,)
    with connect() as conn:
        rows = conn.execute(
            f"SELECT task_id, role, started_at, finished_at, log_path, output_path"
            f" FROM runs {where} ORDER BY started_at", params).fetchall()
        return [dict(r) for r in rows]


def compute_overlaps(run_id: str | None = None) -> list[dict]:
    """返回所有满足并发条件的任务对。"""
    rows = overlaps(run_id)
    pairs = []
    for i in range(len(rows)):
        for j in range(i + 1, len(rows)):
            a, b = rows[i], rows[j]
            start = max(a["started_at"], b["started_at"])
            end = min(a["finished_at"], b["finished_at"])
            if start < end:
                pairs.append({
                    "task_a": a["task_id"], "role_a": a["role"],
                    "task_b": b["task_id"], "role_b": b["role"],
                    "overlap_start": start, "overlap_end": end,
                    "log_a": a["log_path"], "log_b": b["log_path"],
                })
    return pairs


def dump_all(run_id: str | None = None) -> list[dict]:
    sql = "SELECT * FROM runs"
    params: tuple = ()
    if run_id:
        sql += " WHERE run_id=?"
        params = (run_id,)
    sql += " ORDER BY started_at"
    with connect() as conn:
        return [dict(r) for r in conn.execute(sql, params).fetchall()]


if __name__ == "__main__":
    import json
    import sys

    cmd = sys.argv[1] if len(sys.argv) > 1 else "dump"
    rid = sys.argv[2] if len(sys.argv) > 2 else None
    if cmd == "dump":
        print(json.dumps(dump_all(rid), ensure_ascii=False, indent=2))
    elif cmd == "overlaps":
        print(json.dumps(compute_overlaps(rid), ensure_ascii=False, indent=2))
    else:
        print(__doc__)
