#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""团队黑板 —— 让 5 个 worker 共享同一份记忆。

没有这个文件时，5 个 agent 各自在自己的会话里从零摸索：
crypto worker 花了 20 分钟发现「这个平台的 flag 是 12 位 hex」，
misc worker 一无所知，又花 20 分钟重新发现一遍。

黑板解决三件事：
  1. facts    跨题通用事实（平台行为、格式约定、工具坑）
  2. attempts 每道题试过哪些假设、结果如何 —— 防止重派时重复同一个死路
  3. solved   已解出的题与 flag —— supervisor 和 commander 的共同视图

实现选择 SQLite 而不是 JSON 文件：多线程写入（ThreadPoolExecutor 最多 9 路）
用 JSON 会互相覆盖，SQLite 自带锁。
"""
from __future__ import annotations

import json
import os
import re
import sqlite3
import threading
import time

try:
    from .input_guard import redact_sensitive_text
except ImportError:
    from input_guard import redact_sensitive_text

DEFAULT_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                            ".cf_blackboard.db")

SCHEMA = """
CREATE TABLE IF NOT EXISTS facts (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    topic   TEXT NOT NULL,
    fact    TEXT NOT NULL,
    source  TEXT DEFAULT '',
    created TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_facts_topic ON facts(topic);

CREATE TABLE IF NOT EXISTS attempts (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    rel        TEXT NOT NULL,
    worker     TEXT DEFAULT '',
    hypothesis TEXT NOT NULL,
    result     TEXT DEFAULT '',
    created    TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_attempts_rel ON attempts(rel);

CREATE TABLE IF NOT EXISTS solved (
    rel     TEXT PRIMARY KEY,
    flag    TEXT NOT NULL,
    worker  TEXT DEFAULT '',
    created TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS evidence (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    rel        TEXT NOT NULL,
    kind       TEXT NOT NULL,
    source     TEXT NOT NULL,
    summary    TEXT NOT NULL,
    confidence REAL DEFAULT 0.5,
    worker     TEXT DEFAULT '',
    created    TEXT NOT NULL,
    UNIQUE(rel, kind, source, summary)
);
CREATE INDEX IF NOT EXISTS idx_evidence_rel ON evidence(rel);

CREATE TABLE IF NOT EXISTS swarm_tasks (
    task_id TEXT PRIMARY KEY,
    scope TEXT NOT NULL,
    payload TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'queued',
    attempts INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL DEFAULT 3,
    owner TEXT DEFAULT '',
    lease_until REAL DEFAULT 0,
    available_at REAL DEFAULT 0,
    last_error TEXT DEFAULT '',
    created REAL NOT NULL,
    updated REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_swarm_tasks_ready
    ON swarm_tasks(status, available_at, lease_until);

CREATE TABLE IF NOT EXISTS swarm_messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    rel TEXT NOT NULL,
    sender TEXT NOT NULL,
    recipient TEXT NOT NULL DEFAULT '*',
    kind TEXT NOT NULL DEFAULT 'update',
    body TEXT NOT NULL,
    created REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_swarm_messages_rel_id ON swarm_messages(rel, id);

CREATE TABLE IF NOT EXISTS swarm_agents (
    agent_id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL,
    role TEXT NOT NULL,
    model TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL,
    started_at REAL NOT NULL,
    heartbeat_at REAL NOT NULL,
    finished_at REAL,
    last_error TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_swarm_agents_task ON swarm_agents(task_id, heartbeat_at);
"""

# 同类题之间共享的事实最多注入这么多条，防止 prompt 无限膨胀
MAX_FACTS_IN_BRIEF = 12
MAX_ATTEMPTS_IN_BRIEF = 6


def _now() -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S")


class Blackboard:
    """线程安全的最小黑板。所有写操作走一把锁。"""

    def __init__(self, path: str = DEFAULT_PATH):
        self.path = path
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.executescript(SCHEMA)
            self._conn.commit()

    def close(self) -> None:
        try:
            self._conn.close()
        except Exception:
            pass

    # ---------- facts ----------

    def add_fact(self, topic: str, fact: str, source: str = "") -> bool:
        """记一条事实。同一 topic+fact 重复写入会被去重。

        返回 True 表示真的新增了一条，False 表示重复或空值被跳过。
        调用方靠这个返回值统计，别自己无脑 +1 —— 否则日志会报「新增 2 条」
        而库里一条都没多，排查时非常误导。
        """
        if not fact or not fact.strip():
            return False
        fact = fact.strip()
        with self._lock:
            row = self._conn.execute(
                "SELECT id FROM facts WHERE topic=? AND fact=?", (topic, fact)).fetchone()
            if row:
                return False
            self._conn.execute(
                "INSERT INTO facts(topic,fact,source,created) VALUES(?,?,?,?)",
                (topic, fact, source, _now()))
            self._conn.commit()
            return True

    def facts(self, topic: str | None = None, limit: int = 50) -> list[dict]:
        with self._lock:
            if topic:
                rows = self._conn.execute(
                    "SELECT topic,fact,source,created FROM facts WHERE topic=? "
                    "ORDER BY id DESC LIMIT ?", (topic, limit)).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT topic,fact,source,created FROM facts "
                    "ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]

    # ---------- attempts ----------

    def record_attempt(self, rel: str, hypothesis: str, result: str = "",
                       worker: str = "") -> None:
        """记一次尝试。hypothesis 是「我打算验证什么」，result 是「结果如何」。"""
        with self._lock:
            self._conn.execute(
                "INSERT INTO attempts(rel,worker,hypothesis,result,created) "
                "VALUES(?,?,?,?,?)", (str(rel), worker, hypothesis.strip(), result, _now()))
            self._conn.commit()

    def attempts(self, rel: str, limit: int = 20) -> list[dict]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT worker,hypothesis,result,created FROM attempts "
                "WHERE rel=? ORDER BY id DESC LIMIT ?", (str(rel), limit)).fetchall()
        return [dict(r) for r in rows]


    # ---------- evidence ledger ----------

    def add_evidence(self, rel: str, kind: str, source: str, summary: str,
                     confidence: float = 0.5, worker: str = "") -> bool:
        """Persist deduplicated, source-linked evidence (never a flag value)."""
        kind = " ".join(str(kind or "").split())[:40]
        source = " ".join(str(source or "").split())[:240]
        summary = " ".join(str(summary or "").split())[:600]
        if not kind or not source or not summary:
            return False
        sensitive_text = " ".join((kind, source, summary))
        if re.search(r"(?i)(flag\s*\{|bearer\s+|(?:token|api[_-]?key|password|passwd|secret)\s*[:=])", sensitive_text):
            return False
        try:
            confidence = max(0.0, min(1.0, float(confidence)))
        except (TypeError, ValueError):
            confidence = 0.5
        with self._lock:
            cur = self._conn.execute(
                "INSERT OR IGNORE INTO evidence(rel,kind,source,summary,confidence,worker,created) "
                "VALUES(?,?,?,?,?,?,?)",
                (str(rel), kind, source, summary, confidence, worker, _now()))
            self._conn.commit()
            return cur.rowcount > 0

    def evidence_for(self, rel: str, limit: int = 30) -> list[dict]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT kind,source,summary,confidence,worker,created FROM evidence "
                "WHERE rel=? ORDER BY id DESC LIMIT ?", (str(rel), limit)).fetchall()
        return [dict(row) for row in rows]

    # ---------- solved ----------

    def mark_solved(self, rel: str, flag: str, worker: str = "") -> None:
        with self._lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO solved(rel,flag,worker,created) VALUES(?,?,?,?)",
                (str(rel), flag, worker, _now()))
            self._conn.commit()

    def solved(self) -> dict[str, str]:
        with self._lock:
            rows = self._conn.execute("SELECT rel,flag FROM solved").fetchall()
        return {r["rel"]: r["flag"] for r in rows}

    def is_solved(self, rel: str) -> bool:
        with self._lock:
            return self._conn.execute(
                "SELECT 1 FROM solved WHERE rel=?", (str(rel),)).fetchone() is not None

    # ---------- durable swarm task queue ----------

    def enqueue_task(self, task_id: str, scope: str, payload: dict,
                     max_attempts: int = 3) -> bool:
        """Insert one durable task; duplicate IDs never overwrite an existing payload."""
        task_id = str(task_id or "").strip()
        scope = str(scope or "").strip()
        if not task_id or not scope:
            return False
        now = time.time()
        limit = max(1, min(20, int(max_attempts)))
        with self._lock:
            cur = self._conn.execute(
                "INSERT OR IGNORE INTO swarm_tasks"
                "(task_id,scope,payload,status,max_attempts,available_at,created,updated) "
                "VALUES(?,?,?,'queued',?,?,?,?)",
                (task_id, scope, json.dumps(payload or {}, ensure_ascii=False),
                 limit, now, now, now))
            self._conn.commit()
            return cur.rowcount > 0

    def refresh_task_payload(self, task_id: str, payload: dict,
                             max_attempts: int = 3,
                             reset_attempts: bool = False) -> bool:
        """Refresh routing metadata without resetting an active lease or retry count."""
        now = time.time()
        limit = max(1, min(20, int(max_attempts)))
        with self._lock:
            encoded = json.dumps(payload or {}, ensure_ascii=False)
            if reset_attempts:
                cur = self._conn.execute(
                    "UPDATE swarm_tasks SET payload=?,max_attempts=?,attempts=0,"
                    "available_at=?,last_error='',updated=? WHERE task_id=? AND status='queued'",
                    (encoded, limit, now, now, str(task_id)))
            else:
                cur = self._conn.execute(
                    "UPDATE swarm_tasks SET payload=?,max_attempts=?,updated=? "
                    "WHERE task_id=? AND status='queued'",
                    (encoded, limit, now, str(task_id)))
            if cur.rowcount == 0:
                row = self._conn.execute(
                    "SELECT status FROM swarm_tasks WHERE task_id=?", (str(task_id),)).fetchone()
                if row is None:
                    cur = self._conn.execute(
                        "INSERT INTO swarm_tasks(task_id,scope,payload,status,attempts,max_attempts,"
                        "available_at,created,updated) VALUES(?,?,?,'queued',0,?,?,?,?)",
                        (str(task_id), str(task_id), encoded, limit, now, now, now))
                elif row["status"] in ("dead", "done"):
                    cur = self._conn.execute(
                        "UPDATE swarm_tasks SET payload=?,status='queued',attempts=0,"
                        "max_attempts=?,owner='',lease_until=0,available_at=?,last_error='',updated=? "
                        "WHERE task_id=? AND status IN ('dead','done')",
                        (encoded, limit, now, now, str(task_id)))
            self._conn.commit()
            return bool(cur.rowcount)

    def claim_task(self, owner: str, lease_seconds: int = 120,
                   scope: str | None = None) -> dict | None:
        """Atomically claim the oldest ready task; expired leases become reclaimable."""
        owner = str(owner or "").strip()
        if not owner:
            raise ValueError("owner is required")
        now = time.time()
        lease = max(5, min(3600, int(lease_seconds)))
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._conn.execute(
                    "UPDATE swarm_tasks SET status='queued',owner='',lease_until=0,updated=? "
                    "WHERE status='running' AND lease_until<=? AND attempts<max_attempts",
                    (now, now))
                self._conn.execute(
                    "UPDATE swarm_tasks SET status='dead',owner='',lease_until=0,updated=? "
                    "WHERE status='running' AND lease_until<=? AND attempts>=max_attempts",
                    (now, now))
                sql = ("SELECT task_id FROM swarm_tasks WHERE status='queued' "
                       "AND available_at<=? AND attempts<max_attempts")
                args = [now]
                if scope is not None:
                    sql += " AND scope=?"
                    args.append(str(scope))
                sql += " ORDER BY created,task_id LIMIT 1"
                row = self._conn.execute(sql, args).fetchone()
                if row is None:
                    self._conn.commit()
                    return None
                task_id = row["task_id"]
                cur = self._conn.execute(
                    "UPDATE swarm_tasks SET status='running',owner=?,attempts=attempts+1,"
                    "lease_until=?,updated=? WHERE task_id=? AND status='queued'",
                    (owner, now + lease, now, task_id))
                if cur.rowcount != 1:
                    self._conn.rollback()
                    return None
                claimed = self._conn.execute(
                    "SELECT task_id,scope,payload,status,attempts,max_attempts,owner,lease_until "
                    "FROM swarm_tasks WHERE task_id=?", (task_id,)).fetchone()
                self._conn.commit()
                result = dict(claimed)
                result["payload"] = json.loads(result["payload"])
                return result
            except Exception:
                self._conn.rollback()
                raise

    def recover_expired_task(self, task_id: str) -> str | None:
        """Release an expired lease without consuming an extra attempt."""
        now = time.time()
        with self._lock:
            row = self._conn.execute(
                "SELECT attempts,max_attempts FROM swarm_tasks "
                "WHERE task_id=? AND status='running' AND lease_until<=?",
                (str(task_id), now)).fetchone()
            if row is None:
                return None
            status = "dead" if row["attempts"] >= row["max_attempts"] else "queued"
            cur = self._conn.execute(
                "UPDATE swarm_tasks SET status=?,owner='',lease_until=0,updated=? "
                "WHERE task_id=? AND status='running' AND lease_until<=?",
                (status, now, str(task_id), now))
            self._conn.commit()
            return status if cur.rowcount == 1 else None

    def renew_task_lease(self, task_id: str, owner: str,
                         lease_seconds: int = 90) -> bool:
        """Extend a live task lease; a crashed worker becomes reclaimable quickly."""
        now = time.time()
        lease = max(15, min(3600, int(lease_seconds)))
        with self._lock:
            cur = self._conn.execute(
                "UPDATE swarm_tasks SET lease_until=?,updated=? "
                "WHERE task_id=? AND status='running' AND owner=?",
                (now + lease, now, str(task_id), str(owner)))
            self._conn.commit()
            return cur.rowcount == 1

    def complete_task(self, task_id: str, owner: str) -> bool:
        """Complete only a task still leased by this owner."""
        now = time.time()
        with self._lock:
            cur = self._conn.execute(
                "UPDATE swarm_tasks SET status='done',owner='',lease_until=0,updated=? "
                "WHERE task_id=? AND status='running' AND owner=?",
                (now, str(task_id), str(owner)))
            self._conn.commit()
            return cur.rowcount == 1

    def fail_task(self, task_id: str, owner: str, error: str = "",
                  retry_delay: int = 0) -> bool:
        """Release a failed task for bounded retry, or mark it dead after max_attempts."""
        now = time.time()
        delay = max(0, min(3600, int(retry_delay)))
        with self._lock:
            row = self._conn.execute(
                "SELECT attempts,max_attempts FROM swarm_tasks "
                "WHERE task_id=? AND status='running' AND owner=?",
                (str(task_id), str(owner))).fetchone()
            if row is None:
                return False
            status = "dead" if row["attempts"] >= row["max_attempts"] else "queued"
            cur = self._conn.execute(
                "UPDATE swarm_tasks SET status=?,owner='',lease_until=0,available_at=?,"
                "last_error=?,updated=? WHERE task_id=? AND status='running' AND owner=?",
                (status, now + delay, str(error or "")[:600], now,
                 str(task_id), str(owner)))
            self._conn.commit()
            return cur.rowcount == 1

    def task_status(self, task_id: str) -> dict | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT task_id,scope,status,attempts,max_attempts,owner,lease_until,"
                "available_at,last_error FROM swarm_tasks WHERE task_id=?",
                (str(task_id),)).fetchone()
        return dict(row) if row else None


    # ---------- live agent lifecycle / heartbeat ----------

    def agent_started(self, agent_id: str, task_id: str, role: str, model: str = "") -> None:
        now = time.time()
        with self._lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO swarm_agents"
                "(agent_id,task_id,role,model,status,started_at,heartbeat_at,finished_at,last_error) "
                "VALUES(?,?,?,?, 'running',?,?,NULL,'')",
                (str(agent_id), str(task_id), redact_sensitive_text(role, limit=80), redact_sensitive_text(model, limit=160), now, now))
            self._conn.commit()

    def agent_heartbeat(self, agent_id: str) -> bool:
        with self._lock:
            cur = self._conn.execute(
                "UPDATE swarm_agents SET heartbeat_at=? WHERE agent_id=? AND status='running'",
                (time.time(), str(agent_id)))
            self._conn.commit()
            return cur.rowcount == 1

    def agent_finished(self, agent_id: str, status: str = "succeeded", error: str = "") -> bool:
        allowed = {"succeeded", "failed", "cancelled"}
        if status not in allowed:
            raise ValueError("invalid terminal agent status")
        with self._lock:
            cur = self._conn.execute(
                "UPDATE swarm_agents SET status=?,heartbeat_at=?,finished_at=?,last_error=? "
                "WHERE agent_id=? AND status='running'",
                (status, time.time(), time.time(), redact_sensitive_text(error, limit=600), str(agent_id)))
            self._conn.commit()
            return cur.rowcount == 1

    def agents_for_task(self, task_id: str, stale_after: int = 30) -> list[dict]:
        now = time.time()
        with self._lock:
            rows = self._conn.execute(
                "SELECT agent_id,task_id,role,model,status,started_at,heartbeat_at,"
                "finished_at,last_error FROM swarm_agents WHERE task_id=? "
                "ORDER BY started_at,agent_id", (str(task_id),)).fetchall()
        result = []
        for row in rows:
            item = dict(row)
            if item["status"] == "running" and now - item["heartbeat_at"] > max(5, int(stale_after)):
                item["status"] = "stale"
            result.append(item)
        return result

    # ---------- phase-synchronized agent message bus ----------

    def publish_message(self, rel: str, sender: str, body: str,
                        recipient: str = "*", kind: str = "update") -> bool:
        """Persist a task-scoped handoff; reject flags, credentials and empty payloads."""
        rel = str(rel or "").strip()
        sender = str(sender or "").strip()[:80]
        recipient = str(recipient or "*").strip()[:80]
        kind = str(kind or "update").strip()[:40]
        body = str(body or "").strip()
        if not rel or not sender or not body:
            return False
        if re.search(r"(?i)(?:flag\s*[:{]|(?:ctf|picoctf|htb)\s*\{|bearer\s+|authorization\s*[:=]|(?:token|api[_-]?key|password|passwd|secret)\s*[:=]|\bsk-[A-Za-z0-9_-]{12,}|\bgh[pousr]_[A-Za-z0-9]{12,})", body):
            return False
        body = body[:12000]
        with self._lock:
            self._conn.execute(
                "INSERT INTO swarm_messages(rel,sender,recipient,kind,body,created) VALUES(?,?,?,?,?,?)",
                (rel, sender, recipient, kind, body, time.time()))
            self._conn.commit()
        return True

    def messages_for(self, rel: str, recipient: str | None = None,
                     after_id: int = 0, limit: int = 30) -> list[dict]:
        """Read only messages for this challenge and the requested recipient/broadcast."""
        cap = max(1, min(100, int(limit)))
        with self._lock:
            if recipient:
                rows = self._conn.execute(
                    "SELECT id,sender,recipient,kind,body,created FROM swarm_messages "
                    "WHERE rel=? AND id>? AND recipient IN ('*',?) ORDER BY id LIMIT ?",
                    (str(rel), int(after_id), str(recipient), cap)).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT id,sender,recipient,kind,body,created FROM swarm_messages "
                    "WHERE rel=? AND id>? ORDER BY id LIMIT ?",
                    (str(rel), int(after_id), cap)).fetchall()
        return [dict(row) for row in rows]

    def message_brief(self, rel: str, recipient: str | None = None,
                      limit: int = 12) -> str:
        rows = self.messages_for(rel, recipient=recipient, limit=limit)
        return "\n".join(
            f"[{row['kind']} | {row['sender']} -> {row['recipient']}] {row['body'][:1800]}"
            for row in rows
        )

    # ---------- 简报 ----------

    def brief_for(self, rel: str, category: str, exclude_flags_of: set[str] | None = None) -> str:
        """给某个 worker 的本题简报。

        内容：
          - 同类题的通用事实（不含其他题的 flag）
          - 这道题自己的历史尝试（重派时最关键：别重复死路）
          - 团队规模与进度（让它知道自己不是一个人在解）
        """
        cat = (category or "").strip().lower()
        parts: list[str] = []

        fs = self.facts(cat, MAX_FACTS_IN_BRIEF)
        if fs:
            parts.append(f"== {cat} 类已确认事实（团队其他成员留下）==")
            for f in fs:
                parts.append(f"  · {f['fact']}")
        else:
            parts.append(f"== {cat} 类暂无共享事实：你是这一类第一个开工的 ==")

        evs = self.evidence_for(rel, 12)
        if evs:
            parts.append("")
            parts.append("== 本题已有证据账本（来源可追溯）==")
            for e in evs:
                parts.append(f"  - [{e['kind']}] {e['source']}: {e['summary'][:220]} (置信度 {e['confidence']:.2f})")

        ats = self.attempts(rel, MAX_ATTEMPTS_IN_BRIEF)
        if ats:
            parts.append("")
            parts.append("== 这道题已经试过的方向（不要重复）==")
            for a in ats:
                res = (a["result"] or "无结论").replace("\n", " ")[:200]
                parts.append(f"  - 假设：{a['hypothesis'][:160]}")
                parts.append(f"    结果：{res}")

        others = [r for r in self.solved().keys() if str(r) != str(rel)]
        if others:
            parts.append("")
            parts.append(f"== 团队进度 == 已有 {len(others)} 道题被其他成员解出。"
                         f"不要去看它们的 writeup 或 flag —— 只说明这类题是可解的。")

        return "\n".join(parts)


def main() -> int:
    import argparse
    ap = argparse.ArgumentParser(description="查看团队黑板")
    ap.add_argument("--path", default=DEFAULT_PATH)
    ap.add_argument("--topic", help="只看某个 topic 的 facts")
    ap.add_argument("--rel", help="只看某道题的 attempts")
    ap.add_argument("--reset", action="store_true", help="清空黑板")
    a = ap.parse_args()

    if a.reset:
        for p in (a.path, a.path + "-wal", a.path + "-shm"):
            try:
                os.remove(p)
            except Exception:
                pass
        print(f"已清空 {a.path}")
        return 0

    if not os.path.exists(a.path):
        print(f"黑板不存在：{a.path}")
        return 0

    bb = Blackboard(a.path)
    print("== solved ==")
    for k, v in bb.solved().items():
        print(f"  {k}: {v}")
    print("\n== facts ==")
    for f in bb.facts(a.topic, 100):
        print(f"  [{f['topic']}] {f['fact']}   ({f['source']})")
    if a.rel:
        print(f"\n== attempts of {a.rel} ==")
        for x in bb.attempts(a.rel, 100):
            print(f"  - {x['hypothesis']}  ->  {x['result']}")
    bb.close()
    return 0


if __name__ == "__main__":
    import sys
    sys.exit(main())