"""产物哈希台账 vs 磁盘现状。

背景（如实说明）：
    board.record_artifact() 只在 runner 运行时登记产物哈希，并对「同 task 同路径不同哈希」拒绝覆盖。
    但人工修订（改文件名、直接编辑已登记文件）不经过 runner，因此台账可能与磁盘不一致。
    本脚本把差异逐条列出来，不修改任何东西。

用法：
    python -X utf8 tools/artifact_status.py

退出码恒为 0（本脚本是"如实展示"，不是断言）。
"""

from __future__ import annotations

import hashlib
import os
import sqlite3
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import board  # noqa: E402


def sha(path: str) -> str:
    return board.sha256_file(path)[0]


def candidates(rel: str) -> list[str]:
    """登记路径之外，人工修订可能把文件挪到哪里。"""
    d, fn = os.path.split(rel)
    out = [rel]
    if d:
        out.append(os.path.join(d, "archive", fn))
        out.append(os.path.join(d, "archive", fn.replace("-v2", "-v1")))
        out.append(rel.replace("-v2", ""))
        out.append(rel.replace("-v1", ""))
    return list(dict.fromkeys(out))


def main() -> int:
    with board.connect() as conn:
        rows = conn.execute(
            "SELECT task_id, path, sha256, size, created FROM artifacts ORDER BY created").fetchall()
    print(f"{'task':8s} {'状态':10s} 登记路径  →  现状")
    print("-" * 78)
    tally = {}
    for r in rows:
        reg = r["path"].replace("\\", "/")
        # 先在所有候选位置里找哈希一致的（= 文件被改名/归档，内容未动）；找不到再看登记路径现状
        moved_to = next((c for c in candidates(reg)
                         if c != reg and os.path.exists(os.path.join(ROOT, c))
                         and sha(os.path.join(ROOT, c)) == r["sha256"]), None)
        if moved_to:
            status, now_path, now_sha = "moved", moved_to, r["sha256"]
        elif os.path.exists(os.path.join(ROOT, reg)):
            now_sha = sha(os.path.join(ROOT, reg))
            status = "match" if now_sha == r["sha256"] else "changed"
            now_path = reg
        else:
            status, now_path, now_sha = "MISSING", "", ""
        tally[status] = tally.get(status, 0) + 1
        short = lambda s: (s or "")[:12]  # noqa: E731
        line = f"{r['task_id']:8s} {status:10s} {reg}"
        if status == "moved":
            line += f"  →  {now_path}  sha {short(now_sha)}（内容未动，仅位置变）"
        elif status != "match":
            line += f"  →  {now_path or '(未找到)'}  登记 {short(r['sha256'])} / 现状 {short(now_sha)}"
        print(line)
    print("-" * 78)
    print(f"共 {len(rows)} 条登记：一致 {tally.get('match', 0)}，已移动 {tally.get('moved', 0)}，"
          f"内容已变 {tally.get('changed', 0)}，缺失 {tally.get('MISSING', 0)}")
    if tally.get("changed") or tally.get("moved") or tally.get("MISSING"):
        print("说明：这些差异来自人工修订（改名 / 直接编辑），未经 runner，属记录层的已知边界，见 README §6 与 §8。")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
