"""并发调度器：按 plan.json 同时启动多个 OpenCode 子进程，并把证据全部落盘。

与旧版（ctf-agent v6.0 的 monitor.py）的关键差别：

| 项 | 旧版 | 本版 |
|---|---|---|
| run_id / task_id | 无 | 每个任务都有，写进 board.db 与文件名 |
| 起止时间 | 无 | started_at / finished_at，ISO8601 带 +08:00，精确到秒 |
| 原始日志 | `os.unlink()` 用完即删 | `logs/<run_id>/<task_id>.log` **永久保留** |
| 产物登记 | 无 | 写 SHA256 进 artifacts 表，重复写入不同内容直接拒绝 |
| 并发证据 | 无法证明 | `python tools/board.py overlaps <run_id>` 一句话生成 |

用法：
    python -X utf8 tools/runner.py --plan plans/plan-001.json
    python -X utf8 tools/runner.py --plan plans/plan-001.json --concurrency 2 --dry-run

plan.json 结构：
    {
      "run_id": "r20261127a",
      "concurrency": 2,
      "timeout": 900,
      "tasks": [
        {"task_id": "T-001", "role": "log-cluster",   "input": "inputs/logs",
         "output": "outputs/cluster/anomalies.json",   "prompt": "..."},
        {"task_id": "T-002", "role": "log-attribute", "input": "inputs/logs",
         "output": "outputs/attribute/attribution.json", "prompt": "..."}
      ]
    }
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import board  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OPENCODE = os.environ.get(
    "OPENCODE_BIN",
    os.path.join(os.environ.get("LOCALAPPDATA", ""), "Programs",
                   "@opencodedesktop", "resources", "opencode-cli.exe"),
)
# 默认模型必须与 opencode.json 里配置的 provider 对齐（当前只配置了 deepseek），
# 否则 README 的复现命令不带 --model 时会因 provider 不存在而失败。可用环境变量 AGENT_MODEL 覆盖。
DEFAULT_MODEL = os.environ.get("AGENT_MODEL", "deepseek/deepseek-chat")

_print_lock = threading.Lock()


def log(msg: str) -> None:
    with _print_lock:
        print(msg, flush=True)


def run_one(run_id: str, task: dict, timeout: int, model: str, dry: bool) -> dict:
    task_id = task["task_id"]
    role = task["role"]
    out_rel = task["output"]
    in_rel = task.get("input", "")
    out_abs = os.path.join(ROOT, out_rel)
    log_rel = os.path.join("logs", run_id, f"{task_id}.log")
    log_abs = os.path.join(ROOT, log_rel)

    os.makedirs(os.path.dirname(out_abs), exist_ok=True)
    os.makedirs(os.path.dirname(log_abs), exist_ok=True)

    if dry:
        log(f"  [dry] {task_id} {role} → {out_rel}")
        return {"task_id": task_id, "status": "dry", "role": role}

    # 1) 占位：写 started_at。唯一索引拦重复执行
    try:
        started = board.claim(run_id, task_id, role, in_rel, out_rel, log_rel, model)
    except Exception as exc:  # sqlite3.IntegrityError 等
        log(f"  [skip] {task_id} 已被占用或重复执行: {exc}")
        return {"task_id": task_id, "status": "skipped", "reason": str(exc)}

    log(f"  [start] {task_id} {role} @ {started}")

    cmd = [OPENCODE, "run", "--agent", role, "--auto",
           "--format", "json", "--model", model, task["prompt"]]

    status, exit_code, note = "failed", None, ""
    try:
        # 日志必须落文件而非管道：opencode 会 fork 后台 server 继承 stdout，
        # 管道永远等不到 EOF。旧版因此踩过坑。
        with open(log_abs, "w", encoding="utf-8") as fh:
            fh.write(f"# task_id={task_id} role={role} run_id={run_id}\n")
            fh.write(f"# started_at={started}\n")
            fh.write(f"# cmd={' '.join(cmd[:-1])} <prompt:{len(task['prompt'])}ch>\n")
            fh.write("# " + "=" * 70 + "\n")
            fh.flush()
            proc = subprocess.run(cmd, cwd=ROOT, stdout=fh, stderr=subprocess.STDOUT,
                                  timeout=timeout, check=False)
            exit_code = proc.returncode
        status = "done" if exit_code == 0 else "failed"
        if exit_code != 0:
            note = f"exit={exit_code}"
    except subprocess.TimeoutExpired:
        status, note = "timeout", f"exceeded {timeout}s"
        with open(log_abs, "a", encoding="utf-8") as fh:
            fh.write(f"\n# TIMEOUT after {timeout}s\n")
    except Exception as exc:
        status, note = "failed", f"{type(exc).__name__}: {exc}"
        with open(log_abs, "a", encoding="utf-8") as fh:
            fh.write(f"\n# EXCEPTION {type(exc).__name__}: {exc}\n")

    finished = board.finish(run_id, task_id, status, exit_code, note)
    # 收尾标记：写进日志尾部，使「日志内容」与「board 时间」可双向核对。
    # 用追加模式，不覆盖子进程输出。
    try:
        with open(log_abs, "a", encoding="utf-8") as fh:
            fh.write(f"\n# finished_at={finished} status={status} exit={exit_code} note={note or 'ok'}\n")
    except Exception:
        pass
    log(f"  [end]   {task_id} {status} @ {finished}  ({note or 'ok'})")

    result = {"task_id": task_id, "role": role, "status": status,
              "started_at": started, "finished_at": finished,
              "log": log_rel.replace("\\", "/"), "output": out_rel}

    # 2) 产物登记：存在则记 SHA256，不存在就是真失败（不是"跑完了"）
    if os.path.exists(out_abs):
        art = board.record_artifact(run_id, task_id, out_rel)
        result["artifact"] = art
        if not art.get("ok"):
            result["status"] = "artifact_rejected"
            log(f"  [warn]  {task_id} 产物被拒: {art}")
    else:
        result["artifact"] = {"ok": False, "reason": "output_missing", "path": out_rel}
        log(f"  [warn]  {task_id} 未产出 {out_rel}")
    return result


def _oc_version():
    """读取 opencode-cli 版本，失败返回 unknown。"""
    try:
        out = subprocess.run([OPENCODE, "--version"], capture_output=True,
                             text=True, timeout=20)
        return (out.stdout or "").strip().splitlines()[0] or "unknown"
    except Exception:
        return "unknown"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--plan", required=True)
    ap.add_argument("--concurrency", type=int, default=0)
    ap.add_argument("--timeout", type=int, default=0)
    ap.add_argument("--model", default=DEFAULT_MODEL)
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()

    with open(os.path.join(ROOT, args.plan), encoding="utf-8") as fh:
        plan = json.load(fh)

    run_id = plan["run_id"]
    conc = args.concurrency or plan.get("concurrency", 2)
    timeout = args.timeout or plan.get("timeout", 900)
    tasks = plan["tasks"]

    log(f"run_id={run_id}  tasks={len(tasks)}  concurrency={conc}  timeout={timeout}s")
    log(f"model={args.model}")
    log("-" * 72)

    t0 = board.now_iso()
    results = []
    with ThreadPoolExecutor(max_workers=conc) as pool:
        futures = {pool.submit(run_one, run_id, t, timeout, args.model, args.dry_run): t
                   for t in tasks}
        for fut in as_completed(futures):
            try:
                results.append(fut.result())
            except Exception as exc:
                results.append({"status": "failed", "error": str(exc)})

    log("-" * 72)
    ok = sum(1 for r in results if r.get("status") == "done")
    log(f"完成 {ok}/{len(results)}   run_id={run_id}")
    log("并发证据:")
    pairs = board.compute_overlaps(run_id)
    if not pairs:
        log("  (无重叠任务对)")
    for p in pairs:
        log(f"  {p['task_a']} × {p['task_b']}  重叠 {p['overlap_start']} → {p['overlap_end']}")
        log(f"    日志: {p['log_a']}  |  {p['log_b']}")
    log(f"明细: python -X utf8 tools/board.py dump {run_id}")

    os.makedirs(os.path.join(ROOT, "logs", run_id), exist_ok=True)
    with open(os.path.join(ROOT, "logs", run_id, "_summary.json"), "w", encoding="utf-8") as fh:
        json.dump({"run_id": run_id,
        "opencode_version": _oc_version(),
        "model": args.model,
 "started": t0, "tasks": results,
                   "overlaps": pairs}, fh, ensure_ascii=False, indent=2)

    return 0 if ok == len(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
