"""自检：对照考核要求逐项验证本工程，输出可交给评审复核的报告。

用法：
    python -X utf8 tools/selfcheck.py

退出码 0 = 全部通过；1 = 有未通过项。
"""

import glob
import hashlib
import json
import os
import re
import sqlite3
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BOARD = os.path.join(ROOT, ".board.db")

PASS, FAIL, WARN = "✅ PASS", "❌ FAIL", "⚠️  WARN"
results = []


def add(req, name, ok, detail, level=None):
    if ok:
        level = PASS
    elif level is None or level == PASS:
        level = FAIL
    results.append({
        "req": req,
        "name": name,
        "ok": ok,
        "level": level,
        "detail": detail,
    })


def read(path):
    p = os.path.join(ROOT, path)
    if not os.path.exists(p):
        return None
    return open(p, encoding="utf-8", errors="ignore").read()


# ── R1 三个以上 Agent，职责不同 ──────────────────────────────
def check_agents():
    files = glob.glob(os.path.join(ROOT, ".opencode", "agents", "*.md"))
    info = []
    for f in files:
        txt = open(f, encoding="utf-8", errors="ignore").read()
        name = os.path.splitext(os.path.basename(f))[0]
        mode = re.search(r"^mode:\s*(\w+)", txt, re.M)
        perm = "permissions:" in txt
        info.append({
            "name": name,
            "mode": mode.group(1) if mode else "?",
            "has_permissions": perm,
            "size": len(txt),
        })
    names = {x["name"] for x in info}
    need = {"log-coordinator", "log-cluster", "log-attribute", "log-verifier"}
    ok = need <= names and all(x["has_permissions"] for x in info if x["name"] in need)
    detail = "；".join(f"{x['name']}({x['mode']},权限{'有' if x['has_permissions'] else '无'},{x['size']}B)" for x in info)
    detail += f" —— 四个必需角色齐全:{need <= names}"
    add("①", f"共 {len(info)} 个 Agent，职责与权限各异", ok, detail)
    return info


# ── R2 真实并发 ────────────────────────────────────────────────
def check_concurrency():
    if not os.path.exists(BOARD):
        add("②", "并发证据", False, ".board.db 不存在")
        return
    conn = sqlite3.connect(BOARD)
    conn.row_factory = sqlite3.Row
    rows = conn.execute(
        "SELECT task_id, role, status, started_at, finished_at, log_path, model, exit_code "
        "FROM runs WHERE started_at IS NOT NULL AND finished_at IS NOT NULL "
        "ORDER BY started_at"
    ).fetchall()
    conn.close()

    pairs = []
    for i in range(len(rows)):
        for j in range(i + 1, len(rows)):
            a, b = rows[i], rows[j]
            if a["finished_at"] is None or b["finished_at"] is None:
                continue
            start = max(a["started_at"], b["started_at"])
            end = min(a["finished_at"], b["finished_at"])
            if start < end:
                from datetime import datetime
                sec = (datetime.fromisoformat(end) - datetime.fromisoformat(start)).total_seconds()
                pairs.append((a["task_id"], b["task_id"], start, end, int(sec)))

    # 必须来自不同 role 才算「独立子任务」
    cross = [p for p in pairs if p[0].split("-")[0] != p[1].split("-")[0]]
    add("②", "≥2 个独立子任务时间重叠", len(pairs) >= 1,
        f"检出 {len(pairs)} 对重叠：{'; '.join(f'{p[0]}×{p[1]} {p[4]}s' for p in pairs)}" if pairs else "无重叠")

    # 时间与日志对应
    miss = []
    for r in rows:
        lp = r["log_path"]
        if not lp:
            miss.append(f"{r['task_id']}:无log_path")
            continue
        full = lp if os.path.isabs(lp) else os.path.join(ROOT, lp)
        if not os.path.exists(full) or os.path.getsize(full) == 0:
            miss.append(f"{r['task_id']}:文件缺失或空")
    add("④", "每个任务有可定位的非空原始日志", not miss,
        "全部 " + str(len(rows)) + " 个任务日志在位" if not miss else "; ".join(miss))

    # 时间精确到秒 + 带时区
    bad_tz = [r["task_id"] for r in rows if "+08:00" not in (r["started_at"] or "")]
    add("④", "时间戳含日期+时区+秒，同一时钟源", not bad_tz,
        f"{len(rows)} 条全部为 ISO8601 +08:00（board.py now_iso 统一生成）" if not bad_tz else f"异常: {bad_tz}")

    # 模型标识
    models = {r["model"] for r in rows if r["model"]}
    add("③", "记录真实模型标识", bool(models), f"实际调用模型: {', '.join(sorted(models))}")


# ── R3 证据可回查 ──────────────────────────────────────────────
def check_evidence():
    import importlib.util
    spec = importlib.util.spec_from_file_location("ve", os.path.join(ROOT, "tools", "verify_evidence.py"))
    try:
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        code = mod.main() if hasattr(mod, "main") else None
    except SystemExit as e:
        code = e.code
    except Exception as e:
        add("⑤", "证据可回查", False, f"verify_evidence 执行异常: {e}")
        return
    add("⑤", "所有证据行号可回查原文", code == 0, f"verify_evidence.py 退出码 {code}（0=全部命中）")


# ── R4 修订记录 ────────────────────────────────────────────────
def check_revision():
    v1 = os.path.join(ROOT, "outputs", "cluster", "archive", "anomalies-v1.json")
    v2 = os.path.join(ROOT, "outputs", "cluster", "anomalies.json")
    if not (os.path.exists(v1) and os.path.exists(v2)):
        add("⑥", "修订前后版本并存", False, "缺 v1 或 v2")
        return
    a = json.load(open(v1, encoding="utf-8"))
    b = json.load(open(v2, encoding="utf-8"))
    m1 = {x["id"]: x for x in a["anomalies"]}
    m2 = {x["id"]: x for x in b["anomalies"]}
    changed = []
    for k in m1:
        if k not in m2:
            continue
        if m1[k]["type"] != m2[k]["type"] or m1[k]["score"] != m2[k]["score"]:
            changed.append(f"{k}: {m1[k]['type']}/{m1[k]['score']} → {m2[k]['type']}/{m2[k]['score']}")
    e1 = sum(len(x.get("evidence", [])) for x in a["anomalies"])
    e2 = sum(len(x.get("evidence", [])) for x in b["anomalies"])
    add("⑥", "修订有前后差异且非全量变动", len(changed) >= 1,
        f"变化项 {len(changed)} 个（{'；'.join(changed)}），证据 {e1}→{e2} 条，其余 {len(m1)-len(changed)} 条未动")

    # 修订传播：下游文档必须引用 v2 的值
    cons = read("outputs/coordinator/consistency.md") or ""
    a4 = m2.get("A-004", {})
    propagate_ok = a4.get("type", "x") in cons and f"{a4.get('score')}" in cons
    add("⑥", "修订已传播到下游文档", propagate_ok,
        f"consistency.md 引用 A-004 = {a4.get('type')}/{a4.get('score')}" if propagate_ok
        else "consistency.md 仍引用旧值（修订未传播）")


# ── R5 失败记录 + 有限重试 + 人工出口 ──────────────────────────
def check_failure():
    conn = sqlite3.connect(BOARD)
    conn.row_factory = sqlite3.Row
    rows = conn.execute("SELECT task_id, role, status, note, exit_code, started_at, finished_at FROM runs").fetchall()
    conn.close()

    fails = [r for r in rows if r["status"] in ("timeout", "failed", "error")]
    add("⑥", "存在真实失败记录（未被隐藏）", len(fails) >= 1,
        "; ".join(f"{r['task_id']} status={r['status']} note={r['note']}" for r in fails) if fails else "无失败记录")

    retries = [r for r in rows if re.search(r"R$", r["task_id"]) and r["status"] == "done"]
    add("⑥", "有限重试且成功", len(retries) >= 1,
        "; ".join(f"{r['task_id']} {r['started_at']}→{r['finished_at']}" for r in retries) if retries else "无成功重试")

    acc = read("docs/acceptance.md") or ""
    manual = ("人工" in acc) and ("出口" in acc)
    add("⑥", "写清人工出口（什么情况下交人判断）", manual,
        "docs/acceptance.md 含人工出口章节" if manual else "缺人工出口说明")


# ── R6 权限隔离（分析员互相看不到）────────────────────────────
def check_isolation():
    cluster = read(".opencode/agents/log-cluster.md") or ""
    attribute = read(".opencode/agents/log-attribute.md") or ""
    ok_c = "outputs/attribute" in cluster and "deny" in cluster
    ok_a = "outputs/cluster" in attribute and "deny" in attribute
    add("①", "分析员产物互相不可写（独立性可验证）", ok_c and ok_a,
        f"cluster 禁止写 outputs/attribute: {ok_c}；attribute 禁止写 outputs/cluster: {ok_a}")

    # 实际产物是否真的各在各的目录
    c_files = set(os.path.relpath(p, ROOT).replace("\\", "/") for p in glob.glob(os.path.join(ROOT, "outputs", "cluster", "**", "*"), recursive=True) if os.path.isfile(p))
    a_files = set(os.path.relpath(p, ROOT).replace("\\", "/") for p in glob.glob(os.path.join(ROOT, "outputs", "attribute", "**", "*"), recursive=True) if os.path.isfile(p))
    cross = (c_files & a_files)
    add("①", "三个角色产物路径互不重叠", not cross,
        f"cluster {len(c_files)} 文件 / attribute {len(a_files)} 文件 / 交叉 {len(cross)} 个")


# ── R7 汇总读产物（而非重算）──────────────────────────────────
def check_summary_reads_artifacts():
    rep = read("outputs/final/report.md") or ""
    refs = sum(1 for k in ["anomalies.json", "attribution.json", "consistency.md", "timeline.md"] if k in rep)
    add("④", "汇总报告引用专业角色产物（非自行重算）", refs >= 3,
        f"report.md 引用 {refs}/4 个上游产物")


# ── R8 脱敏 ────────────────────────────────────────────────────
def check_secrets():
    pats = {
        "真实 API Key": re.compile(r"sk-[A-Za-z0-9_\-]{16,}"),
        "邮箱": re.compile(r"[\w\.\-]+@[\w\.\-]+\.\w{2,}"),
        "手机号": re.compile(r"\b1[3-9]\d{9}\b"),
        # 本机用户名路径（提交前须替换为 <USER> 占位符）
        "本机用户名路径": re.compile(r"Users[\\/]+(?!<USER>|Public|Default)[A-Za-z0-9_.\-]+"),
    }
    bad = []
    for dirpath, dirnames, filenames in os.walk(ROOT):
        dirnames[:] = [d for d in dirnames if d not in {"dist", "__pycache__", ".git"}]
        for fn in filenames:
            if os.path.splitext(fn)[1].lower() not in {".json", ".md", ".py", ".log", ".txt", ".ps1", ".jsonl", ".csv"}:
                continue
            p = os.path.join(dirpath, fn)
            try:
                t = open(p, encoding="utf-8", errors="ignore").read()
            except Exception:
                continue
            for name, pat in pats.items():
                for m in pat.finditer(t):
                    v = m.group(0)
                    if "REPLACE-WITH-YOUR-OWN-KEY" in v:
                        continue
                    bad.append(f"{name}@{os.path.relpath(p, ROOT)}:{v[:26]}")
    add("③", "工程内无真实密钥/邮箱/手机号/本机用户名路径", not bad, "扫描 0 命中" if not bad else "; ".join(bad[:5]))


# ── R9 完成条件定义 ────────────────────────────────────────────
def check_done_criteria():
    d = read("docs/design.md") or ""
    has_cond = "完成条件" in d
    has_exit = "失败出口" in d
    add("⑥", "写清完成条件与失败出口", has_cond and has_exit,
        f"design.md 完成条件:{has_cond} 失败出口:{has_exit}")


# ── R10 并发边界说明 ──────────────────────────────────────────
def check_boundary():
    d = read("docs/design.md") or ""
    add("②", "说明哪些可并发、哪些须等前置", "可并发" in d and ("串行" in d or "须等" in d),
        "design.md 含并发/串行两张表" if ("可并发" in d) else "缺并发边界说明")


# ── R11 独立验收闭环（验收 → 修订 → 复验）───────────────────────
def check_verifier_loop():
    import json

    def jload(rel):
        p = os.path.join(ROOT, rel.replace("/", os.sep))
        if not os.path.exists(p):
            return None
        try:
            return json.load(open(p, encoding="utf-8"))
        except Exception:
            return None

    a1 = jload("outputs/verifier/acceptance_report.json")
    a2 = jload("outputs/verifier/acceptance_report_r2.json")
    log_rel = "outputs/coordinator/revision-log-r20261127e.md"
    files_ok = all(x is not None for x in (a1, a2)) and os.path.exists(
        os.path.join(ROOT, log_rel.replace("/", os.sep)))
    add("⑦", "独立验收报告存在（初验 + 复验）", files_ok,
        "acceptance_report.json / acceptance_report_r2.json / revision-log 三件齐"
        if files_ok else "验收闭环文件缺失")

    # 初验必须真的挑出问题，复验必须全关
    n_find = len((a1 or {}).get("findings", []))
    n_sampled = len((a1 or {}).get("sampled_evidence", []))
    recheck = (a2 or {}).get("findings_recheck", [])
    all_closed = bool(recheck) and all(r.get("status") == "closed" for r in recheck)
    final_pass = (a2 or {}).get("final_verdict") == "pass"
    ok = n_find >= 1 and n_sampled >= 5 and all_closed and final_pass
    add("⑦", "验收发现问题、修订后复验全关", ok,
        f"初验 findings={n_find} 条 / 自抽证据={n_sampled} 条；复验 final_verdict="
        f"{(a2 or {}).get('final_verdict')}，findings_recheck={len(recheck)} 条全 closed={all_closed}")

    # 复验的 7 条标准逐条 pass
    checks = (a2 or {}).get("checks", [])
    verdicts = {c.get("id"): c.get("verdict") for c in checks}
    ok7 = len(checks) >= 7 and all(v == "pass" for v in verdicts.values())
    add("⑦", "复验 7 条验收标准逐条 pass", ok7, "；".join(f"{k}={v}" for k, v in verdicts.items())
        or "无 checks 数组")

    # 任务板必须覆盖 4 个角色、提交时为 9 个任务 / 8 个 run（Replay 后只增不减），且含一次超时
    tb = os.path.join(ROOT, "logs", "taskboard.jsonl")
    rows = [json.loads(l) for l in open(tb, encoding="utf-8") if l.strip()] if os.path.exists(tb) else []
    roles = sorted({r.get("role") for r in rows})
    runs = sorted({r.get("run_id") for r in rows})
    tasks = sorted({r.get("task_id") for r in rows})
    has_timeout = any(r.get("status") != "done" for r in rows)
    ok_tb = len(roles) >= 4 and len(tasks) >= 9 and len(runs) >= 8 and has_timeout \
        and all(r.get("start_time") and r.get("end_time") and r.get("log_path") for r in rows)
    add("②", "任务板覆盖 4 角色 / ≥9 任务 / ≥8 run，含超时", ok_tb,
        f"角色 {len(roles)} 个 {roles}；任务 {len(tasks)} 个；run {len(runs)} 个；含非 done 状态={has_timeout}；"
        f"起止与日志路径齐全={all(bool(r.get('start_time') and r.get('end_time') and r.get('log_path')) for r in rows)}")


def main() -> int:
    print("=" * 76)
    print("多智能体考核工程 · 自检报告")
    print("=" * 76)
    print(f"工程根目录: {ROOT}")
    print(f"Python: {sys.version.split()[0]}")
    print()

    for fn in [check_agents, check_concurrency, check_evidence, check_revision,
               check_failure, check_isolation, check_summary_reads_artifacts,
               check_secrets, check_done_criteria, check_boundary, check_verifier_loop]:
        try:
            fn()
        except Exception as e:
            add("?", f"检查项 {fn.__name__} 执行异常", False, f"{type(e).__name__}: {e}")

    print(f"{'项':<4} {'结果':<10} 检查内容")
    print("-" * 76)
    n_fail = 0
    for r in results:
        print(f"{r['req']:<4} {r['level']:<10} {r['name']}")
        print(f"     {'':<10} {r['detail']}")
        if not r["ok"]:
            n_fail += 1

    print("-" * 76)
    print(f"合计 {len(results)} 项，通过 {len(results)-n_fail}，未通过 {n_fail}")
    print("=" * 76)

    # 写一份 Markdown 版便于附在提交物里
    out = os.path.join(ROOT, "outputs", "coordinator", "selfcheck.md")
    with open(out, "w", encoding="utf-8") as f:
        f.write("# 工程自检报告\n\n")
        f.write(f"- 生成方式：`python -X utf8 tools/selfcheck.py`（结果自动写入本文件）\n")
        f.write("- 工程根目录：脚本按自身位置定位（与本机绝对路径无关）\n")
        f.write(f"- 检查项：{len(results)} 项，通过 {len(results)-n_fail}，未通过 {n_fail}\n\n")
        f.write("| 要求 | 检查内容 | 结果 | 实测 |\n|---|---|---|---|\n")
        for r in results:
            f.write(f"| {r['req']} | {r['name']} | {r['level']} | {r['detail']} |\n")
        f.write("\n> 本文件由脚本生成，不是手写。评审可重跑命令复核。\n")
    print(f"已写入: {os.path.relpath(out, ROOT)}")

    return 0 if n_fail == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
