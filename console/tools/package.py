"""打包提交：清理临时文件、校验敏感信息、生成 zip。

用法：
    python -X utf8 tools/package.py
"""

import os
import re
import shutil
import subprocess
import sys
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DIST = os.path.join(ROOT, "dist")
PKG = os.path.join(DIST, "河南工业贸易职业学院-石朕豪")

EXCLUDE_DIRS = {"__pycache__", "dist", ".git", ".venv", "node_modules", ".pytest_cache"}
EXCLUDE_EXT = {".pyc", ".pyo", ".log.gz"}
# 超大中间产物不随包提交（可由 work/ 下的脚本重生），避免评审打开一坨 dump
MAX_WORK_JSON = 1_000_000
skipped = []

EXCLUDE_FILES = {".board.db-wal", ".board.db-shm"}


def iter_files(root):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in EXCLUDE_DIRS]
        for fn in filenames:
            fp = os.path.join(dirpath, fn)
            if "work" in os.path.relpath(dirpath, ROOT).split(os.sep) \
                    and fn.endswith(".json") and os.path.getsize(fp) > MAX_WORK_JSON:
                skipped.append(os.path.relpath(fp, ROOT))
                continue
            if os.path.splitext(fn)[1].lower() in EXCLUDE_EXT:
                continue
            if fn in EXCLUDE_FILES:
                continue
            yield os.path.join(dirpath, fn)


def main() -> int:
    print("=" * 70)
    print("打包提交包")
    print("=" * 70)

    # 1) 清临时目录
    for junk in ["__pycache__"]:
        for dirpath, dirnames, _ in os.walk(ROOT):
            if junk in dirnames:
                p = os.path.join(dirpath, junk)
                print(f"  清除 {p}")
                shutil.rmtree(p, ignore_errors=True)

    # 2) 敏感信息检查
    print("\n[1/4] 敏感信息检查")
    patterns = {
        "真实 API Key": re.compile(r"sk-[A-Za-z0-9_\-]{16,}"),
        "邮箱": re.compile(r"[\w\.\-]+@[\w\.\-]+\.\w{2,}"),
        "手机号": re.compile(r"\b1[3-9]\d{9}\b"),
        # 本机用户名路径：C:\Users\<名字> / C:/Users/<名字>，<USER> 占位符与系统目录放行
        "本机用户名路径": re.compile(
            r"Users[\\/]+(?!<USER>|Public|Default)[A-Za-z0-9_.\-]+"),
    }
    bad = 0
    for f in iter_files(ROOT):
        if f.startswith(DIST):
            continue
        if os.path.splitext(f)[1].lower() not in {".json", ".md", ".py", ".log", ".txt", ".ps1", ".bat", ".cmd"}:
            continue
        try:
            text = open(f, encoding="utf-8", errors="ignore").read()
        except Exception:
            continue
        for name, pat in patterns.items():
            for m in pat.finditer(text):
                val = m.group(0)
                # 占位符放行
                if "REPLACE-WITH-YOUR-OWN-KEY" in val or val.startswith("sk-REPLACE"):
                    continue
                print(f"  ✗ [{name}] {os.path.relpath(f, ROOT)}  ->  {val[:40]}")
                bad += 1
    if bad:
        print(f"\n  发现 {bad} 处敏感信息，停止打包")
        return 1
    print("  ✓ 无真实密钥/邮箱/手机号/本机用户名路径")

    # 3) 复制
    print("\n[2/4] 复制文件")
    if os.path.isdir(DIST):
        shutil.rmtree(DIST, ignore_errors=True)
    os.makedirs(PKG, exist_ok=True)
    n = 0
    total = 0
    for f in iter_files(ROOT):
        rel = os.path.relpath(f, ROOT)
        dst = os.path.join(PKG, rel)
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        shutil.copy2(f, dst)
        n += 1
        total += os.path.getsize(f)
    if skipped:
        print(f"  跳过 {len(skipped)} 个超大中间产物（可由 work/ 脚本重生）:")
        for s in dict.fromkeys(skipped):
            print(f"      {s}")
    print(f"  {n} 个文件 / {total/1024/1024:.1f} MB")

    # 4) 完整性自检
    print("\n[3/4] 完整性自检")
    must = [
        "README.md", "AGENTS.md", "opencode.json",
        ".opencode/agents/log-coordinator.md",
        ".opencode/agents/log-cluster.md",
        ".opencode/agents/log-attribute.md",
        ".opencode/agents/log-verifier.md",
        "logs/r20261127d-verify/T-005.log",
        "logs/r20261127e-revise/T-006.log",
        "logs/r20261127f-verify2/T-007.log",
        "logs/r20261127d-verify/_summary.json",
        "logs/r20261127e-revise/_summary.json",
        "logs/r20261127f-verify2/_summary.json",
        "plans/plan-r20261127d-verify.json",
        "plans/plan-r20261127e-revise.json",
        "plans/plan-r20261127f-verify2.json",
        "outputs/verifier/acceptance_report.json",
        "outputs/verifier/acceptance_report_r2.json",
        "outputs/coordinator/revision-log-r20261127e.md",
        "logs/taskboard.jsonl", "logs/taskboard.csv",
        "inputs/meta/task.md", "inputs/meta/schema.md",
        "tools/board.py", "tools/runner.py", "tools/verify_evidence.py", "tools/make_logs.py",
        "tools/selfcheck.py", "tools/reproduce.ps1", "tools/package.py",
        "tools/export_taskboard.py", "tools/artifact_status.py",
        "logs/opencode-version-note.md",
        "outputs/verifier/work/r2_verify.py", "outputs/verifier/work/r2_verify_run.txt",
        "docs/design.md", "docs/acceptance.md", "docs/faq.md", "docs/reproduce.md",
        "outputs/cluster/anomalies.json",
        "outputs/cluster/archive/anomalies-v1.json",
        "outputs/cluster/diff-v1-v2.md",
        "outputs/coordinator/selfcheck.md",
        "outputs/attribute/attribution.json",
        "outputs/final/report.md",
        "outputs/coordinator/consistency.md",
        "outputs/coordinator/timeline.md",
    ]
    miss = [m for m in must if not os.path.exists(os.path.join(PKG, m.replace("/", os.sep)))]
    if miss:
        print("  ✗ 缺失:")
        for m in miss:
            print(f"      {m}")
        return 1
    print(f"  ✓ {len(must)} 个关键文件齐全")

    # 5) zip
    print("\n[4/4] 生成 zip")
    zip_path = os.path.join(DIST, "河南工业贸易职业学院-石朕豪.zip")
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        for f in iter_files(PKG):
            zf.write(f, os.path.relpath(f, DIST))
    size = os.path.getsize(zip_path)
    print(f"  {zip_path}")
    print(f"  {size/1024/1024:.1f} MB")

    print("\n" + "=" * 70)
    print(f"完成：{n} 文件 / 解压 {total/1024/1024:.1f} MB / 压缩 {size/1024/1024:.1f} MB")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
