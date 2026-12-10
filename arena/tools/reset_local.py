# -*- coding: utf-8 -*-
"""重置本地演练数据，保留资产。

删：work* / writeup* / flag.txt / submit.log / plan.md / HANDOFF.md / notes.md
    monitor.log / run-*.log / 临时 _*.txt / raw_details.json / evidence/ / _js/
    .cf_monitor_state.json / .cf_blackboard.db
留：files/ task.json 题目.md 全部代码 agents skills tools
"""
import io
import json
import os
import shutil
import subprocess
import sys

ROOT = r"D:\ctf测试对话记录\agent\cf-orchestrator-agent"
CH = os.path.join(ROOT, "challenges", "ai-events-1")

PRODUCT_DIRS = {"work", "work_r2", "work_r3", "work_r4",
                "evidence", "_js"}
PRODUCT_FILES = {"writeup.md", "writeup_r3.md", "writeup_r2.md",
                 "flag.txt", "flag_r3.txt", "submit.log",
                 "plan.md", "HANDOFF.md", "notes.md",
                 "monitor.log", "raw_details.json",
                 ".cf_monitor_state.json", ".cf_monitor_state.json.bak",
                 ".cf_blackboard.db",
                 "run-32.log", "run-32.log.err",
                 "_a2.txt", "_all_tasks.txt", "_arch.txt", "_arch2.txt",
                 "_arch3.txt", "_chk01.txt", "_js_out.txt", "_p01.txt",
                 "_probe_out.txt", "_war.txt"}

KEEP_ALWAYS = {"task.json", "题目.md", "files"}

dry = "--apply" not in sys.argv
removed_dirs = 0
removed_files = 0
freed = 0
detail = []


def rm_dir(p):
    global removed_dirs, freed
    for r, ds, fs in os.walk(p):
        for f in fs:
            try:
                freed += os.path.getsize(os.path.join(r, f))
            except OSError:
                pass
    if not dry:
        shutil.rmtree(p, ignore_errors=True)
    removed_dirs += 1
    detail.append(("DIR ", p))


def rm_file(p):
    global removed_files, freed
    try:
        freed += os.path.getsize(p)
    except OSError:
        pass
    if not dry:
        try:
            os.remove(p)
        except OSError:
            return
    removed_files += 1
    detail.append(("FILE", p))


# 1) 每题目录
if os.path.isdir(CH):
    for name in sorted(os.listdir(CH)):
        cd = os.path.join(CH, name)
        if not os.path.isdir(cd):
            continue
        for entry in os.listdir(cd):
            p = os.path.join(cd, entry)
            if entry in KEEP_ALWAYS:
                continue
            if os.path.isdir(p) and entry in PRODUCT_DIRS:
                rm_dir(p)
            elif os.path.isdir(p) and entry.startswith("work"):
                rm_dir(p)
            elif os.path.isfile(p) and (entry in PRODUCT_FILES
                                        or entry.startswith("flag")
                                        or entry.startswith("writeup")):
                rm_file(p)

# 2) 根目录
for entry in list(os.listdir(ROOT)):
    p = os.path.join(ROOT, entry)
    if entry in PRODUCT_DIRS:
        rm_dir(p)
    elif entry in PRODUCT_FILES:
        rm_file(p)
    elif os.path.isfile(p) and entry.startswith("_") and entry.endswith(".txt"):
        rm_file(p)

# 3) 汇总
print("=" * 64)
print("模式：", "DRY-RUN（加 --apply 才真删）" if dry else "已执行")
print("=" * 64)
print(f"  目录 {removed_dirs} 个")
print(f"  文件 {removed_files} 个")
print(f"  释放 {freed / 1024 / 1024:.1f} MB")

if removed_dirs or removed_files:
    print()
    for kind, p in detail[:40]:
        print(f"  {kind} {os.path.relpath(p, ROOT)}")
    if len(detail) > 40:
        print(f"  ... 另 {len(detail) - 40} 项")

print()
print("=== 保留检查（每题应只剩 3 项）===")
if os.path.isdir(CH):
    for name in sorted(os.listdir(CH)):
        cd = os.path.join(CH, name)
        if os.path.isdir(cd):
            left = sorted(os.listdir(cd))
            ok = set(left) <= KEEP_ALWAYS
            print(f"  {'OK ' if ok else '!! '} {name:26s} {left}")