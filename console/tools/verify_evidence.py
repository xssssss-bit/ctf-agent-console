"""独立验证：所有 evidence 的 file+line 是否真的指向 raw 原文。

这是考核验收标准第 2 条的自动检查，不依赖分析员的自检。
"""

import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TARGETS = [
    ("outputs/cluster/anomalies.json", "anomalies"),
    ("outputs/attribute/attribution.json", "chains"),
]


def load(p):
    full = os.path.join(ROOT, p)
    if not os.path.exists(full):
        return None
    with open(full, encoding="utf-8") as fh:
        return json.load(fh)


def collect(node, out):
    """递归收集所有含 file/line/raw 的 evidence。"""
    if isinstance(node, dict):
        if "file" in node and "line" in node:
            out.append(node)
        for v in node.values():
            collect(v, out)
    elif isinstance(node, list):
        for v in node:
            collect(v, out)


cache = {}


def get_line(rel, lineno):
    if rel not in cache:
        full = os.path.join(ROOT, rel.replace("/", os.sep))
        if not os.path.exists(full):
            cache[rel] = None
        else:
            with open(full, encoding="utf-8", errors="replace") as fh:
                cache[rel] = fh.read().splitlines()
    lines = cache[rel]
    if lines is None or lineno < 1 or lineno > len(lines):
        return None
    return lines[lineno - 1]


def norm(s):
    return " ".join(s.split())


total = ok = 0
print("=" * 74)
for path, key in TARGETS:
    d = load(path)
    if d is None:
        print(f"[MISS] {path} 不存在")
        continue
    items = d.get(key, [])
    evs = []
    collect(items, evs)
    print(f"\n[{path}]  {len(items)} 个 {key}，共 {len(evs)} 条 evidence")
    bad = []
    for ev in evs:
        total += 1
        rel, ln, raw = ev.get("file", ""), ev.get("line", 0), ev.get("raw", "")
        actual = get_line(rel, ln)
        if actual is None:
            bad.append((rel, ln, "文件不存在或行号越界", raw[:60]))
            continue
        # raw 可能是截取片段，只要核心内容出现在该行即通过
        needle = norm(raw)[:80]
        if needle and needle in norm(actual):
            ok += 1
        else:
            # 再试 raw 的前 40 字符
            needle2 = norm(raw)[:40]
            if needle2 and needle2 in norm(actual):
                ok += 1
            else:
                bad.append((rel, ln, "raw 与该行内容不符", raw[:60]))
    if bad:
        print(f"  不符 {len(bad)} 条：")
        for b in bad[:5]:
            print(f"    {b[0]}:{b[1]}  {b[2]}")
            print(f"      raw={b[3]}")
            line = get_line(b[0], b[1])
            print(f"      实际={line[:90] if line else '(空)'}")
    else:
        print(f"  全部 {len(evs)} 条通过")

print("\n" + "=" * 74)
print(f"证据回查：{ok}/{total} 通过" + ("" if ok == total else f"  ✗ {total - ok} 条不符"))
sys.exit(0 if total > 0 and ok == total else 1)
