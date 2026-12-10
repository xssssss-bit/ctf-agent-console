#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""纯脚本快筛（0 token）—— 团队的第一道闸门。

对每道题做不调用模型的机械检查，产出三样东西：

  flag      直接命中的 flag。命中就不派 agent，直接提交（省掉一次冷启动）
  priority  派发优先级，越大越先。首杀窗口靠它，而不是 FIFO
  hints     给 worker 的机械事实（文件类型 / 大小 / 尾随数据 / 可疑串）

设计约束：
  * 只用标准库，任何单题异常都不许抛出——快筛挂了不能拖垮主循环。
  * 不执行目标文件，不联网，不产生副作用。
  * 结果必须可复现：同样的目录两次跑出同样的 priority。

单独跑：
    python tools/pretest.py --dir challenges/ai-events-1/03-签到题
    python tools/pretest.py --events 1 --out triage.json

被 monitor 调用：
    from pretest import analyze
    r = analyze(challenge_dir, task)
"""
from __future__ import annotations

import argparse
import base64
import binascii
import codecs
import json
import os
import re
import sys
import time

FLAG_RE = re.compile(rb"flag\{[^}\r\n]{1,128}\}")
FLAG_TXT_RE = re.compile(r"flag\{[^}\r\n]{1,128}\}")

MAX_SCAN_FILE = 8 * 1024 * 1024      # 单文件最多读 8MB（大文件只读头尾）
HEAD_BYTES = 4096
TAIL_BYTES = 8192
MAX_FILES = 64
PER_TASK_SECONDS = 15.0

MAGIC = [
    (b"\x89PNG\r\n\x1a\n", "PNG"),
    (b"PK\x03\x04", "ZIP"),
    (b"PK\x05\x06", "ZIP(empty)"),
    (b"\x7fELF", "ELF"),
    (b"MZ", "PE"),
    (b"%PDF", "PDF"),
    (b"\x1f\x8b", "gzip"),
    (b"\xfd7zXZ\x00", "xz"),
    (b"7z\xbc\xaf\x27\x1c", "7z"),
    (b"Rar!\x1a\x07", "RAR"),
    (b"\xca\xfe\xba\xbe", "JavaClass/MachO-fat"),
    (b"\x1e\x0b", "?compressed"),
    (b"BZh", "bzip2"),
    (b"\x00asm", "WASM"),
]

TEXT_EXT = {".txt", ".md", ".json", ".xml", ".html", ".htm", ".csv", ".log",
            ".py", ".js", ".php", ".yml", ".yaml", ".ini", ".conf"}

# 上一次解题留下的产物。快筛读它们 = 直接抄答案，而 build_prompt 明令禁止。
# 这些文件不是题目的一部分，永远不参与分析。
ARTIFACT_NAMES = {
    "flag.txt", "submit.log", "writeup.md", "writeup_r3.md", "task.json",
    "题目.md", "plan.md", "HANDOFF.md", "raw_details.json", "monitor.log",
}

# 题面里的格式说明会被正则误命中，例如「flag 格式：flag{...}」。
_PLACEHOLDER_RE = re.compile(
    r"^flag\{\s*(\.{2,}|…+|x{2,}|X{2,}|你的\S*|这里\S*|\?+|待填|todo|TODO|"
    r"flag|FLAG|answer|输入|内容|具体\S*)\s*\}$"
)


def is_placeholder(flag: str | None) -> bool:
    """区分真 flag 与题面占位符。"""
    if not flag:
        return True
    inner = flag[5:-1] if flag.startswith("flag{") and flag.endswith("}") else flag
    if len(inner) < 4:
        return True
    if _PLACEHOLDER_RE.match(flag):
        return True
    # 全是同一个字符、或全是点/星号
    if len(set(inner)) == 1:
        return True
    # 去掉分隔符后全是同一个字符：UUID 全零模板 flag{00000000-0000-...} 属这类
    squashed = re.sub(r"[^0-9a-zA-Z]", "", inner)
    if squashed and len(set(squashed)) == 1:
        return True
    if not re.search(r"[0-9a-zA-Z]", inner):
        return True
    return False


def _sniff(head: bytes) -> str:
    for sig, name in MAGIC:
        if head.startswith(sig):
            return name
    return "unknown"


def _walk_files(base: str) -> list[str]:
    """只扫真附件。

    题目目录里同时躺着 task.json / 题目.md / writeup.md / flag.txt，
    那是题面和上一次的解题产物。把它们喂进快筛等于抄答案，
    所以有 files/ 就只扫 files/，没有才退回根目录并剔掉产物文件名。
    """
    files_root = os.path.join(base, "files")
    root = files_root if os.path.isdir(files_root) else base
    out: list[str] = []
    for dirpath, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs
                   if d not in ("work", "work_r2", "work_r3", "__pycache__", ".git")]
        for fn in files:
            if fn in ARTIFACT_NAMES:
                continue
            out.append(os.path.join(dirpath, fn))
            if len(out) >= MAX_FILES:
                return out
    return out


def _read_edges(path: str) -> tuple[bytes, bytes, int]:
    """返回 (head, tail, size)。大文件只读头尾，避免吃满内存。"""
    size = os.path.getsize(path)
    with open(path, "rb") as fh:
        head = fh.read(min(HEAD_BYTES, size))
        if size > HEAD_BYTES + TAIL_BYTES:
            fh.seek(size - TAIL_BYTES)
            tail = fh.read(TAIL_BYTES)
        else:
            fh.seek(0)
            tail = fh.read()
    return head, tail, size


def _whole(path: str, size: int) -> bytes:
    if size > MAX_SCAN_FILE:
        return b""
    try:
        with open(path, "rb") as fh:
            return fh.read()
    except Exception:
        return b""


def _png_tail(data: bytes) -> bytes:
    i = data.find(b"IEND\xaeB`\x82")
    if i < 0:
        return b""
    return data[i + 8:]


def _zip_tail(data: bytes) -> bytes:
    i = data.rfind(b"PK\x05\x06")
    if i < 0 or len(data) < i + 22:
        return b""
    try:
        comment_len = int.from_bytes(data[i + 20:i + 22], "little")
    except Exception:
        return b""
    return data[i + 22 + comment_len:]


def _decode_chain(data: bytes) -> list[tuple[str, str]]:
    """把明显是编码的层扒掉，看里面有没有明文 flag。只做单层，不递归。"""
    hits: list[tuple[str, str]] = []
    if len(data) > 65536:
        return hits
    try:
        text = data.decode("utf-8", errors="strict").strip()
    except Exception:
        return hits
    if len(text) < 8:
        return hits

    def keep(label: str, s: str) -> None:
        if "flag{" in s:
            hits.append((label, s[:4000]))

    compact = re.sub(r"\s+", "", text)
    try:
        keep("base64", base64.b64decode(compact + "=" * (-len(compact) % 4),
                                        validate=False).decode("utf-8", "replace"))
    except Exception:
        pass
    if re.fullmatch(r"[A-Z2-7=\s]+", text or "x"):
        try:
            keep("base32", base64.b32decode(re.sub(r"\s+", "", text).upper()
                                            .ljust((len(text) + 7) // 8 * 8, "=")
                                            ).decode("utf-8", "replace"))
        except Exception:
            pass
    if re.fullmatch(r"[0-9a-fA-F\s]+", text or "x") and len(compact) % 2 == 0:
        try:
            keep("hex", bytes.fromhex(compact).decode("utf-8", "replace"))
        except Exception:
            pass
    try:
        keep("rot13", codecs.decode(text, "rot13"))
    except Exception:
        pass
    return hits


def analyze(challenge_dir: str, task: dict | None = None) -> dict:
    """对一道题做机械分析。永不抛异常。"""
    t0 = time.time()
    task = task or {}
    res: dict = {
        "dir": challenge_dir,
        "flag": None,
        "priority": 50,
        "hints": [],
        "files": [],
        "category": str(task.get("classifyName", "")).strip().lower(),
        "name": str(task.get("containerName", "")).strip(),
        "elapsed": 0.0,
        "error": None,
    }
    try:
        files = _walk_files(challenge_dir) if os.path.isdir(challenge_dir) else []
    except Exception as e:
        res["error"] = f"walk: {e}"
        return res

    res["files"] = [os.path.relpath(p, challenge_dir) for p in files]

    total = 0
    big = 0
    apk_seen = False
    for p in files:
        if time.time() - t0 > PER_TASK_SECONDS:
            res["hints"].append("fast-cut: 15s 上限到达，后续文件未检查")
            break
        try:
            head, tail, size = _read_edges(p)
        except Exception:
            continue
        total += size
        if size > 2 * 1024 * 1024:
            big += 1
        kind = _sniff(head)
        rel = os.path.relpath(p, challenge_dir)
        ext = os.path.splitext(p)[1].lower()

        # 1) 文件名本身就是答案
        m = FLAG_TXT_RE.search(rel)
        if m and not res["flag"] and not is_placeholder(m.group(0)):
            res["flag"] = m.group(0)

        # 2) 内容里直接有 flag（跳过占位符，取第一个像真的）
        blob = _whole(p, size)
        if blob and not res["flag"]:
            for mm in FLAG_RE.finditer(blob):
                cand = mm.group(0).decode("utf-8", "replace")
                if not is_placeholder(cand):
                    res["flag"] = cand
                    break

        # 3) 容器结构：最后一个合法块之后还有没有东西
        if kind == "PNG" and blob:
            t = _png_tail(blob)
            if t:
                res["hints"].append(f"{rel}: PNG 尾随 {len(t)} 字节 @IEND 之后 "
                                    f"({t[:16].hex()})")
        if kind.startswith("ZIP") and blob:
            t = _zip_tail(blob)
            if t:
                res["hints"].append(f"{rel}: ZIP 尾随 {len(t)} 字节 @EOCD 之后")

        # 4) ZIP 成员名 + 成员内容
        #    APK / jar / pyz 本质都是 ZIP，dex 和 pyc 里的字符串常量是明文，
        #    不解开看一层就会把「APK 里直接有 flag」的送分题排到最后。
        if kind.startswith("ZIP") and blob:
            try:
                import zipfile
                if zipfile.is_zipfile(p):
                    with zipfile.ZipFile(p) as z:
                        names = z.namelist()
                        preview = names[:8] + ([f"...共{len(names)}个"] if len(names) > 8 else [])
                        res["hints"].append(f"{rel}: ZIP 成员 {preview}")
                        for n in names:
                            mm = FLAG_TXT_RE.search(n)
                            if mm and not res["flag"] and not is_placeholder(mm.group(0)):
                                res["flag"] = mm.group(0)
                        code_members = [n for n in names
                                        if n.endswith((".dex", ".class", ".pyc", ".txt",
                                                       ".json", ".so", ".xml"))
                                        and z.getinfo(n).file_size <= 2 * 1024 * 1024]
                        for n in code_members[:24]:
                            if res["flag"] or time.time() - t0 > PER_TASK_SECONDS:
                                break
                            try:
                                inner = z.read(n)
                            except Exception:
                                continue
                            for mm in FLAG_RE.finditer(inner):
                                cand = mm.group(0).decode("utf-8", "replace")
                                if not is_placeholder(cand):
                                    res["flag"] = cand
                                    res["hints"].append(f"{rel}!{n}: 成员内明文命中")
                                    break
                            if res["flag"]:
                                break
            except Exception:
                pass

        # 5) 文本小文件的编码链
        if ext in TEXT_EXT or kind == "unknown":
            if blob and not res["flag"]:
                for label, decoded in _decode_chain(blob):
                    m = FLAG_TXT_RE.search(decoded)
                    if m and not is_placeholder(m.group(0)):
                        res["flag"] = m.group(0)
                        res["hints"].append(f"{rel}: 单层 {label} 解出明文")
                        break

        if kind in ("ELF", "PE"):
            res["hints"].append(f"{rel}: {kind} {size}B（可执行样本，逆向/漏洞题）")
        elif ext == ".apk":
            apk_seen = True
            res["hints"].append(f"{rel}: APK {size}B（jadx 反编译 → 搜字符串 → "
                                f"定位校验函数；标准流程，别当黑盒）")
        elif ext == ".pyc":
            res["hints"].append(f"{rel}: pyc {size}B（先确认 magic 与 Python 版本，"
                                f"再 decompyle3/pycdc；自定义 opcode 要改 opcode.py）")
        elif size < 2048 and kind in ("PNG", "ZIP", "gzip", "b64", "unknown"):
            res["hints"].append(f"{rel}: {kind} {size}B（微题，先看结构与尾随数据）")

    # 优先级：命中直接最高；无附件反而更难（要靶机/协议）
    if res["flag"]:
        res["priority"] = 999
    else:
        p = 50
        cat = res["category"]
        p += {"misc": 8, "crypto": 6, "reverse": 2, "web": 0, "pwn": 0}.get(cat, 0)
        if not files:
            p -= 5                                  # 无附件 = 依赖靶机/远程，慢
        elif total < 4096:
            p += 25                                 # 微题，通常 5 分钟内解决
        elif total < 512 * 1024:
            p += 12
        elif big:
            p -= 15                                 # 大样本，费时
        # APK 体积大但流程标准（jadx 一条命令），不该跟生二进制一起被压到底
        if apk_seen:
            p += 14
        res["priority"] = max(1, min(98, p))

    res["elapsed"] = round(time.time() - t0, 2)
    return res


def triage_all(base_dir: str, tasks: list[dict], out_path: str | None = None) -> list[dict]:
    """对一个赛事目录下所有题做快筛，按 priority 降序返回。"""
    results = []
    for t in tasks:
        d = os.path.join(base_dir, str(t.get("_dir", "")))
        try:
            r = analyze(d, t)
        except Exception as e:                        # analyze 号称不抛，双保险
            r = {"dir": d, "flag": None, "priority": 50, "hints": [f"crash: {e}"],
                 "files": [], "category": str(t.get("classifyName", "")).lower(),
                 "name": str(t.get("containerName", "")), "elapsed": 0.0, "error": str(e)}
        r["relevancyId"] = str(t.get("relevancyId"))
        results.append(r)
    results.sort(key=lambda x: -x["priority"])
    if out_path:
        with open(out_path, "w", encoding="utf-8") as fh:
            json.dump(results, fh, ensure_ascii=False, indent=2)
    return results


def main() -> int:
    ap = argparse.ArgumentParser(description="CTF 题目机械快筛（0 token）")
    ap.add_argument("--dir", help="单个题目目录")
    ap.add_argument("--base", help="赛事题目根目录（批量模式）")
    ap.add_argument("--tasks", help="批量模式：task.json 列表（JSON 数组）")
    ap.add_argument("--out", help="结果写到这个 JSON")
    a = ap.parse_args()

    if a.dir:
        r = analyze(a.dir, {})
        print(json.dumps(r, ensure_ascii=False, indent=2))
        return 0

    if a.base and a.tasks:
        tasks = json.load(open(a.tasks, encoding="utf-8"))
        rs = triage_all(a.base, tasks, a.out)
        for r in rs:
            mark = "FLAG " if r["flag"] else "     "
            print(f"{mark}[{r['priority']:3d}] {r.get('relevancyId','?'):>4} "
                  f"{r['name'][:32]:32} {r['elapsed']:>5}s  {len(r['files'])} files")
            for h in r["hints"][:3]:
                print(f"        · {h}")
        return 0

    ap.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())