#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""CTF 控制台数据层（stdlib only）

职责只有五件，全部围绕“答题现场”：
  1. 定位现场根（含 challenges/ 与 .opencode/agents/ctf-commander.md）
  2. 题目与附件：读 challenges/<平台>/<赛事>/<序号>-<slug>/{files,work,task.json,flag.txt}
  3. flag 登记：写 flag.txt + 落 .console.db，可选同步进黑板 solved
  4. 黑板共享：直接读写现场 .cf_blackboard.db（facts/attempts/solved），agent 侧立即可见
  5. 对话：把话写进 .console.db，并拼出 opencode run 的命令行

不依赖第三方库；不修改 opencode 自己的数据库。
"""
from __future__ import annotations

import hashlib
import json
import os
import random
import re
import shutil
import sqlite3
import string
import subprocess
from datetime import datetime

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CONF = os.path.join(ROOT, "console.json")
DB = os.path.join(ROOT, ".console.db")

SEQ_RE = re.compile(r"^(\d+)-(.+)$")
FLAG_RE = re.compile(r"^[A-Za-z0-9_\!\@\#\$\%\^\&\*\(\)\+\=\-\[\]\{\}\|\:\;\,\.\?\/~]{2,200}$")

DDL = """
CREATE TABLE IF NOT EXISTS attachments (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  rel TEXT NOT NULL, name TEXT NOT NULL, path TEXT NOT NULL,
  size INTEGER DEFAULT 0, sha TEXT DEFAULT '', origin TEXT DEFAULT 'files',
  added_at TEXT NOT NULL, note TEXT DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_att_rel ON attachments(rel);
CREATE TABLE IF NOT EXISTS flags (
  rel TEXT PRIMARY KEY, seq TEXT DEFAULT '', title TEXT DEFAULT '',
  flag TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending',
  source TEXT DEFAULT '', worker TEXT DEFAULT '',
  created TEXT NOT NULL, updated TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS chats (
  id INTEGER PRIMARY KEY AUTOINCREMENT, session TEXT UNIQUE NOT NULL,
  agent TEXT DEFAULT 'ctf-commander', title TEXT DEFAULT '',
  created TEXT NOT NULL, updated TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS messages (
  id INTEGER PRIMARY KEY AUTOINCREMENT, session TEXT NOT NULL,
  role TEXT NOT NULL, text TEXT DEFAULT '', files TEXT DEFAULT '',
  created TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_msg_session ON messages(session);
"""

BB_SCHEMA = """
CREATE TABLE IF NOT EXISTS facts (
  id INTEGER PRIMARY KEY AUTOINCREMENT, topic TEXT NOT NULL, fact TEXT NOT NULL,
  source TEXT DEFAULT '', created TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS idx_facts_topic ON facts(topic);
CREATE TABLE IF NOT EXISTS attempts (
  id INTEGER PRIMARY KEY AUTOINCREMENT, rel TEXT NOT NULL, worker TEXT DEFAULT '',
  hypothesis TEXT NOT NULL, result TEXT DEFAULT '', created TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS idx_attempts_rel ON attempts(rel);
CREATE TABLE IF NOT EXISTS solved (
  rel TEXT PRIMARY KEY, flag TEXT NOT NULL, worker TEXT DEFAULT '',
  created TEXT NOT NULL);
"""

# ---------------------------------------------------------------- 基础


def now() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def conf() -> dict:
    if os.path.exists(CONF):
        try:
            with open(CONF, encoding="utf-8") as fh:
                return json.load(fh)
        except Exception:
            return {}
    return {}


def save_conf(d: dict) -> None:
    with open(CONF, "w", encoding="utf-8") as fh:
        json.dump(d, fh, ensure_ascii=False, indent=2)


def db() -> sqlite3.Connection:
    conn = sqlite3.connect(DB, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.executescript(DDL)
    return conn


def _walk_dirs(base: str, max_depth: int = 5):
    base = os.path.abspath(base)
    skip = {"node_modules", ".git", "__pycache__", "dist", "python", "venv",
            ".venv", "site-packages", "C4D镜头整理", "blender-3d-agent - 副本"}
    for cur, dirs, _files in os.walk(base):
        depth = cur[len(base):].count(os.sep)
        if depth >= max_depth:
            dirs[:] = []
        dirs[:] = [d for d in dirs if d not in skip]
        yield cur, dirs, depth


def find_root(force: bool = False) -> str:
    """现场根：优先 console.json，其次扫桌面找 .opencode/agents/ctf-commander.md。"""
    c = conf()
    cur = (c.get("ctf_root") or "").strip()
    if cur and os.path.isdir(cur) and not force:
        return cur
    base = os.path.dirname(ROOT)
    best = None
    for cur_dir, dirs, depth in _walk_dirs(base, 7):
        if not dirs and not os.path.isdir(cur_dir):
            continue
        if os.path.basename(cur_dir) == "agents" and \
                os.path.basename(os.path.dirname(cur_dir)) == ".opencode" and \
                os.path.exists(os.path.join(cur_dir, "ctf-commander.md")):
            cand_root = os.path.dirname(os.path.dirname(cur_dir))
            ch = os.path.join(cand_root, "challenges")
            if not os.path.isdir(ch):
                continue
            try:
                m = os.path.getmtime(ch)
            except OSError:
                m = 0
            if not best or m > best[0]:
                best = (m, cand_root)
    if best:
        c["ctf_root"] = best[1]
        save_conf(c)
        return best[1]
    return cur or ""


def app_dir(root: str) -> str:
    """agent 目录所在根（opencode 按 cwd 的 .opencode/agents 加载）。"""
    probe = os.path.join(root, ".opencode", "agents", "ctf-commander.md")
    if os.path.exists(probe):
        return root
    cur = root
    for _ in range(4):
        cur = os.path.dirname(cur)
        if not cur or len(cur) < 4:
            break
        if os.path.exists(os.path.join(cur, ".opencode", "agents", "ctf-commander.md")):
            return cur
    return root


def opencode_bin() -> str:
    p = os.path.join(os.environ.get("LOCALAPPDATA", ""), "Programs",
                     "@opencodedesktop", "resources", "opencode-cli.exe")
    if os.path.exists(p):
        return p
    return shutil.which("opencode") or "opencode"


# ---------------------------------------------------------------- 题目


def events(root: str) -> list:
    out = []
    base = os.path.join(root, "challenges")
    if not os.path.isdir(base):
        return out
    for plat in sorted(os.listdir(base)):
        pdir = os.path.join(base, plat)
        if not os.path.isdir(pdir):
            continue
        for ev in sorted(os.listdir(pdir)):
            edir = os.path.join(pdir, ev)
            if not os.path.isdir(edir):
                continue
            n = len([d for d in os.listdir(edir) if SEQ_RE.match(d) and os.path.isdir(os.path.join(edir, d))])
            if n:
                out.append({"key": plat + "/" + ev, "name": ev, "platform": plat, "n": n})
    ib = os.path.join(base, "inbox")
    if os.path.isdir(ib):
        n = len([d for d in os.listdir(ib) if os.path.isdir(os.path.join(ib, d))])
        if n:
            out.append({"key": "inbox/-", "name": "流水线投递 inbox", "platform": "inbox", "n": n})
    return out


def _task(edir: str, seq_dir: str) -> dict:
    p = os.path.join(edir, seq_dir, "task.json")
    if os.path.exists(p):
        try:
            with open(p, encoding="utf-8") as fh:
                return json.load(fh)
        except Exception:
            return {}
    return {}


def _size_of(path: str) -> int:
    total = 0
    for cur, _d, files in os.walk(path):
        for f in files:
            try:
                total += os.path.getsize(os.path.join(cur, f))
            except OSError:
                pass
    return total


def flags_map() -> dict:
    out = {}
    with db() as conn:
        for r in conn.execute("SELECT * FROM flags"):
            out[r["rel"]] = dict(r)
    return out


def _inbox_challenges(root: str, fm: dict) -> list:
    base = os.path.join(root, "challenges", "inbox")
    out = []
    if not os.path.isdir(base):
        return out
    for name in sorted(os.listdir(base)):
        cdir = os.path.join(base, name)
        if not os.path.isdir(cdir):
            continue
        flag_txt, title = "", name
        fp = os.path.join(cdir, "flag.txt")
        if os.path.exists(fp):
            flag_txt = open(fp, encoding="utf-8", errors="replace").read().strip()
        for md in ("题目.md", "task.md", "README.md"):
            mp = os.path.join(cdir, md)
            if os.path.exists(mp):
                try:
                    first = [l.strip() for l in open(mp, encoding="utf-8", errors="replace").read().splitlines() if l.strip()]
                    if first:
                        title = first[0].lstrip("# ").strip() or name
                except OSError:
                    pass
                break
        fdir = os.path.join(cdir, "files")
        nfile = nbyte = 0
        if os.path.isdir(fdir):
            for cur, _dd, files in os.walk(fdir):
                for f in files:
                    nfile += 1
                    try:
                        nbyte += os.path.getsize(os.path.join(cur, f))
                    except OSError:
                        pass
        rel = "challenges/inbox/" + name
        rec = fm.get(rel) or {}
        status = rec.get("status") or ("found" if flag_txt else "")
        out.append({
            "seq": "", "slug": name, "rel": rel, "dir": cdir,
            "title": title, "category": "INBOX", "score": "", "ctype": "流水线",
            "platform_solved": False,
            "solved": status in ("found", "verified", "submitted"),
            "flag": flag_txt or (rec.get("flag") or ""), "status": status,
            "has_writeup": os.path.exists(os.path.join(cdir, "writeup.md")),
            "files": nfile, "bytes": nbyte,
            "nwork": len(os.listdir(os.path.join(cdir, "work"))) if os.path.isdir(os.path.join(cdir, "work")) else 0,
            "solved_mark": status in ("found", "verified", "submitted"),
        })
    return out


def challenges(root: str, event: str) -> list:
    if event == "*":
        out = []
        for e in events(root):
            if e["key"] == "inbox/-":
                continue
            try:
                out += challenges(root, e["key"])
            except Exception:
                pass
        out += _inbox_challenges(root, flags_map())
        return out
    plat, _, ev = event.partition("/")
    if plat == "inbox":
        return _inbox_challenges(root, flags_map())
    edir = os.path.join(root, "challenges", plat, ev)
    if not os.path.isdir(edir):
        return []
    fm = flags_map()
    solved_rels = {k for k, v in fm.items() if v["status"] in ("verified", "submitted", "found")}
    out = []
    for d in sorted(os.listdir(edir), key=lambda x: int(x.split("-")[0]) if SEQ_RE.match(x) else 9999):
        if not SEQ_RE.match(d) or not os.path.isdir(os.path.join(edir, d)):
            continue
        seq, slug = SEQ_RE.match(d).groups()
        cdir = os.path.join(edir, d)
        rel = "challenges/%s/%s/%s" % (plat, ev, d)
        t = _task(edir, d)
        flag_txt = ""
        fp = os.path.join(cdir, "flag.txt")
        if os.path.exists(fp):
            try:
                flag_txt = open(fp, encoding="utf-8", errors="replace").read().strip()
            except OSError:
                flag_txt = ""
        fdir = os.path.join(cdir, "files")
        nfile, nbyte = 0, 0
        if os.path.isdir(fdir):
            for cur, _dd, files in os.walk(fdir):
                for f in files:
                    nfile += 1
                    try:
                        nbyte += os.path.getsize(os.path.join(cur, f))
                    except OSError:
                        pass
        rec = fm.get(rel) or {}
        status = rec.get("status") or ("found" if flag_txt else "")
        out.append({
            "seq": seq, "slug": slug, "rel": rel, "dir": cdir,
            "title": t.get("title") or slug,
            "category": (t.get("category") or "").upper(),
            "score": str(t.get("score") or ""),
            "ctype": t.get("type") or "",
            "platform_solved": bool(t.get("solved")),
            "solved": status in ("found", "verified", "submitted"),
            "flag": flag_txt or (rec.get("flag") or ""),
            "status": status,
            "has_writeup": os.path.exists(os.path.join(cdir, "writeup.md")),
            "files": nfile, "bytes": nbyte,
            "nwork": len(os.listdir(os.path.join(cdir, "work"))) if os.path.isdir(os.path.join(cdir, "work")) else 0,
            "solved_mark": rel in solved_rels,
        })
    return out



def _hint_url(md: str):
    """从题面里取「## 提示」「## 目标地址」两段。"""
    hint, url = "", ""
    try:
        m = re.search(r"^#+\s*提示\s*$([\s\S]*?)(?=^#+\s|\Z)", md, re.M)
        if m:
            hint = m.group(1).strip()
        m = re.search(r"^#+\s*目标地址\s*$([\s\S]*?)(?=^#+\s|\Z)", md, re.M)
        if m:
            url = m.group(1).strip().splitlines()[0].strip() if m.group(1).strip() else ""
        if not url:
            m = re.search(r"目标地址\s*[:：]\s*(\S+)", md)
            if m:
                url = m.group(1).strip()
    except Exception:
        pass
    return hint[:1500], url[:300]


def challenge(root: str, rel: str) -> dict:
    parts = [p for p in str(rel).replace("\\", "/").split("/") if p and p != ".."]
    if len(parts) < 2:
        return {}
    cdir = os.path.join(root, *parts)
    if not os.path.isdir(cdir):
        return {}
    d = parts[-1]
    edir = os.path.dirname(cdir)
    t = _task(edir, d)
    seq, slug = (SEQ_RE.match(d).groups() if SEQ_RE.match(d) else ("", d))
    files = []
    for sub in ("files", "work"):
        base = os.path.join(cdir, sub)
        if not os.path.isdir(base):
            continue
        for cur, _dd, fs in os.walk(base):
            for f in fs:
                p = os.path.join(cur, f)
                try:
                    sz = os.path.getsize(p)
                except OSError:
                    continue
                files.append({"name": os.path.relpath(p, cdir).replace("\\", "/"),
                              "size": sz, "origin": sub,
                              "path": os.path.relpath(p, root).replace("\\", "/")})
    files.sort(key=lambda x: (x["origin"] != "files", x["name"]))
    flag_txt = ""
    fp = os.path.join(cdir, "flag.txt")
    if os.path.exists(fp):
        flag_txt = open(fp, encoding="utf-8", errors="replace").read().strip()
    rec = flags_map().get(rel) or {}
    wp = os.path.join(cdir, "writeup.md")
    head = ""
    if os.path.exists(wp):
        head = "".join(open(wp, encoding="utf-8", errors="replace").readlines()[:40])
    origin = ""
    op = os.path.join(cdir, "origin.txt")
    if os.path.isfile(op):
        try:
            for line in open(op, encoding="utf-8", errors="replace"):
                if line.startswith("附件:"):
                    origin = line.split(":", 1)[1].strip()
                    break
        except Exception:
            pass
    md = ""
    for _n in ("题目.md", "task.md"):
        _p = os.path.join(cdir, _n)
        if os.path.isfile(_p):
            md = open(_p, encoding="utf-8", errors="replace").read()
            break
    hint, url = _hint_url(md)
    if not t:
        _line = ""
        for _l in md.splitlines():
            _l = _l.strip().lstrip("#").strip()
            if _l and not _l.startswith(("附件", "网页上传", "提示", "目标地址")):
                _line = _l
                break
        t = {"title": _line or slug, "category": "INBOX", "type": "流水线", "score": 0}
    return {"rel": rel, "seq": seq, "slug": slug, "dir": cdir, "task": t, "origin": origin,
            "files": files, "flag": flag_txt or rec.get("flag", ""),
            "flag_rec": rec, "writeup_head": head, "hint": hint, "url": url,
            "题目": md[:4000]}


def sha256(path: str) -> str:
    h = hashlib.sha256()
    try:
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                h.update(chunk)
    except OSError:
        return ""
    return h.hexdigest()


def safe_join(root: str, rel: str) -> str:
    p = os.path.abspath(os.path.join(root, rel.replace("/", os.sep)))
    if not (p == os.path.abspath(root) or p.startswith(os.path.abspath(root) + os.sep)):
        raise ValueError("路径越界")
    return p


# ---------------------------------------------------------------- 删除题目


def delete_challenge(root: str, rel: str, purge: bool = False) -> dict:
    """删掉一道题。默认把目录移进 <现场根>/_trash/<时间戳>-<题名>，purge=True 才真删。

    同步清理控制台库（queue / flags / attachments）与黑板（solved / attempts），
    这样删完不会留下「有 flag 但题目目录没了」的幽灵行。
    """
    rel = (rel or "").strip().strip("/")
    if not rel.startswith("challenges/") or ".." in rel:
        return {"ok": False, "msg": "只允许删除 challenges/ 下的单道题"}
    parts = [x for x in rel.split("/") if x]
    if len(parts) < 3:
        return {"ok": False, "msg": "这是平台或赛事目录（含多道题），请在题目详情里删单道题"}
    d = safe_join(root, rel)
    if not os.path.isdir(d):
        return {"ok": False, "msg": "题目目录不存在：" + rel}

    # 容器保护：这一层若还套着题（子目录里有 task.json / 题目.md），拒绝
    try:
        subs = [x for x in os.listdir(d) if os.path.isdir(os.path.join(d, x))]
    except OSError as exc:
        return {"ok": False, "msg": "读目录失败：%s" % exc}
    for x in subs:
        p = os.path.join(d, x)
        if os.path.isfile(os.path.join(p, "task.json")) or os.path.isfile(os.path.join(p, "题目.md")):
            return {"ok": False, "msg": "这一层还套着多道题，请进到具体那道题再删"}

    name = parts[-1]
    moved = ""
    if purge:
        shutil.rmtree(d, ignore_errors=True)
    else:
        base = os.path.join(root, "_trash")
        os.makedirs(base, exist_ok=True)
        ts = datetime.now().strftime("%Y%m%d-%H%M%S")
        dst = os.path.join(base, "%s-%s" % (ts, name))
        k = 1
        while os.path.exists(dst):
            dst = os.path.join(base, "%s-%s-%d" % (ts, name, k))
            k += 1
        shutil.move(d, dst)
        moved = os.path.relpath(dst, root).replace(os.sep, "/")

    removed = {}
    con = db()
    with con:
        for t in ("queue", "flags", "attachments"):
            try:
                cur = con.execute("delete from %s where rel=?" % t, (rel,))
                removed[t] = cur.rowcount or 0
            except sqlite3.Error:
                removed[t] = 0
    try:
        b = bb(root)
        with b:
            for t in ("solved", "attempts"):
                b.execute("delete from %s where rel=?" % t, (rel,))
    except sqlite3.Error:
        pass

    # 顺手清空题目录父层里留下的空壳（不动有内容的目录）
    try:
        parent = os.path.dirname(d)
        if os.path.isdir(parent) and not os.listdir(parent):
            os.rmdir(parent)
    except OSError:
        pass

    return {"ok": True, "rel": rel, "name": name, "purged": bool(purge),
            "moved": moved, "rows": removed,
            "msg": ("已彻底删除 " + name) if purge else ("已移到 " + moved)}


# ---------------------------------------------------------------- flag


def set_flag(root: str, rel: str, flag: str, status: str = "pending",
             source: str = "", worker: str = "", write_file: bool = True) -> dict:
    flag = (flag or "").strip()
    if not flag:
        return {"ok": False, "msg": "flag 为空"}
    if not FLAG_RE.match(flag):
        return {"ok": False, "msg": "flag 含空白或非法字符（长度 2-200，仅可见 ASCII 标点）"}
    if status not in ("pending", "verified", "submitted", "rejected", "found"):
        return {"ok": False, "msg": "未知状态：" + status}
    try:
        cdir = safe_join(root, rel)
    except ValueError as exc:
        return {"ok": False, "msg": str(exc)}
    if write_file and os.path.isdir(cdir):
        with open(os.path.join(cdir, "flag.txt"), "w", encoding="utf-8", newline="\n") as fh:
            fh.write(flag)
    seq, slug = (SEQ_RE.match(os.path.basename(cdir)).groups()
                 if SEQ_RE.match(os.path.basename(cdir)) else ("", ""))
    t = now()
    with db() as conn:
        old = conn.execute("SELECT created FROM flags WHERE rel=?", (rel,)).fetchone()
        conn.execute(
            "INSERT INTO flags(rel,seq,title,flag,status,source,worker,created,updated)"
            " VALUES(?,?,?,?,?,?,?,?,?)"
            " ON CONFLICT(rel) DO UPDATE SET flag=excluded.flag,status=excluded.status,"
            " source=excluded.source,worker=excluded.worker,updated=excluded.updated",
            (rel, seq, slug, flag, status, source, worker, old["created"] if old else t, t))
    bb_note = ""
    if status in ("verified", "submitted"):
        r = bb_add(root, "solved", {"rel": rel, "flag": flag, "worker": worker or "web"})
        bb_note = "；已同步黑板 solved" if r.get("ok") else "；黑板同步失败：" + r.get("msg", "")
    return {"ok": True, "msg": "已登记 %s（%s）%s" % (rel, status, bb_note), "flag": flag}


# ---------------------------------------------------------------- 黑板


def bb(root: str) -> sqlite3.Connection:
    conn = sqlite3.connect(os.path.join(root, ".cf_blackboard.db"), timeout=10)
    conn.row_factory = sqlite3.Row
    conn.executescript(BB_SCHEMA)
    return conn


def bb_list(root: str, limit: int = 200) -> dict:
    try:
        with bb(root) as conn:
            facts = [dict(r) for r in conn.execute(
                "SELECT * FROM facts ORDER BY id DESC LIMIT ?", (limit,))]
            atts = [dict(r) for r in conn.execute(
                "SELECT * FROM attempts ORDER BY id DESC LIMIT ?", (limit,))]
            solved = [dict(r) for r in conn.execute(
                "SELECT * FROM solved ORDER BY created DESC LIMIT ?", (limit,))]
        return {"ok": True, "facts": facts, "attempts": atts, "solved": solved,
                "path": os.path.join(root, ".cf_blackboard.db")}
    except Exception as exc:
        return {"ok": False, "msg": "读黑板失败：%s" % exc, "facts": [], "attempts": [], "solved": []}


def bb_add(root: str, kind: str, payload: dict) -> dict:
    t = now()
    try:
        with bb(root) as conn:
            if kind == "fact":
                topic = (payload.get("topic") or "").strip()
                fact = (payload.get("fact") or "").strip()
                if not topic or not fact:
                    return {"ok": False, "msg": "事实需要 topic 与 fact"}
                conn.execute("INSERT INTO facts(topic,fact,source,created) VALUES(?,?,?,?)",
                             (topic, fact, payload.get("source") or "web", t))
            elif kind == "attempt":
                rel = (payload.get("rel") or "").strip()
                hyp = (payload.get("hypothesis") or "").strip()
                if not rel or not hyp:
                    return {"ok": False, "msg": "尝试需要 rel 与 hypothesis"}
                conn.execute("INSERT INTO attempts(rel,worker,hypothesis,result,created)"
                             " VALUES(?,?,?,?,?)",
                             (rel, payload.get("worker") or "web", hyp,
                              payload.get("result") or "", t))
            elif kind == "solved":
                rel = (payload.get("rel") or "").strip()
                flag = (payload.get("flag") or "").strip()
                if not rel or not flag:
                    return {"ok": False, "msg": "已解需要 rel 与 flag"}
                conn.execute("INSERT INTO solved(rel,flag,worker,created) VALUES(?,?,?,?)"
                             " ON CONFLICT(rel) DO UPDATE SET flag=excluded.flag,"
                             " worker=excluded.worker,created=excluded.created",
                             (rel, flag, payload.get("worker") or "web", t))
            else:
                return {"ok": False, "msg": "未知类型：" + kind}
        return {"ok": True, "msg": "已写入黑板 %s" % kind}
    except Exception as exc:
        return {"ok": False, "msg": "写黑板失败：%s" % exc}


# ---------------------------------------------------------------- 附件


def save_upload(root: str, rel: str, filename: str, data: bytes) -> dict:
    name = os.path.basename(filename or "upload.bin")
    name = re.sub(r'[\\/:*?"<>|]', "_", name).strip() or "upload.bin"
    cdir = safe_join(root, rel)
    target_dir = os.path.join(cdir, "files", "_upload")
    os.makedirs(target_dir, exist_ok=True)
    stem, ext = os.path.splitext(name)
    path = os.path.join(target_dir, name)
    i = 1
    while os.path.exists(path):
        path = os.path.join(target_dir, "%s-%d%s" % (stem, i, ext))
        i += 1
    with open(path, "wb") as fh:
        fh.write(data)
    dig = hashlib.sha256(data).hexdigest()
    with db() as conn:
        conn.execute("INSERT INTO attachments(rel,name,path,size,sha,origin,added_at)"
                     " VALUES(?,?,?,?,?,?,?)",
                     (rel, os.path.basename(path), os.path.relpath(path, root).replace("\\", "/"),
                      len(data), dig, "upload", now()))
    return {"ok": True, "name": os.path.basename(path), "size": len(data),
            "sha": dig, "path": os.path.relpath(path, root).replace("\\", "/")}


def attachments(rel: str = "") -> list:
    with db() as conn:
        if rel:
            rows = conn.execute("SELECT * FROM attachments WHERE rel=? ORDER BY id DESC", (rel,))
        else:
            rows = conn.execute("SELECT * FROM attachments ORDER BY id DESC")
        return [dict(r) for r in rows]


# ---------------------------------------------------------------- 对话


def _rand(n: int = 4) -> str:
    return "".join(random.choice(string.ascii_lowercase + string.digits) for _ in range(n))


def chat_new(agent: str = "ctf-commander", title: str = "") -> dict:
    t = now()
    session = "ses_web_%s_%s" % (datetime.now().strftime("%Y%m%d%H%M%S"), _rand())
    with db() as conn:
        conn.execute("INSERT INTO chats(session,agent,title,created,updated) VALUES(?,?,?,?,?)",
                     (session, agent, title or "新对话 " + t[11:16], t, t))
    return {"ok": True, "session": session, "agent": agent, "title": title or "新对话"}


def chats() -> list:
    with db() as conn:
        rows = conn.execute(
            "SELECT c.*, (SELECT COUNT(*) FROM messages m WHERE m.session=c.session) AS n"
            " FROM chats c ORDER BY c.updated DESC").fetchall()
        return [dict(r) for r in rows]


def chat_messages(session: str, limit: int = 400) -> list:
    with db() as conn:
        rows = conn.execute("SELECT * FROM messages WHERE session=? ORDER BY id ASC LIMIT ?",
                            (session, limit)).fetchall()
        return [dict(r) for r in rows]


def chat_append(session: str, role: str, text: str, files=None) -> None:
    t = now()
    with db() as conn:
        conn.execute("INSERT INTO messages(session,role,text,files,created) VALUES(?,?,?,?,?)",
                     (session, role, text or "", json.dumps(files or [], ensure_ascii=False), t))
        conn.execute("UPDATE chats SET updated=? WHERE session=?", (t, session))


def agent_model_of(root: str, agent: str) -> str:
    """读 agent md 的 model:（专家页配的独占模型）。空串 = 跟随全局。"""
    if not agent:
        return ""
    p = os.path.join(root, ".opencode", "agents", "%s.md" % agent)
    try:
        text = open(p, encoding="utf-8", errors="replace").read()
    except Exception:
        return ""
    m = re.match(r"^---\s*\n(.*?)\n---\s*\n", text, re.S)
    head = m.group(1) if m else ""
    mm = re.search(r"^model:\s*[\"']?([^\"'\s]+)[\"']?\s*$", head, re.M)
    return mm.group(1) if mm else ""


def ask_argv(root: str, session: str, text: str, files=None,
             agent: str = "ctf-commander", model: str = "") -> tuple:
    cmd = [opencode_bin(), "run", "--session", session, "--agent", agent]
    model = (model or "").strip() or agent_model_of(root, agent)
    if model:
        cmd += ["--model", model]
    cmd += ["--format", "default"]
    for f in (files or []):
        try:
            p = safe_join(root, f)
        except ValueError:
            continue
        if os.path.exists(p):
            cmd += ["--file", p]
    cmd.append(text)
    return cmd, app_dir(root), env_with_tools()


# 这些目录里的命令（file / unzip / xxd / openssl / base64 / zipinfo / gpg …）
# Windows 默认 PATH 里没有，agent 跑到就报「command not found」，白掉一步。
TOOL_DIRS = [
    os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(
        os.path.dirname(os.path.abspath(__file__))))), "bin"),  # 项目 bin（一般不存在，防呆）
    r"C:\ctf_arena\bin",
    r"C:\Program Files\Git\usr\bin",
    r"C:\Program Files\Git\mingw64\bin",
    r"C:\Program Files\Git\cmd",
]


def env_with_tools(env=None) -> dict:
    """给 opencode 子进程的 env：剥代理 + 补工具目录 + UTF-8。"""
    e = dict(os.environ if env is None else env)
    for k in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy",
              "ALL_PROXY", "all_proxy"):
        e.pop(k, None)
    parts = [x for x in (e.get("PATH") or "").split(os.pathsep) if x]
    low = {p.lower() for p in parts}
    add = [d for d in TOOL_DIRS if os.path.isdir(d) and d.lower() not in low]
    if add:
        e["PATH"] = os.pathsep.join(add + parts)
    e["PYTHONIOENCODING"] = "utf-8"
    e["PYTHONUTF8"] = "1"
    return e


def oc_version() -> str:
    try:
        out = subprocess.run([opencode_bin(), "--version"], capture_output=True,
                             text=True, timeout=20)
        return (out.stdout or out.stderr).strip().splitlines()[0]
    except Exception:
        return ""

def archives(root):
    """控制台 _archive 下的题库归档。"""
    base = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "_archive")
    base = os.path.abspath(base)
    if not os.path.isdir(base):
        return []
    out = []
    for name in sorted(os.listdir(base), reverse=True):
        d = os.path.join(base, name)
        if not os.path.isdir(d):
            continue
        n = 0
        for sub in os.listdir(d):
            sd = os.path.join(d, sub)
            if os.path.isdir(sd):
                n += len([x for x in os.listdir(sd) if os.path.isdir(os.path.join(sd, x))])
        out.append({"name": name, "path": d, "challenges": n})
    return out


def restore_archive(root, name):
    """把 _archive/<name> 里的题库搬回 <root>/challenges/。"""
    for a in archives(root):
        if a["name"] != name:
            continue
        platform = name.split("-")[0] or "bugku"
        dst_root = os.path.join(root, "challenges", platform)
        os.makedirs(dst_root, exist_ok=True)
        moved = 0
        for sub in sorted(os.listdir(a["path"])):
            src = os.path.join(a["path"], sub)
            if not os.path.isdir(src):
                continue
            dst = os.path.join(dst_root, sub)
            if os.path.exists(dst):
                continue
            shutil.move(src, dst)
            moved += 1
        return moved
    raise ValueError("没有这个归档：" + str(name))

OC_DB = os.path.expanduser(r"~\.local\share\opencode\opencode.db")


def _oc():
    con = sqlite3.connect("file:%s?mode=ro" % OC_DB.replace("\\", "/"), uri=True)
    con.row_factory = sqlite3.Row
    return con


def session_meta(sid):
    """opencode 会话头：标题 / agent / 模型 / token / 时间。"""
    try:
        con = _oc()
        r = con.execute("select id,title,agent,model,cost,tokens_input,tokens_output,"
                        "tokens_cache_read,time_created,time_updated from session_v2 where id=?",
                        (sid,)).fetchone()
        con.close()
    except Exception:
        return {}
    if not r:
        return {}
    d = dict(r)
    try:
        m = json.loads(d.get("model") or "{}")
        d["model_name"] = (m.get("providerID") or "") + "/" + (m.get("id") or "")
    except Exception:
        d["model_name"] = d.get("model") or ""
    return d


def session_transcript(sid, limit=600):
    """把一条 opencode 会话读成可读对话：role / 时间 / 文本 / 工具调用。"""
    out = []
    try:
        con = _oc()
        rows = con.execute("select type,seq,time_created,data from session_message "
                           "where session_id=? and type in ('user','assistant') "
                           "order by time_created, seq limit ?", (sid, limit)).fetchall()
        con.close()
    except Exception as e:
        return {"ok": False, "session": sid, "error": str(e), "items": []}

    for r in rows:
        try:
            d = json.loads(r["data"] or "{}")
        except Exception:
            continue
        ts = d.get("time", {}).get("created") or r["time_created"]
        if r["type"] == "user":
            out.append({"role": "user", "ts": ts, "text": (d.get("text") or "").strip(), "tools": []})
            continue
        texts, tools = [], []
        for c in (d.get("content") or []):
            t = c.get("type")
            if t == "text" and c.get("text"):
                texts.append(c["text"].strip())
            elif t == "tool":
                st = c.get("state") or {}
                arg = st.get("input") or {}
                hint = arg.get("command") or arg.get("filePath") or arg.get("pattern") or arg.get("path") or ""
                tools.append({"name": c.get("name") or "?", "arg": str(hint)[:220],
                              "status": st.get("status") or ""})
        if texts or tools:
            out.append({"role": "assistant", "ts": ts, "text": "\n\n".join(texts), "tools": tools})

    return {"ok": True, "session": sid, "meta": session_meta(sid), "items": out}


def list_oc_sessions(limit=40):
    """最近的 opencode 会话（含流水线会话），给「对话」页做只读列表。"""
    try:
        con = _oc()
        cols = {r[1] for r in con.execute("pragma table_info(session_v2)")}
        w = ("where time_archived is null or time_archived=0 "
             if "time_archived" in cols else "")
        rows = con.execute("select id,title,agent,time_updated from session_v2 " + w +
                           "order by time_updated desc limit ?", (limit,)).fetchall()
        con.close()
    except Exception:
        return []
    return [dict(r) for r in rows]


def list_ctf_sessions(limit=60):
    """CTF 相关会话（流水线 / 网页对话 / 手开会话），带所属题目。"""
    rows = list_oc_sessions(200)
    out = []
    for r in rows:
        sid = r.get("id") or ""
        if not (sid.startswith("ses_pipe") or sid.startswith("ses_web") or sid.startswith("ses_ctf")):
            continue
        out.append({"session": sid, "title": r.get("title") or "", "agent": r.get("agent") or "",
                    "updated": r.get("time_updated")})
        if len(out) >= limit:
            break
    try:
        con = db()
        for o in out:
            row = con.execute("select name, rel, status from queue where session=?",
                              (o["session"],)).fetchone()
            if row:
                o["name"], o["rel"], o["status"] = row[0], row[1], row[2]
        con.close()
    except sqlite3.Error:
        pass
    return out


# ---------------------------------------------------------------- 删除会话

SESS_RE = re.compile(r"^ses_[A-Za-z0-9_\-]{4,80}$")


def _oc_rw():
    """可写连接（opencode 库平时只读打开；删除才用这个）。"""
    con = sqlite3.connect("file:%s?mode=rw" % OC_DB.replace("\\", "/"),
                          uri=True, timeout=15)
    con.row_factory = sqlite3.Row
    try:
        con.execute("pragma foreign_keys=on")
    except sqlite3.Error:
        pass
    return con


def delete_session(root: str, sid: str, purge: bool = False) -> dict:
    """删掉一条会话（流水线 / 网页对话 / 手开）。

    默认先把 opencode 里的会话头与全部消息导成
    <现场根>/_trash/sessions/<时间戳>-<sid>.json 再删库；purge=True 不留档。
    顺带清控制台的 chats / messages、解除 queue 绑定、把日志文件挪进 _trash。
    """
    sid = (sid or "").strip()
    if not SESS_RE.match(sid) or ".." in sid:
        return {"ok": False, "msg": "会话 id 不合法：" + sid}
    if not os.path.exists(OC_DB):
        return {"ok": False, "msg": "找不到 opencode 库：" + OC_DB}

    # 正在跑的不许删，先停
    q = {}
    try:
        con = db()
        row = con.execute("select name, rel, status, log from queue where session=?",
                          (sid,)).fetchone()
        con.close()
        if row:
            q = {"name": row[0], "rel": row[1], "status": row[2] or "", "log": row[3] or ""}
    except sqlite3.Error:
        pass
    if q.get("status") in ("running", "queued"):
        return {"ok": False, "msg": "这个会话还在队列里（%s），先在流水线停掉再删" % q["status"]}

    backup, msgs, title, rows = "", 0, "", 0
    con = _oc_rw()
    try:
        meta = con.execute("select id, title, agent, model from session_v2 where id=?",
                           (sid,)).fetchone()
        if not meta:
            return {"ok": False, "msg": "opencode 里没有这条会话：" + sid}
        title = meta["title"] or ""
        msgs = con.execute("select count(*) from session_message where session_id=?",
                           (sid,)).fetchone()[0]
        if not purge:
            d = os.path.join(root, "_trash", "sessions")
            os.makedirs(d, exist_ok=True)
            ts = datetime.now().strftime("%Y%m%d-%H%M%S")
            p = os.path.join(d, "%s-%s.json" % (ts, sid))
            k = 1
            while os.path.exists(p):
                p = os.path.join(d, "%s-%s-%d.json" % (ts, sid, k))
                k += 1
            dump = {"session": dict(meta), "deleted_at": now(), "messages": []}
            for r in con.execute("select type, seq, time_created, data from session_message "
                                 "where session_id=? order by seq", (sid,)):
                dump["messages"].append({"type": r[0], "seq": r[1],
                                         "created": r[2], "data": r[3]})
            with open(p, "w", encoding="utf-8") as fh:
                json.dump(dump, fh, ensure_ascii=False)
            backup = os.path.relpath(p, root).replace(os.sep, "/")

        for sql in ("delete from session_message where session_id=?",
                    "delete from session_inbox where session_id=?",
                    "delete from session_pending where session_id=?",
                    "delete from instruction_entry where session_id=?",
                    "delete from instruction_state where session_id=?",
                    "delete from session_v2 where id=?"):
            try:
                rows += con.execute(sql, (sid,)).rowcount or 0
            except sqlite3.Error:
                pass
        con.commit()
    finally:
        con.close()

    # 控制台自己的记录
    try:
        con = db()
        with con:
            con.execute("delete from chats where session=?", (sid,))
            con.execute("delete from messages where session=?", (sid,))
            con.execute("update queue set session=NULL where session=?", (sid,))
    except sqlite3.Error:
        pass

    # 日志文件挪进 _trash（队列里记了 log 路径就按它，否则按会话尾号扫）
    logs = []
    cand = []
    if q.get("log"):
        cand.append(q["log"] if os.path.isabs(q["log"]) else os.path.join(root, q["log"]))
    pdir = os.path.join(root, "logs", "pipe")
    if os.path.isdir(pdir):
        tail = sid[-8:]
        cand += [os.path.join(pdir, x) for x in os.listdir(pdir) if tail in x]
    tdir = os.path.join(root, "_trash", "sessions")
    for p in cand:
        if not os.path.isfile(p):
            continue
        try:
            os.makedirs(tdir, exist_ok=True)
            dst = os.path.join(tdir, os.path.basename(p))
            k = 1
            while os.path.exists(dst):
                root_, ext = os.path.splitext(os.path.basename(p))
                dst = os.path.join(tdir, "%s-%d%s" % (root_, k, ext))
                k += 1
            shutil.move(p, dst)
            logs.append(os.path.relpath(dst, root).replace(os.sep, "/"))
        except OSError:
            pass

    return {"ok": True, "session": sid, "title": title, "msgs": msgs,
            "rows": rows, "backup": backup, "logs": logs, "purged": bool(purge),
            "msg": ("已彻底删除（%d 行，%d 条消息）" % (rows, msgs)) if purge
                   else ("已删除（%d 行，%d 条消息），档在 %s" % (rows, msgs, backup))}
