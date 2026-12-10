#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""cf.py — 目标平台适配层（对外接口形状与 GZ::CTF 版保持一致）

平台：{CF_BASE}  （PHP/ThinkPHP 服务端渲染）
鉴权：POST /login/check.html  username/password/vcode/autologin
      —— 图形验证码用 ddddocr 识别，登录态是 PHPSESSID Cookie（不是 Bearer）
题单：GET /challenges/index/gid/{gid}/tid/{tid}.html?page=N   （服务端渲染的卡片列表）
详情：GET /challenges/detail/id/{cid}.html
附件：GET /attachment/download/file/{fid}.html
提交：POST /challenges/checkFlag.html   flag=<>&id=<cid>

接口映射（保持 monitor.py 不用改）：
  eventsId    = 题库分组 gid（默认 1 = 平台题）
  relevancyId = 题目 id
  classifyName= 分类名（WEB/MISC/CRYPTO/REVERSE/PWN/IOT/AI/FORENSICS）
  containerType = "2" 表示场景题（动态靶场），"1" 静态附件题

只依赖 requests + ddddocr（验证码）。密码不落盘：CF_PASS 或交互输入。
"""
from __future__ import annotations

import argparse
import getpass
import html as html_lib
import json
import os
import re
import subprocess
import sys
import time
import urllib.parse

try:
    import requests
except Exception:  # pragma: no cover
    raise SystemExit("需要 requests：pip install requests")

for _s in (sys.stdout, sys.stderr):
    try:
        _s.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

BASE = os.environ.get("CF_BASE", "").rstrip("/")
if not BASE and not any(_a in ("-h", "--help") for _a in sys.argv[1:]):
    raise SystemExit("请先设置 CF_BASE 环境变量，例如：\n  PowerShell:  $env:CF_BASE='https://your-ctf.example'; $env:CF_USER='<账号>'; $env:CF_PASS='<密码>'\n  bash:        export CF_BASE=https://your-ctf.example")
SITE = BASE
_HOST = urllib.parse.urlsplit(BASE).hostname or "localhost"
UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36")
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
TOKEN_FILE = os.path.join(ROOT, ".cf_token.json")
CONF_FILE = os.path.join(ROOT, ".cf_config.json")
EVIDENCE = os.path.join(ROOT, "evidence")


def _host_slug() -> str:
    h = BASE.split("//")[-1].split("/")[0].lower().split(":")[0]
    if re.fullmatch(r"[\d.]+", h):            # IP 用全串
        h = h.replace(".", "_")
    elif h.count(".") >= 2:                    # 子域名取注册域：a.b.example.com -> example
        h = h.split(".")[-2]
    else:
        h = h.replace(".", "_")
    return re.sub(r"[^a-z0-9_\-]", "_", h) or "platform"


# 按平台分目录：不同平台的 eventsId 会撞名（都叫 1），必须隔离
CHALLENGES = os.path.join(ROOT, "challenges", _host_slug())
LOG_FILE = os.path.join(EVIDENCE, "platform.log")
TIMEOUT = 30
CACHE_TTL = int(os.environ.get("CF_CACHE_TTL", "180"))

EP = {
    "login": "/login/check.html",
    "captcha": "/captcha.html",
    "info": "/challenges/index.html",   # 能证明登录态的页面（/member 不是用户中心）
    "logout": "/user/logout",
    "groups": "/challenges/index.html",
    "list": "/challenges/index/gid/{eventsId}.html",
    "list_tid": "/challenges/index/gid/{eventsId}/tid/{tid}.html",
    "detail": "/challenges/detail/id/{relevancyId}.html",
    "submit": "/challenges/checkFlag.html",
    "attachment": "/attachment/download/file/{fileId}.html",
}

# 平台的 tid 名称 → 编排器分类名（monitor.AGENT_OF 用小写匹配）
CAT_ALIAS = {
    "web": "WEB", "misc": "MISC", "crypto": "CRYPTO", "reverse": "REVERSE",
    "pwn": "PWN", "iot": "IOT", "ai": "AI", "forensics": "FORENSICS",
    "forensic": "FORENSICS", "blockchain": "BLOCKCHAIN",
}


# ------------------------------------------------------------------ 基础
def _log(method: str, path: str, status: int, note: str = "") -> None:
    try:
        os.makedirs(EVIDENCE, exist_ok=True)
        line = f"{time.strftime('%Y-%m-%d %H:%M:%S')}\t{method}\t{path}\t{status}\t{note}\n"
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write(line)
    except Exception:
        pass


# ------------------------------------------------------------------ 限速
# 平台方会把「短时间内大量请求」判定成攻击。所有出站请求统一过这道闸：
# 最小间隔 RATE_MIN 秒（默认 0.8s）+ 随机抖动，单进程串行。
import threading as _threading
import random as _random

_RATE_MIN = float(os.environ.get("CF_RATE_MIN", "0.8"))
_RATE_LOCK = _threading.Lock()
_last_req = [0.0]


def _throttle() -> None:
    """保证任意两次出站请求之间至少间隔 RATE_MIN 秒。"""
    if _RATE_MIN <= 0:
        return
    with _RATE_LOCK:
        gap = time.time() - _last_req[0]
        wait = _RATE_MIN - gap + _random.uniform(0.0, 0.2)
        if wait > 0:
            time.sleep(wait)
        _last_req[0] = time.time()


def _session(token=None) -> "requests.Session":
    s = requests.Session()
    s.headers.update({
        "User-Agent": UA,
        "Accept": "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8",
        "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8",
    })
    if token:
        if isinstance(token, dict):
            for k, v in token.items():
                s.cookies.set(k, v, domain=_HOST, path="/")
        else:
            s.cookies.set("PHPSESSID", str(token), domain=_HOST, path="/")
    return s


def _jsonish(raw: str):
    try:
        return json.loads(raw)
    except Exception:
        return raw


def request(method: str, path: str, body=None, token=None):
    """统一请求。token 为 Cookie 字典（兼容旧的 PHPSESSID 字符串）。"""
    s = _session(token)
    url = path if path.startswith("http") else BASE + path
    ajax = "/checkFlag" in path or "/login/check" in path or "report" in path
    hdr = {"Referer": BASE + "/"}
    if ajax:
        hdr["X-Requested-With"] = "XMLHttpRequest"
    _throttle()
    try:
        if method.upper() == "GET":
            r = s.get(url, headers=hdr, timeout=TIMEOUT)
        else:
            r = s.post(url, data=body or {}, headers=hdr, timeout=TIMEOUT)
        status, raw = r.status_code, r.text
    except Exception as e:
        _log(method, path, 0, str(e))
        return 0, {"err": str(e)}
    resp = _jsonish(raw)
    note = ""
    if isinstance(resp, dict):
        note = str(resp.get("msg", resp.get("title", "")))[:80]
    _log(method, path, status, note)
    if is_login_error(resp):
        # 平台会话很短（分钟级）。能拿到账号密码就自动续一次，续不上再让调用方看到失败。
        if _relogin_inplace(token):
            return request(method, path, body, token)
    return status, resp


def _relogin_inplace(token) -> bool:
    user = os.environ.get("CF_USER")
    pwd = os.environ.get("CF_PASS")
    if not (user and pwd):
        return False
    try:
        ck = login(user, pwd)
    except (SystemExit, Exception):
        return False
    if isinstance(token, dict):
        token.clear()
        token.update(ck)
    return True


def is_login_error(resp) -> bool:
    if not isinstance(resp, dict):
        return False
    msg = str(resp.get("msg") or resp.get("title") or "")
    return resp.get("status") == 401 or "请登录" in msg or "请先登录" in msg


def _seq(task: dict) -> int:
    try:
        return int(task.get("sequence") or 0)
    except (TypeError, ValueError):
        return 0


def _name(task: dict) -> str:
    return str(task.get("containerName") or "").strip()


# ------------------------------------------------------------------ 状态
def save_token(cookies: dict, user: str) -> None:
    with open(TOKEN_FILE, "w", encoding="utf-8") as f:
        json.dump({"base": BASE, "cookies": cookies, "token": cookies.get("PHPSESSID"),
                   "user": user, "ts": int(time.time())}, f, ensure_ascii=False)
    _harden_token_file()


def _harden_token_file() -> None:
    if os.name == "nt":
        user = os.environ.get("USERNAME", "")
        if not user:
            return
        try:
            subprocess.run(["icacls", TOKEN_FILE, "/inheritance:r", "/grant:r", f"{user}:F"],
                           capture_output=True, timeout=10, check=False)
        except Exception:
            pass
        return
    try:
        os.chmod(TOKEN_FILE, 0o600)
    except Exception:
        pass


def load_token():
    """返回 (cookies 字典 | None, user | None)。"""
    if not os.path.exists(TOKEN_FILE):
        return None, None
    try:
        d = json.load(open(TOKEN_FILE, encoding="utf-8"))
    except Exception:
        return None, None
    if d.get("base") and d["base"] != BASE:
        return None, None
    ck = d.get("cookies")
    if not ck and d.get("token"):
        ck = {"PHPSESSID": d["token"]}
    if not ck:
        return None, None
    return ck, d.get("user")


def need_token():
    tok, _ = load_token()
    if not tok:
        raise SystemExit("未登录：先 python tools/cf.py login --user <账号>")
    return tok


def load_conf() -> dict:
    if os.path.exists(CONF_FILE):
        try:
            return json.load(open(CONF_FILE, encoding="utf-8"))
        except Exception:
            pass
    return {}


def save_conf(**kw) -> None:
    c = load_conf()
    c.update({k: v for k, v in kw.items() if v not in (None, "")})
    with open(CONF_FILE, "w", encoding="utf-8") as f:
        json.dump(c, f, ensure_ascii=False, indent=2)


# ------------------------------------------------------------------ 登录
_OCR = None


def _ocr():
    global _OCR
    if _OCR is None:
        try:
            import ddddocr
        except Exception:
            raise SystemExit("需要 ddddocr 识别验证码：pip install ddddocr")
        _OCR = ddddocr.DdddOcr(show_ad=False)
    return _OCR


def login(user: str, password: str):
    """登录平台，返回 Cookie 字典。图形验证码自动识别，失败重试。"""
    s = _session()
    s.headers.update({"Referer": BASE + "/login"})
    ocr = _ocr()
    users = [user]
    if "@" in user:
        users.append(user.split("@")[0])
    ui = 0
    last = ""
    for attempt in range(20):
        _throttle()
        try:
            img = s.get(BASE + EP["captcha"], timeout=TIMEOUT).content
        except Exception as e:
            raise SystemExit(f"取验证码失败：{e}")
        code = ocr.classification(img)
        u = users[min(ui, len(users) - 1)]
        _throttle()
        try:
            r = s.post(BASE + EP["login"],
                       data={"username": u, "password": password, "vcode": code, "autologin": "1"},
                       headers={"X-Requested-With": "XMLHttpRequest", "Referer": BASE + "/login"},
                       timeout=TIMEOUT)
            j = r.json()
        except Exception as e:
            last = f"HTTP/JSON 异常：{e}"
            continue
        msg = str(j.get("msg") or "")
        last = msg
        _log("POST", EP["login"], r.status_code, msg[:60])
        if j.get("url"):
            ck = {c.name: c.value for c in s.cookies}
            save_token(ck, u)
            if ui > 0 and u != user:
                print(f"提示：账号形式用 '{u}' 才登得上（'{user}' 不认）", file=sys.stderr)
            return ck
        if "验证码" in msg:
            continue
        if "密码" in msg or "账号" in msg:
            if ui + 1 < len(users):
                ui += 1
            time.sleep(0.3)
            continue
        time.sleep(0.3)
    raise SystemExit(f"登录失败（已重试 20 次）：{last}")


# ------------------------------------------------------------------ 题单解析
_CARD_RE = re.compile(r'<a href="/challenges/detail/id/(\d+)\.html">\s*'
                      r'<div class="card overflow-hidden">([\s\S]{0,2500}?)</a>', re.I)


def _parse_cards(html: str) -> list:
    out = []
    for m in _CARD_RE.finditer(html):
        cid, block = m.group(1), m.group(2)
        tm = re.search(r'title="([^"]*)"', block)
        title = (tm.group(1) if tm else "").strip()
        if not title:
            tm = re.search(r'<h6[^>]*>([^<]*)</h6>', block)
            title = (tm.group(1) if tm else "").strip()
        solved = ("aman-card-tag" in block) or ("已解决" in block)
        sm = re.search(r'<h4[^>]*>\s*([\d.]+)\s*</h4>', block)
        out.append({"id": cid, "title": title, "solved": solved,
                    "score": (sm.group(1) if sm else None)})
    return out


def _max_page(html: str) -> int:
    pages = [int(x) for x in re.findall(r'[?&]page=(\d+)', html) if x.isdigit()]
    return max(pages) if pages else 1


def _fetch_page(path_tpl: str, tok, page: int = 1, force: bool = False) -> str:
    path = path_tpl.format(**{"eventsId": _CUR_GID, "tid": _CUR_TID}) if False else path_tpl
    if page > 1:
        path = path + ("&" if "?" in path else "?") + f"page={page}"
    st, resp = request("GET", path, token=tok)
    return resp if isinstance(resp, str) else ""


_CUR_GID = ""
_CUR_TID = ""


def _cache_path(gid: str) -> str:
    return os.path.join(EVIDENCE, f"tasks_{gid}.json")


def fetch_tasks(events_id: str, tok, force: bool = False) -> list:
    """拉取整个题库分组的题目列表（带磁盘缓存 CACHE_TTL 秒）。"""
    gid = str(events_id)
    cp = _cache_path(gid)
    if not force and os.path.exists(cp) and (time.time() - os.path.getmtime(cp)) < CACHE_TTL:
        try:
            return json.load(open(cp, encoding="utf-8")).get("tasks") or []
        except Exception:
            pass

    list_path = EP["list"].format(eventsId=gid)
    st, html = request("GET", list_path, token=tok)
    if not isinstance(html, str) or "challenge-hover" not in html:
        raise SystemExit(f"题库列表拉取失败（HTTP {st}）：{str(html)[:200]}")

    # 分类导航链接里的 gid 恒为 0（/challenges/index/gid/0/tid/N.html），
    # 与事件 gid 无关；旧代码用 eventsId 拼 URL，遇到 ai-events-1 这种非数字
    # gid 就一条也匹配不上，全部 fallback 成 MISC。这里跟随页面真实写出的 gid。
    tids = []
    for tgid, tid, label in re.findall(
            r'/challenges/index/gid/([^/"\']+)/tid/(\d+)\.html"[^>]*>\s*([^<]*)</a>', html):
        tids.append((tgid, tid, label.strip()))

    groups: list[tuple[str, str]] = []
    if tids:
        for tgid, tid, label in tids:
            groups.append((EP["list_tid"].format(eventsId=tgid, tid=tid), label))
    else:
        groups.append((list_path, ""))

    seen: dict[str, dict] = {}
    order = 0
    type_cache = load_conf().get("typeCache") or {}
    for tpl, label in groups:
        cat = CAT_ALIAS.get(label.lower(), label.upper() or "MISC")
        st, first = request("GET", tpl, token=tok)
        if not isinstance(first, str):
            continue
        pages = _max_page(first)
        cards = _parse_cards(first)
        for p in range(2, pages + 1):
            st, more = request("GET", tpl + f"?page={p}", token=tok)
            if isinstance(more, str):
                cards += _parse_cards(more)
        for c in cards:
            if c["id"] in seen:
                if cat and not seen[c["id"]].get("classifyName"):
                    seen[c["id"]]["classifyName"] = cat
                continue
            order += 1
            typ = str(type_cache.get(c["id"]) or "StaticAttachment")
            seen[c["id"]] = {
                "sequence": order,
                "classifyName": cat,
                "containerName": c["title"],
                "relevancyId": c["id"],
                "containerId": c["id"],
                "isCorrect": "0" if c["solved"] else "1",
                "containerType": "2" if typ.endswith("Container") else "1",
                "challengeType": typ,
                "containerDifficulty": "",
                "containerGrade": c["score"],
                "score": c["score"],
                "solvedCount": "",
                "containerContent": "",
                "sceImage": "",
                "sceContainerPort": "",
            }
    tasks = list(seen.values())
    try:
        os.makedirs(EVIDENCE, exist_ok=True)
        json.dump({"ts": int(time.time()), "gid": gid, "tasks": tasks},
                  open(cp, "w", encoding="utf-8"), ensure_ascii=False)
    except Exception:
        pass
    return tasks


# ------------------------------------------------------------------ 赛项
def resolve_events(args) -> str:
    if getattr(args, "events", None):
        save_conf(eventsId=str(args.events))
        return str(args.events)
    c = load_conf()
    if c.get("eventsId"):
        return str(c["eventsId"])
    groups = list_groups(need_token())
    if len(groups) == 1:
        gid = groups[0][0]
        save_conf(eventsId=gid)
        return gid
    if not groups:
        raise SystemExit("没有找到题库分组，请先 python tools/cf.py events")
    print("存在多个题库分组，请用 --events <gid> 指定：", file=sys.stderr)
    for gid, title in groups:
        print(f"  gid={gid}  {title}", file=sys.stderr)
    raise SystemExit(2)


def list_groups(tok) -> list:
    st, html = request("GET", EP["groups"], token=tok)
    out, seen = [], set()
    if isinstance(html, str):
        for gid, label in re.findall(r'/challenges/index/gid/(\d+)\.html"[^>]*>\s*([^<]*)</a>', html):
            if gid in seen:
                continue
            seen.add(gid)
            out.append((gid, label.strip()))
    return out


# ------------------------------------------------------------------ 详情
def _strip_tags(s: str) -> str:
    s = re.sub(r"(?is)<(script|style)[^>]*>.*?</\1>", "", s)
    s = re.sub(r"(?i)<br\s*/?>", "\n", s)
    s = re.sub(r"(?i)</(p|div|li|tr|h\d)>", "\n", s)
    s = re.sub(r"<[^>]+>", "", s)
    s = (s.replace("&nbsp;", " ").replace("&lt;", "<").replace("&gt;", ">")
         .replace("&quot;", '"').replace("&#39;", "'").replace("&amp;", "&"))
    return re.sub(r"\n{3,}", "\n\n", s).strip()


def parse_detail(html: str, relevancy: str) -> dict:
    title = ""
    m = re.search(r'<a class="link-2">\s*([^<]*)\s*<span class="badge[^"]*"[^>]*>([^<]*)</span>', html)
    cat = ""
    if m:
        title, cat = m.group(1).strip(), m.group(2).strip()
    if not title:
        m = re.search(r"<title>([^<]*)</title>", html)
        title = (m.group(1) if m else "").split("-")[0].strip() if m else ""
    solved = bool(re.search(r'<span class="badge[^"]*">\s*已解决\s*</span>', html))
    hint = ""
    m = re.search(r'提\s*示\s*[:：]\s*</span>\s*<span[^>]*>([\s\S]{0,300}?)</span>', html)
    if m:
        hint = _strip_tags(m.group(1))
    desc = ""
    m = re.search(r'描\s*述\s*[:：]\s*</span>\s*(<div[^>]*>[\s\S]{0,20000}?)(?=<div class="m-b-20">|<form[^>]*id="flagForm")', html)
    if m:
        desc = _strip_tags(m.group(1))
    if not desc:
        m = re.search(r'(<div[^>]*id="flagForm"[\s\S]*?)$', html)
        if m:
            desc = ""
    score = None
    m = re.search(r'分数:\s*<span class="font-size-20">\s*([\d.]+)', html)
    if m:
        score = m.group(1)
    atts = []
    for fid in re.findall(r'/attachment/download/file/(\d+)\.html', html):
        if fid not in atts:
            atts.append(fid)
    # 注意：延时场景(#delayScene)的弹窗脚本每页都有，不能当判据。
    # 真正的场景题标志 = 有 createScene 按钮（未开启）或有「场景已开启」面板。
    scene = bool(re.search(r'id="createScene"|场景已开启', html))
    # 场景开启后，地址以 <a target="_blank" href="http://x:x" class="link-1"> 形式出现在场景面板里
    scene_entry = None
    m = re.search(r'<a target="_blank" href="(https?://[\w.\-]+:\d{2,5})" class="link-1"', html)
    if m:
        scene_entry = m.group(1)
    desc = re.sub(r"\s*(启动场景|关闭场景|开始答题|创建场景)\s*$", "", desc).strip()
    content = "\n\n".join(x for x in [
        f"【提示】{hint}" if hint else "",
        desc,
    ] if x).strip()
    return {
        "relevancyId": str(relevancy),
        "title": title,
        "category": cat,
        "type": "DynamicContainer" if scene else "StaticAttachment",
        "score": score,
        "attempts": "",
        "solved": solved,
        "hint": hint,
        "containerContent": content,
        "rawContent": desc,
        "attachmentUrl": (SITE + EP["attachment"].format(fileId=atts[0])) if atts else None,
        "attachmentName": f"attachment_{atts[0]}.bin" if atts else None,
        "attachmentIds": atts,
        "context": {"instanceEntry": scene_entry},
        "scene": scene,
        "raw": html[:0],
    }


def fetch_detail(events_id: str, relevancy: str, tok, pod: str | None = None) -> dict:
    st, html = request("GET", EP["detail"].format(relevancyId=relevancy), token=tok)
    if not isinstance(html, str):
        return {"relevancyId": str(relevancy), "error": f"HTTP {st}", "raw": ""}
    d = parse_detail(html, relevancy)
    # 评论区：**默认不抓**（用户规则：往后不准看答案/提示）。
    # 仅在显式设置 CF_READ_COMMENTS=1 时才解析，用于「题目附件损坏」等特殊情况，
    # 且必须在 writeup 里标注来源。
    d["comments"] = []
    if os.environ.get("CF_READ_COMMENTS") == "1":
        try:
            cm = re.findall(
                r'<div class="media-body">\s*<h5[^>]*>\s*<a href="/user/info/id/\d+\.html"[^>]*>([^<]+)</a>.*?<p>(.*?)</p>',
                html, re.S)
            d["comments"] = [
                {"user": re.sub(r"\s+", " ", u).strip(),
                 "text": html_lib.unescape(re.sub(r"\s+", " ", re.sub(r"<[^>]+>", "", t))).strip()}
                for u, t in cm[:30] if len(re.sub(r"<[^>]+>", "", t).strip()) > 1
            ]
        except Exception:
            d["comments"] = []
    cid = str(relevancy)
    cache = load_conf().get("typeCache") or {}
    if cache.get(cid) != d["type"]:
        cache[cid] = d["type"]
        save_conf(typeCache=cache)
    if pod:
        d["containerContent"] = str(d["containerContent"]).replace("{{host}}", pod)
    return d


# ------------------------------------------------------------------ 花钱操作
def _spend_allowed(cost: int) -> bool:
    cap = int(os.environ.get("CF_MAX_COINS", "22"))
    spent = int(load_conf().get("coinsSpent") or 0)
    return (spent + cost) <= cap


def _note_spend(cost: int, what: str) -> None:
    spent = int(load_conf().get("coinsSpent") or 0) + cost
    save_conf(coinsSpent=spent)
    try:
        os.makedirs(EVIDENCE, exist_ok=True)
        with open(os.path.join(EVIDENCE, "coins.log"), "a", encoding="utf-8") as f:
            f.write(f"{time.strftime('%F %T')}\t-{cost}\t{what}\ttotal={spent}\n")
    except Exception:
        pass


def _ajax_get(tok, path: str, referer_page: str):
    """写操作：同一会话先取页面拿 X-CSRF-TOKEN，再带头发请求。"""
    s = _session(tok)
    s.headers.update({"Referer": BASE + "/"})
    _throttle()
    try:
        s.get(BASE + referer_page, timeout=TIMEOUT)
    except Exception:
        pass
    csrf = s.cookies.get("X-CSRF-TOKEN") or ""
    hdr = {"X-Requested-With": "XMLHttpRequest"}
    if csrf:
        hdr["X-CSRF-TOKEN"] = csrf
    _throttle()
    try:
        r = s.get(BASE + path, headers=hdr, timeout=TIMEOUT)
        resp = _jsonish(r.text)
        status = r.status_code
    except Exception as e:
        return 0, {"err": str(e)}
    try:
        ck = {c.name: c.value for c in s.cookies}
        if ck.get("PHPSESSID"):
            _, u = load_token()
            save_token(ck, u or "")
    except Exception:
        pass
    _log("GET", path, status, str(resp)[:60] if not isinstance(resp, dict) else str(resp.get("msg", ""))[:60])
    return status, resp


def coin_balance(tok) -> int | None:
    """读当前金币余额（真实余额，不是累计支出）。失败返回 None。"""
    try:
        uid = str(load_conf().get("uid") or "")
        if not uid:
            st, h = request("GET", "/user.html", token=tok)
            m = re.search(r"/user/info/id/(\d+)\.html", h if isinstance(h, str) else "")
            if m:
                uid = m.group(1)
                save_conf(uid=uid)
        if not uid:
            return None
        st, h = request("GET", f"/user/info/id/{uid}.html", token=tok)
        if not isinstance(h, str):
            return None
        m = re.search(r"<h4[^>]*>(\d+)</h4>\s*<span>金币</span>", h)
        if m:
            return int(m.group(1))
        m = re.search(r"积累了\d+积分和(\d+)金币", h)
        return int(m.group(1)) if m else None
    except Exception:
        return None


def buy_attachment(file_id: str, tok, cost: int = 1) -> tuple[bool, str]:
    """花金币买附件。返回 (ok, 说明)。

    金币是**押金制**（附件 1↔1、场景 3↔3，解出即返还），所以闸门看的是
    「当前真实余额」，不是「累计支出」。累计支出只做可选上限（CF_MAX_COINS，默认不限）。
    """
    bal = coin_balance(tok)
    if bal is not None and bal < cost + 1:
        return False, f"余额不足（当前 {bal} 金币，需 {cost}+1 余量）"
    cap = int(os.environ.get("CF_MAX_COINS", "9999"))
    spent = int(load_conf().get("coinsSpent") or 0)
    if spent + cost > cap:
        return False, f"超出累计预算（{spent}/{cap}，CF_MAX_COINS 可调）"
    st, resp = _ajax_get(tok, f"/attachment/pay/id/{file_id}.html",
                         f"/challenges/detail/id/{file_id}.html")
    msg = str((resp or {}).get("msg") or "") if isinstance(resp, dict) else str(resp)
    if any(x in msg for x in ("成功", "已支付", "购买成功")):
        _note_spend(cost, f"attachment {file_id}")
        return True, msg
    return False, msg or f"HTTP {st}"


def start_scene(events_id: str, cid: str, tok, cost: int = 3) -> tuple[bool, str, str]:
    """开启场景题靶机。返回 (ok, 地址, 说明)。"""
    bal = coin_balance(tok)
    if bal is not None and bal < cost + 1:
        return False, "", f"余额不足（当前 {bal} 金币，需 {cost}+1 余量）"
    cap = int(os.environ.get("CF_MAX_COINS", "9999"))
    spent = int(load_conf().get("coinsSpent") or 0)
    if spent + cost > cap:
        return False, "", f"超出累计预算（{spent}/{cap}，CF_MAX_COINS 可调）"
    st, resp = _ajax_get(tok, f"/challenges/createScene/id/{cid}.html",
                         f"/challenges/detail/id/{cid}.html")
    url = ""
    if isinstance(resp, dict):
        data = resp.get("data") or {}
        inner = data.get("data") if isinstance(data, dict) else {}
        if isinstance(inner, dict):
            url = str(inner.get("url") or "")
    msg = str((resp or {}).get("msg") or "") if isinstance(resp, dict) else str(resp)
    if url:
        _note_spend(cost, f"scene {cid} {url}")
        save_conf(sceneCount=int(load_conf().get("sceneCount") or 0) + 1)
        return True, url, msg
    if "已经" in msg or "已开启" in msg:
        return True, "", msg
    return False, "", msg or f"HTTP {st}"


def pod_address(events_id: str, task: dict, tok) -> str | None:
    """场景题：返回靶机地址（已开启则直接读，未开启则花金币开）。静态题返回 None。"""
    try:
        if str(task.get("containerType")) != "2":
            return None
    except Exception:
        return None
    cid = str(task.get("relevancyId"))
    d = fetch_detail(events_id, cid, tok)
    entry = ((d.get("context") or {}).get("instanceEntry"))
    if entry:
        return str(entry)
    # 默认【不】自动开场景：每个 3 金币且会占着靶机。要开必须显式 CF_ALLOW_SCENE=1，
    # 且总数受 CF_MAX_SCENES 限制（默认 2 个）。
    if os.environ.get("CF_ALLOW_SCENE", "0") != "1":
        return None
    max_scenes = int(os.environ.get("CF_MAX_SCENES", "2"))
    if int(load_conf().get("sceneCount") or 0) >= max_scenes:
        return None
    ok, url, _msg = start_scene(events_id, cid, tok)
    if ok and url:
        return url
    d = fetch_detail(events_id, cid, tok)
    entry = ((d.get("context") or {}).get("instanceEntry"))
    return str(entry) if entry else None


# ------------------------------------------------------------------ 命令
def cmd_login(args) -> int:
    user = args.user or input("账号: ").strip()
    pwd = args.password or os.environ.get("CF_PASS") or getpass.getpass("密码: ")
    ck = login(user, pwd)
    print(f"ok\tuser={user}\tsession={str(ck.get('PHPSESSID', ''))[:8]}…")
    return 0


def cmd_whoami(_args) -> int:
    tok = need_token()
    _, ck = load_token()
    st, html = request("GET", EP["info"], token=tok)
    name = ""
    if isinstance(html, str):
        m = re.search(r'/user/info/id/(\d+)\.html', html)
        uid = m.group(1) if m else ""
        m2 = re.search(r'<title>([^<]*)</title>', html)
        name = (m2.group(1) if m2 else "").split("-")[0].strip()
        logged = (st == 200) and ("请登录" not in html[:800]) and len(html) > 5000
        print(json.dumps({"user": ck, "uid": uid, "html_title": name,
                          "http": st, "bytes": len(html), "logged_in": logged}, ensure_ascii=False, indent=2))
    else:
        print(json.dumps({"user": ck, "http": st, "resp": str(html)[:200]}, ensure_ascii=False, indent=2))
    return 0


def cmd_events(args) -> int:
    tok = need_token()
    groups = list_groups(tok)
    if not groups:
        print("没有解析到分组（可能页面结构变了）")
        return 1
    for gid, title in groups:
        print(f"{gid}\t{title}")
    save_conf(eventsId=groups[0][0])
    return 0


def cmd_tasks(args) -> int:
    tok = need_token()
    ev = resolve_events(args)
    tasks = fetch_tasks(ev, tok, force=getattr(args, "refresh", False))
    print(f"{'seq':>4} {'类别':<9} {'状态':<6} {'relevancyId':<12} 题目")
    for t in tasks:
        st = "已解" if t.get("isCorrect") == "0" else "TODO"
        print(f"{_seq(t):>4} {str(t.get('classifyName') or ''):<9} {st:<6} "
              f"{str(t.get('relevancyId') or ''):<12} {_name(t)}")
    return 0


def cmd_detail(args) -> int:
    tok = need_token()
    ev = resolve_events(args)
    d = fetch_detail(ev, str(args.relevancy), tok)
    d.pop("raw", None)
    print(json.dumps(d, ensure_ascii=False, indent=2)[:6000])
    return 0


def cmd_pods(args) -> int:
    tok = need_token()
    ev = resolve_events(args)
    tasks = fetch_tasks(ev, tok)
    picked = [t for t in tasks if str(t.get("containerType")) == "2"]
    if args.name:
        picked = [t for t in picked if _name(t) == args.name or str(t.get("relevancyId")) == str(args.name)]
    if not picked:
        print("没有场景题（静态附件题不需要靶机）")
        return 1
    for t in picked:
        print(f"{t.get('relevancyId')}\t{_name(t)}\t{pod_address(ev, t, tok) or '未开启'}")
    return 0


def _slug(s: str) -> str:
    s = re.sub(r"[\\/:*?\"<>|\s]+", "-", s).strip("-")
    return (s or "challenge")[:48]


def _download(url: str, tok, dst_dir: str, fallback: str, auto_buy: bool = True) -> str:
    """下载附件。遇到「付费内容」且允许花钱时，自动购买后重下。"""
    fid = None
    m = re.search(r"/file/(\d+)\.html", url)
    if m:
        fid = m.group(1)

    def _get():
        s = _session(tok)
        s.headers.update({"Referer": BASE + "/"})
        _throttle()
        r = s.get(url, timeout=180, stream=True)
        return s, r

    for attempt in range(2):
        try:
            s, r = _get()
        except Exception as e:
            return f"DOWNLOAD FAIL {e}"
        if r.status_code != 200:
            return f"DOWNLOAD FAIL HTTP {r.status_code}"
        ctype = r.headers.get("Content-Type", "")
        if "text/html" in ctype:
            body = r.text
            r.close()
            if "付费内容" in body:
                if attempt == 0 and auto_buy and fid and os.environ.get("CF_NO_BUY", "0") != "1":
                    ok, msg = buy_attachment(fid, tok)
                    if not ok:
                        return f"PAID-FAIL {msg}"
                    continue
                return "PAID-NOT-BOUGHT"
            if "请登录" in body:
                return "DOWNLOAD FAIL (session expired)"
            return "DOWNLOAD FAIL (got HTML)"
        name = fallback
        cd = r.headers.get("Content-Disposition", "")
        mm = re.search(r"filename\*?=(?:UTF-8''|\"?)([^\";]+)", cd)
        if mm:
            name = urllib.parse.unquote(mm.group(1).strip().strip('"'))
        elif r.url and re.search(r"\.(zip|rar|7z|png|jpg|jpeg|gif|txt|pdf|gz|tar|bin|py|exe)$",
                                 r.url, re.I):
            name = os.path.basename(urllib.parse.urlparse(r.url).path)
        name = re.sub(r"[\\/:*?\"<>|]", "_", name) or fallback
        dst = os.path.join(dst_dir, name)
        with open(dst, "wb") as f:
            for chunk in r.iter_content(65536):
                if chunk:
                    f.write(chunk)
        if os.path.getsize(dst) == 0:
            return "DOWNLOAD FAIL (0 byte)"
        return f"saved {os.path.getsize(dst)}B -> files/{name}"
    return "DOWNLOAD FAIL (unknown)"


def cmd_pull(args) -> int:
    tok = need_token()
    ev = resolve_events(args)
    tasks = fetch_tasks(ev, tok, force=True)
    base = os.path.join(CHALLENGES, f"ai-events-{ev}")
    os.makedirs(base, exist_ok=True)
    only = getattr(args, "only", None)
    only_set = {x.strip() for x in str(only).replace(" ", ",").split(",") if x.strip()} if only else None
    # 单批上限：一次只处理少量题，避免被平台判为批量抓取
    max_batch = int(os.environ.get("CF_MAX_BATCH", "6"))
    if only_set and len(only_set) > max_batch:
        print(f"单批最多 {max_batch} 道（CF_MAX_BATCH 可调），已截断", file=sys.stderr)
        only_set = set(list(only_set)[:max_batch])
    # 金币预算保护：没有显式点名（--only）时，只下载「免费/已购买」附件，
    # 不替用户买任何东西。付费题必须显式 --only 才会花钱。
    scan = {}
    try:
        scan = json.load(open(os.path.join(EVIDENCE, "free_scan.json"), encoding="utf-8"))
    except Exception:
        pass
    for t in tasks:
        rel = str(t.get("relevancyId"))
        if only_set is not None:
            if rel not in only_set:
                continue
        else:
            if t.get("isCorrect") == "0" and not getattr(args, "all", False):
                continue
            kind = (scan.get(rel) or {}).get("kind")
            if kind in ("paid", "scene"):
                continue
        seq = _seq(t)
        d = os.path.join(base, f"{seq:03d}-{_slug(_name(t))}")
        os.makedirs(os.path.join(d, "files"), exist_ok=True)
        detail = fetch_detail(ev, rel, tok)
        detail.pop("raw", None)
        json.dump(detail, open(os.path.join(d, "task.json"), "w", encoding="utf-8"),
                  ensure_ascii=False, indent=2)
        with open(os.path.join(d, "题目.md"), "w", encoding="utf-8") as f:
            f.write(f"# {_name(t)}\n\n")
            f.write(f"- 类别：{t.get('classifyName')}\n- 分值：{t.get('containerGrade')}\n")
            f.write(f"- relevancyId：{rel}\n- 类型：{t.get('challengeType')}\n")
            f.write(f"- 状态：{'已解' if t.get('isCorrect') == '0' else '未解'}\n")
            f.write(f"- 平台链接：{BASE}/challenges/detail/id/{rel}.html\n")
            if detail.get("hint"):
                f.write(f"- flag 格式提示：`{detail['hint']}`\n")
            f.write("\n## 题面\n\n")
            f.write((detail.get("rawContent") or "(题面为空，见详情页)").strip() + "\n")
            if detail.get("comments"):
                f.write("\n## 评论区（仅 CF_READ_COMMENTS=1 时抓取，须标注来源）\n\n")
                for c in detail["comments"]:
                    f.write(f"- **{c['user']}**：{c['text']}\n")
            if detail.get("attachmentIds"):
                f.write("\n## 附件\n\n")
                for i in detail["attachmentIds"]:
                    f.write(f"- {BASE}/attachment/download/file/{i}.html\n")
        notes = []
        for idx, fid in enumerate(detail.get("attachmentIds") or []):
            fallback = f"attachment_{fid}.bin"
            existing = [x for x in os.listdir(os.path.join(d, "files")) if x.startswith("attachment_")]
            if existing and os.path.getsize(os.path.join(d, "files", existing[0])) > 0:
                notes.append(f"exists files/{existing[0]}")
                continue
            notes.append(_download(BASE + EP["attachment"].format(fileId=fid), tok,
                                   os.path.join(d, "files"), fallback,
                                   auto_buy=(only_set is not None)))
        print(f"[{seq:03d}] {t.get('classifyName'):<9} {_name(t)}\n     "
              f"{'; '.join(notes) if notes else 'no-attachment'} / {d}")
    print("\nDONE ->", base)
    return 0


def _is_correct_msg(msg: str) -> bool:
    """平台判定语义。注意「Flag不正确」含「正确」二字，否定判断必须先做。"""
    m = msg or ""
    if any(x in m for x in ("不正确", "错误", "不对", "失败", "禁止", "Error", "请登录")):
        return False
    return any(x in m for x in ("正确", "恭喜", "通过", "已经答对"))


def submit_flag(events_id: str, relevancy: str, flag: str, tok) -> tuple[bool, str]:
    """提交的唯一实现。判定 = 返回 msg 语义 + 详情页「已解决」标记回查。"""
    cid = str(relevancy)

    # 提交前查重：已解就不浪费一次提交
    before = fetch_detail(events_id, cid, tok)
    if before.get("solved"):
        return True, "already-solved（提交前详情页已显示已解决）"

    # 平台的写操作要 CSRF：服务器在每个页面响应里 Set-Cookie X-CSRF-TOKEN，
    # 前端 Ajax() 把它塞进 X-CSRF-TOKEN 头。所以必须同一会话「先取页面、再提交」。
    st, resp = 0, {}
    # 平台的 CSRF token 会随会话失效；「Error Token」不是答案错误，重登一次重放即可。
    for _attempt in range(2):
        s = _session(tok)
        s.headers.update({"Referer": BASE + "/challenges/detail/id/%s.html" % cid})
        _throttle()
        try:
            s.get(BASE + EP["detail"].format(relevancyId=cid), timeout=TIMEOUT)
        except Exception:
            pass
        csrf = s.cookies.get("X-CSRF-TOKEN") or ""
        hdr = {"X-Requested-With": "XMLHttpRequest"}
        if csrf:
            hdr["X-CSRF-TOKEN"] = csrf
        _throttle()
        try:
            r = s.post(BASE + EP["submit"], data={"flag": flag.strip(), "id": cid}, headers=hdr, timeout=TIMEOUT)
            st, resp = r.status_code, _jsonish(r.text)
        except Exception as e:
            st, resp = 0, {"err": str(e)}
        _log("POST", EP["submit"], st, str((resp or {}).get("msg", ""))[:60] if isinstance(resp, dict) else "")
        try:  # 会话里 CSRF 每页轮换，回写保持最新
            ck = {c.name: c.value for c in s.cookies}
            if ck.get("PHPSESSID"):
                _, user = load_token()
                save_token(ck, user or "")
        except Exception:
            pass
        msg = ""
        if isinstance(resp, dict):
            msg = str(resp.get("msg") or "")
        if ("Error Token" in msg or "token" in msg.lower()) and _attempt == 0:
            _relogin_inplace(tok)
            time.sleep(1.5)
            continue
        break
    payload = json.dumps({"http": st, "resp": resp}, ensure_ascii=False)
    if not _is_correct_msg(msg):
        return False, payload
    # 语义说对，再用详情页复核，避免把「格式正确」当通过
    for _ in range(4):
        time.sleep(1.5)
        d = fetch_detail(events_id, cid, tok)
        if d.get("solved"):
            _record_flag(events_id, cid, flag.strip())
            return True, payload
    return True, payload + "（详情页未刷出已解决，按平台 msg 判定成功）"


def cmd_submit(args) -> int:
    tok = need_token()
    ev = resolve_events(args)
    ok, msg = submit_flag(ev, str(args.relevancy), args.flag, tok)
    print(msg)
    return 0 if ok else 1


def _record_flag(events_id: str, rel: str, flag: str) -> None:
    base = os.path.join(CHALLENGES, f"ai-events-{events_id}")
    target = None
    if os.path.isdir(base):
        for name in os.listdir(base):
            p = os.path.join(base, name)
            tj = os.path.join(p, "task.json")
            if os.path.exists(tj):
                try:
                    if str(json.load(open(tj, encoding="utf-8")).get("relevancyId")) == str(rel):
                        target = p
                        break
                except Exception:
                    pass
    target = target or os.path.join(base, str(rel))
    os.makedirs(target, exist_ok=True)
    with open(os.path.join(target, "flag.txt"), "w", encoding="utf-8") as f:
        f.write(flag + "\n")
    with open(os.path.join(target, "submit.log"), "a", encoding="utf-8") as f:
        f.write(f"{time.strftime('%F %T')}\trel={rel}\t{flag}\n")


def cmd_status(args) -> int:
    tok = need_token()
    ev = resolve_events(args)
    tasks = fetch_tasks(ev, tok, force=getattr(args, "refresh", False))
    solved = sum(1 for t in tasks if t.get("isCorrect") == "0")
    for t in tasks:
        st = "已解" if t.get("isCorrect") == "0" else "TODO"
        print(f"{_seq(t):03d} {str(t.get('classifyName') or ''):<9} {st:<5} {_name(t)}")
    print(f"\n进度：{solved}/{len(tasks)}")
    return 0


def cmd_get(args) -> int:
    tok = need_token()
    _, resp = request("GET", args.path, token=tok)
    print(resp[:4000] if isinstance(resp, str) else json.dumps(resp, ensure_ascii=False, indent=2)[:4000])
    return 0


def cmd_post(args) -> int:
    tok = need_token()
    body = json.loads(args.body) if args.body else None
    _, resp = request("POST", args.path, body, token=tok)
    print(resp[:4000] if isinstance(resp, str) else json.dumps(resp, ensure_ascii=False, indent=2)[:4000])
    return 0


def cmd_discover(args) -> int:
    global BASE, SITE
    override = getattr(args, "base", None)
    if override:
        BASE = override.rstrip("/")
        SITE = BASE
    tok, user = load_token()
    print(f"BASE = {BASE}")
    print(f"session = {'已加载（' + str(user) + '）' if tok else '无 session，匿名探测'}\n")
    checks = [
        ("GET", EP["captcha"]),
        ("GET", EP["groups"]),
        ("GET", EP["info"]),
        ("POST", EP["login"]),
        ("GET", EP["list"].format(eventsId=load_conf().get("eventsId") or "1")),
    ]
    for m, p in checks:
        st, resp = request(m, p, body={} if m == "POST" else None, token=tok)
        text = resp if isinstance(resp, str) else json.dumps(resp, ensure_ascii=False)
        print(f"{m} {p}\n  HTTP {st}  {text[:180]!r}")
    print("\n判读：HTML 含 challenge-hover = 题单页正常；JSON msg=登录成功 = 登录端点正常。")
    return 0


def build_parser():
    ap = argparse.ArgumentParser(description="CTF 平台 CLI")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("login"); p.add_argument("--user"); p.add_argument("--password")
    p.set_defaults(fn=cmd_login)
    sub.add_parser("whoami").set_defaults(fn=cmd_whoami)

    p = sub.add_parser("events"); p.add_argument("--competition")
    p.set_defaults(fn=cmd_events)

    p = sub.add_parser("tasks"); p.add_argument("--events"); p.add_argument("--refresh", action="store_true")
    p.set_defaults(fn=cmd_tasks)
    p = sub.add_parser("status"); p.add_argument("--events"); p.add_argument("--refresh", action="store_true")
    p.set_defaults(fn=cmd_status)

    p = sub.add_parser("detail"); p.add_argument("relevancy"); p.add_argument("--events")
    p.set_defaults(fn=cmd_detail)

    p = sub.add_parser("pods"); p.add_argument("--name"); p.add_argument("--events")
    p.set_defaults(fn=cmd_pods)

    p = sub.add_parser("pull"); p.add_argument("--events"); p.add_argument("--only")
    p.add_argument("--all", action="store_true", help="连已解题也拉（默认跳过已解）")
    p.set_defaults(fn=cmd_pull)

    p = sub.add_parser("submit")
    p.add_argument("relevancy"); p.add_argument("flag"); p.add_argument("--events")
    p.set_defaults(fn=cmd_submit)

    p = sub.add_parser("get"); p.add_argument("path"); p.set_defaults(fn=cmd_get)
    p = sub.add_parser("post"); p.add_argument("path"); p.add_argument("body", nargs="?")
    p.set_defaults(fn=cmd_post)
    p = sub.add_parser("discover")
    p.add_argument("--base", default=None, help="临时覆盖 BASE（不写配置）")
    p.set_defaults(fn=cmd_discover)
    return ap


def main() -> int:
    args = build_parser().parse_args()
    try:
        return args.fn(args)
    except SystemExit:
        raise
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())