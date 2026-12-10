#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""本地网页控制台 v2 —— CyberStrikeAI 风格的 SPA 控制台（stdlib only）

    python -X utf8 tools/webui.py --port 8899
    http://127.0.0.1:8899/#/dashboard

设计语言参考本机 CyberStrikeAI 的 Semi Design 配色：侧栏 224px、顶栏 60px、
圆角 12、强调色 #3266e3、浅色为底 + 可选深色。路由用 hash：
    #/dashboard  #/roles  #/runs  #/evidence  #/console  #/settings

执行仍走 tools/runner.py，证据仍写 .board.db —— 网页只是把命令行搬到浏览器。
"""
import argparse
import json
import os
import re
import sqlite3
import subprocess
import sys
import threading
import time
import webbrowser
from collections import deque
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs, unquote, quote

import ctfdata as CTF
import usage as USG
import experts as EXP
import pipeline as PIPE
import ctf_ui

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PY = sys.executable
DB = os.path.join(ROOT, ".board.db")
CFG = os.path.join(ROOT, "opencode.json")
GLOBAL_CFG = os.path.join(os.path.expanduser("~"), ".config", "opencode", "opencode.json")


def cfg_path():
    """CTF 现场的 opencode.json 优先，没有就退回控制台工程自己的。"""
    try:
        root = CTF.find_root()
    except Exception:
        root = None
    cand = os.path.join(root, "opencode.json") if root else ""
    return cand if cand and os.path.exists(cand) else CFG
SYS = {"port": 0, "host": "127.0.0.1",
       "python": sys.version.split()[0],
       "started": time.strftime("%Y-%m-%d %H:%M:%S")}

ACTIONS = {
    "smoke": {
        "title": "联通自检",
        "sub": "1 次模型调用，几十秒",
        "group": "自检",
        "argv": ["tools/runner.py", "--plan", "plans/plan-web-smoke.json"],
    },
    "cluster": {
        "title": "并发分析",
        "sub": "log-cluster × log-attribute 同时起",
        "group": "主流程",
        "argv": ["tools/runner.py", "--plan", "plans/plan-r20261127a.json"],
    },
    "coord": {
        "title": "主控汇总",
        "sub": "读两份产物写最终报告",
        "group": "主流程",
        "argv": ["tools/runner.py", "--plan", "plans/plan-r20261127a-coord.json"],
    },
    "cluster_new": {
        "title": "并发分析（新 run_id）",
        "sub": "自动换 run_id，不压旧证据",
        "group": "主流程",
        "argv": ["tools/runner.py", "--plan", "", "@fresh:plans/plan-r20261127a.json:web-a"],
    },
    "coord_new": {
        "title": "主控汇总（新 run_id）",
        "sub": "读最新产物再汇总",
        "group": "主流程",
        "argv": ["tools/runner.py", "--plan", "", "@fresh:plans/plan-r20261127a-coord.json:web-c"],
    },
    "verify": {
        "title": "初验",
        "sub": "独立验收员判 7 条标准",
        "group": "验收闭环",
        "argv": ["tools/runner.py", "--plan", "plans/plan-r20261127d-verify.json"],
    },
    "revise": {
        "title": "修订",
        "sub": "按验收意见逐条改并留痕",
        "group": "验收闭环",
        "argv": ["tools/runner.py", "--plan", "plans/plan-r20261127e-revise.json"],
    },
    "verify2": {
        "title": "复验",
        "sub": "确认 finding 全部关闭",
        "group": "验收闭环",
        "argv": ["tools/runner.py", "--plan", "plans/plan-r20261127f-verify2.json"],
    },
    "evidence": {
        "title": "证据回查 38 条",
        "sub": "逐行对照原始日志",
        "group": "只读校验",
        "argv": ["tools/verify_evidence.py"],
    },
    "selfcheck": {
        "title": "工程自检 21 项",
        "sub": "结构 / 权限 / 闭环",
        "group": "只读校验",
        "argv": ["tools/selfcheck.py"],
    },
    "overlaps": {
        "title": "重算并发重叠",
        "sub": "由起止时间实算",
        "group": "只读校验",
        "argv": ["tools/board.py", "overlaps", "r20261127a"],
    },
    "board": {
        "title": "导出任务板",
        "sub": "taskboard.jsonl + csv",
        "group": "只读校验",
        "argv": ["tools/export_taskboard.py"],
    },
}

AGENT_ROWS = [
    ("log-coordinator", "主控", "检查输入 → 并发派单 → 一致性校验 → 汇总报告",
     "outputs/final/report.md", "edit 仅 outputs/final、outputs/coordinator"),
    ("log-cluster", "分析员", "按 host / 状态码 / 路径 / 时间窗聚类，出异常清单",
     "outputs/cluster/anomalies.json", "edit 仅 outputs/cluster"),
    ("log-attribute", "分析员", "按会话切分与阶段识别，把异常串成访问链",
     "outputs/attribute/attribution.json", "edit 仅 outputs/attribute"),
    ("log-verifier", "独立验收", "不参与生产，自抽证据回查，出验收报告与修订清单",
     "outputs/verifier/acceptance_report.json", "被验收目录只读，不修只记录"),
]

PREVIEW_OK = ("outputs/", "logs/", "docs/", "inputs/meta/")
PREVIEW_FILES = ("README.md", "AGENTS.md")

LOCK = threading.Lock()
JOB = {"id": None, "proc": None, "started": None, "exit": None, "argv": None, "lines": deque(maxlen=8000)}


def now_str():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def rel(p):
    return p.replace("\\", "/")


# ------------------------------------------------------------------ 任务板
def read_runs():
    if not os.path.exists(DB):
        return []
    try:
        conn = sqlite3.connect(DB, timeout=3)
        conn.row_factory = sqlite3.Row
        rows = [dict(r) for r in conn.execute(
            "SELECT run_id, task_id, role, status, started_at, finished_at,"
            " output_path, log_path, model, exit_code, note FROM runs"
            " ORDER BY started_at DESC, task_id")]
        conn.close()
        return rows
    except sqlite3.Error:
        return []


def read_artifacts():
    if not os.path.exists(DB):
        return []
    try:
        conn = sqlite3.connect(DB, timeout=3)
        conn.row_factory = sqlite3.Row
        rows = [dict(r) for r in conn.execute("SELECT * FROM artifacts ORDER BY rowid DESC LIMIT 30")]
        conn.close()
        for r in rows:
            r.pop("sha256", None)
        return rows
    except sqlite3.Error:
        return []


def parse_ts(s):
    if not s:
        return None
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        return None


def compute_overlaps(runs):
    out = []
    by_run = {}
    for r in runs:
        by_run.setdefault(r["run_id"], []).append(r)
    for run_id, items in by_run.items():
        done = [r for r in items if parse_ts(r["started_at"]) and parse_ts(r["finished_at"])]
        for i in range(len(done)):
            for j in range(i + 1, len(done)):
                a, b = done[i], done[j]
                sa, ea = parse_ts(a["started_at"]), parse_ts(a["finished_at"])
                sb, eb = parse_ts(b["started_at"]), parse_ts(b["finished_at"])
                start, end = max(sa, sb), min(ea, eb)
                if end > start:
                    out.append({
                        "run_id": run_id, "a": a["task_id"], "b": b["task_id"],
                        "role_a": a["role"], "role_b": b["role"],
                        "start": start.strftime("%H:%M:%S"), "end": end.strftime("%H:%M:%S"),
                        "sec": round((end - start).total_seconds(), 1),
                        "log_a": rel(a["log_path"] or ""), "log_b": rel(b["log_path"] or ""),
                    })
    out.sort(key=lambda x: -x["sec"])
    return out


def read_agents():
    rows = []
    for role, cn, duty, out, perm in AGENT_ROWS:
        p = os.path.join(ROOT, ".opencode", "agents", role + ".md")
        op = os.path.join(ROOT, out)
        rows.append({
            "role": role, "cn": cn, "duty": duty, "output": out, "perm": perm,
            "agent_md": os.path.exists(p),
            "output_exists": os.path.exists(op),
            "output_size": os.path.getsize(op) if os.path.exists(op) else 0,
            "output_mtime": datetime.fromtimestamp(os.path.getmtime(op)).strftime("%m-%d %H:%M") if os.path.exists(op) else "",
        })
    return rows


def strip_jsonc(text):
    out = []
    i, n = 0, len(text)
    in_str = False
    while i < n:
        ch = text[i]
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            while i < n and text[i] not in "\r\n":
                i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            i += 2
            while i + 1 < n and not (text[i] == "*" and text[i + 1] == "/"):
                i += 1
            i += 2
            continue
        out.append(ch)
        i += 1
    return re.sub(r",(\s*[}\]])", r"\1", "".join(out))


def load_cfg():
    with open(CFG, encoding="utf-8") as fh:
        return json.loads(strip_jsonc(fh.read()))


def current_model():
    try:
        return load_cfg().get("model", "?")
    except Exception:
        return "?"


def key_state():
    try:
        cfg = load_cfg()
        for name, pv in (cfg.get("provider") or {}).items():
            k = ((pv.get("options") or {}).get("apiKey") or "")
            if k and "REPLACE-WITH-YOUR-OWN-KEY" not in k:
                return {"configured": True, "provider": name, "prefix": k[:8] + "…"}
        return {"configured": False, "provider": None, "prefix": ""}
    except Exception as exc:
        return {"configured": False, "error": str(exc)}


# ------------------------------------------------------------------ 执行
def fresh_plan(src_rel, prefix):
    src = os.path.join(ROOT, src_rel)
    with open(src, encoding="utf-8") as fh:
        plan = json.load(fh)
    plan["run_id"] = "%s%s" % (prefix, datetime.now().strftime("%Y%m%d%H%M%S"))
    out_rel = "plans/plan-auto-%s.json" % plan["run_id"]
    with open(os.path.join(ROOT, out_rel), "w", encoding="utf-8") as fh:
        json.dump(plan, fh, ensure_ascii=False, indent=2)
    return out_rel, plan["run_id"]


def parse_multipart(raw, ctype):
    """极简 multipart/form-data 解析（3.13 已移除 cgi，只能自己切）。"""
    m = re.search(r'boundary=(?:"([^"]+)"|([^;]+))', ctype or "")
    if not m:
        return []
    b = ("--" + (m.group(1) or m.group(2)).strip()).encode()
    out = []
    for chunk in raw.split(b):
        chunk = chunk.lstrip(b"\r\n")
        if not chunk or chunk.startswith(b"--") or b"\r\n\r\n" not in chunk:
            continue
        head, data = chunk.split(b"\r\n\r\n", 1)
        data = data.rstrip(b"\r\n")
        if data.endswith(b"--"):
            data = data[:-2]
        h = head.decode("utf-8", "replace")
        fn = re.search(r'filename="([^"]*)"', h)
        nm = re.search(r'name="([^"]*)"', h)
        out.append((nm.group(1) if nm else "", data,
                    fn.group(1) if fn and fn.group(1) else None))
    return out


ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


def clean_out(text):
    lines = [ANSI_RE.sub("", l).rstrip() for l in (text or "").splitlines()]
    keep = [l for l in lines if l and not l.startswith("> ") and not l.startswith("—— 退出码")]
    return "\n".join(keep).strip()


def start_chat(payload):
    root = CTF.find_root()
    session = (payload.get("session") or "").strip()
    text = (payload.get("text") or "").strip()
    files = payload.get("files") or []
    if not root:
        return False, "没找到 CTF 现场"
    if not session:
        return False, "缺少 session"
    if not text and not files:
        return False, "内容为空"
    with LOCK:
        if JOB["proc"] is not None and JOB["proc"].poll() is None:
            return False, "已有任务在跑：%s" % JOB["id"]
    cmd, cwd, env = CTF.ask_argv(root, session, text, files,
                                 payload.get("agent") or "ctf-commander",
                                 payload.get("model") or "")
    try:
        CTF.chat_append(session, "user", text, files)
    except Exception:
        pass
    with LOCK:
        JOB.update({"id": "chat", "started": now_str(), "exit": None,
                    "argv": " ".join(cmd[:5]) + " …", "session": session})
        JOB["lines"].clear()
        try:
            proc = subprocess.Popen(cmd, cwd=cwd, stdout=subprocess.PIPE,
                                    stderr=subprocess.STDOUT, text=True,
                                    encoding="utf-8", errors="replace",
                                    env=env, bufsize=1)
        except Exception as exc:
            JOB["exit"] = -1
            JOB["lines"].append("启动失败：%s" % exc)
            return False, str(exc)
        JOB["proc"] = proc
    threading.Thread(target=pump, args=(proc,), daemon=True).start()
    return True, "已发送"


def pump(proc):
    for raw in proc.stdout:
        with LOCK:
            JOB["lines"].append(raw.rstrip("\n"))
    proc.wait()
    with LOCK:
        JOB["exit"] = proc.returncode
        JOB["lines"].append("—— 退出码 %s ——" % proc.returncode)
        sess = JOB.get("session")
        body = "\n".join(list(JOB["lines"])[:-1])
    if sess:
        try:
            CTF.chat_append(sess, "assistant", clean_out(body))
        except Exception:
            pass


def start_action(action_id):
    if action_id not in ACTIONS:
        return False, "未知动作：" + action_id
    with LOCK:
        if JOB["proc"] is not None and JOB["proc"].poll() is None:
            return False, "已有任务在跑：%s" % JOB["id"]
        spec = ACTIONS[action_id]
        argv = list(spec["argv"])
        note = ""
        for i, a in enumerate(argv):
            if a.startswith("@fresh:"):
                _, src_rel, prefix = a.split(":", 2)
                try:
                    new_rel, rid = fresh_plan(src_rel, prefix)
                except Exception as exc:
                    return False, "生成新 plan 失败：%s" % exc
                argv[i] = new_rel
                note = "（run_id=%s）" % rid
        argv = [x for x in argv if x != ""]
        model = current_model()
        if argv and argv[0] == "tools/runner.py" and model and model != "?" and "--model" not in argv:
            argv += ["--model", model]
        cmd = [PY, "-X", "utf8"] + argv
        env = dict(os.environ, PYTHONIOENCODING="utf-8", PYTHONUTF8="1", AGENT_MODEL=model)
        JOB.update({"id": action_id, "started": now_str(), "exit": None, "argv": " ".join(argv)})
        JOB["lines"].clear()
        try:
            proc = subprocess.Popen(cmd, cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                    text=True, encoding="utf-8", errors="replace", env=env, bufsize=1)
        except Exception as exc:
            JOB["exit"] = -1
            JOB["lines"].append("启动失败：%s" % exc)
            return False, str(exc)
        JOB["proc"] = proc
    threading.Thread(target=pump, args=(proc,), daemon=True).start()
    return True, "已启动 %s %s" % (spec["title"], note)


def stop_action():
    with LOCK:
        proc = JOB.get("proc")
        if proc is None or proc.poll() is not None:
            return False, "没有在跑的任务"
        pid = proc.pid
    try:
        if os.name == "nt":
            subprocess.run(["taskkill", "/PID", str(pid), "/T", "/F"], capture_output=True, text=True)
        else:
            proc.terminate()
    except Exception as exc:
        return False, str(exc)
    return True, "已终止 PID %s" % pid


ALIYUN_DEFAULT = "https://ws-ik6cuejxqi77stos.cn-beijing.maas.aliyuncs.com/compatible-mode/v1"
ALIYUN_BLOCK = """  "provider": {
    "aliyun": {
      "npm": "@ai-sdk/openai-compatible",
      "name": "Aliyun Bailian",
      "options": {
        "baseURL": "%s",
        "apiKey": "%s"
      },
      "models": {
        "deepseek-v4.1-flash-1017": { "name": "DeepSeek V4.1 Flash 1017" }
      }
    },
"""


def add_provider(name, base, key, models):
    """在 opencode.json 的 provider 段里追加一个 openai-compatible 调用方。"""
    CFG = cfg_path()
    try:
        text = open(CFG, encoding="utf-8").read()
    except Exception as exc:
        return False, "读 opencode.json 失败：%s" % exc
    if re.search(r'"%s"\s*:' % re.escape(name), text):
        return False, "已经有同名 provider：%s" % name
    body = ",\n".join('        "%s": {"name": "%s"}' % (m, m) for m in models)
    block = ('"%s": {\n'
             '      "npm": "@ai-sdk/openai-compatible",\n'
             '      "name": "%s",\n'
             '      "options": {\n'
             '        "baseURL": "%s",\n'
             '        "apiKey": "%s"\n'
             '      },\n'
             '      "models": {\n%s\n      }\n'
             '    },\n    ') % (name, name, base, key, body)
    new = text.replace('"provider": {', '"provider": {\n    ' + block, 1)
    try:
        json.loads(strip_jsonc(new))
    except Exception as exc:
        return False, "写入后 JSON 解析失败，已放弃：%s" % exc
    open(CFG + ".bak", "w", encoding="utf-8").write(text)
    open(CFG, "w", encoding="utf-8").write(new)
    return True, "已写入 %s（%d 个模型），原文件备份为 opencode.json.bak" % (name, len(models))


def set_key_for(provider, value):
    """只改指定 provider 的 apiKey。"""
    CFG = cfg_path()
    value = (value or "").strip()
    if len(value) < 12 or " " in value:
        return False, "Key 格式不对"
    try:
        text = open(CFG, encoding="utf-8").read()
    except Exception as exc:
        return False, "读失败：%s" % exc
    pat = re.compile(r'("%s"\s*:\s*\{.*?"apiKey"\s*:\s*")[^"]*(")' % re.escape(provider), re.S)
    if not pat.search(text):
        return False, "这个 provider 里没有 apiKey 字段：%s" % provider
    new = pat.sub(lambda m: m.group(1) + value + m.group(2), text, count=1)
    try:
        json.loads(strip_jsonc(new))
    except Exception as exc:
        return False, "写入后解析失败：%s" % exc
    open(CFG + ".bak", "w", encoding="utf-8").write(text)
    open(CFG, "w", encoding="utf-8").write(new)
    return True, "已更新 %s 的 Key" % provider


def set_key(value):
    CFG = cfg_path()
    value = (value or "").strip()
    if len(value) < 16 or " " in value:
        return False, "Key 格式不对"
    try:
        with open(CFG, encoding="utf-8") as fh:
            text = fh.read()
    except Exception as exc:
        return False, "读 opencode.json 失败：%s" % exc
    with open(CFG + ".bak", "w", encoding="utf-8") as fh:
        fh.write(text)

    if value.startswith("sk-ws-"):
        base = ALIYUN_DEFAULT
        try:
            g = json.loads(strip_jsonc(open(GLOBAL_CFG, encoding="utf-8").read()))
            base = (((g.get("provider") or {}).get("aliyun") or {}).get("options") or {}).get("baseURL") or base
        except Exception:
            pass
        if '"aliyun"' not in text:
            text = text.replace('"provider": {', ALIYUN_BLOCK % (base, value), 1)
        else:
            text = re.sub(r'("aliyun"\s*:\s*\{.*?"apiKey"\s*:\s*")[^"]*(")',
                          lambda m: m.group(1) + value + m.group(2), text, count=1, flags=re.S)
        text = re.sub(r'("model"\s*:\s*")[^"]*(")',
                      lambda m: m.group(1) + "aliyun/deepseek-v4.1-flash-1017" + m.group(2), text, count=1)
        mode = "aliyun/deepseek-v4.1-flash-1017"
    else:
        text = re.sub(r'("apiKey"\s*:\s*")[^"]*(")', lambda m: m.group(1) + value + m.group(2), text, count=1)
        text = re.sub(r'("model"\s*:\s*")[^"]*(")',
                      lambda m: m.group(1) + "deepseek/deepseek-chat" + m.group(2), text, count=1)
        mode = "deepseek/deepseek-chat"
    try:
        json.loads(strip_jsonc(text))
    except Exception as exc:
        return False, "改完不是合法 JSON，已放弃写入：%s" % exc
    with open(CFG, "w", encoding="utf-8") as fh:
        fh.write(text)
    return True, "已写入（原文件备份 opencode.json.bak），当前模型 %s" % mode


def clear_key():
    CFG = cfg_path()
    try:
        with open(CFG, encoding="utf-8") as fh:
            text = fh.read()
    except Exception as exc:
        return False, str(exc)
    text = re.sub(r'("apiKey"\s*:\s*")[^"]*(")',
                  lambda m: m.group(1) + "sk-REDACTED" + m.group(2), text, count=1)
    with open(CFG, "w", encoding="utf-8") as fh:
        fh.write(text)
    return True, "已把 apiKey 收回占位符（可安全外发）"


def local_key():
    try:
        g = json.loads(strip_jsonc(open(GLOBAL_CFG, encoding="utf-8").read()))
    except Exception as exc:
        return None, "读不到 %s：%s" % (GLOBAL_CFG, exc)
    provs = g.get("provider") or {}
    for name in ("aliyun", "deepseek"):
        k = ((provs.get(name) or {}).get("options") or {}).get("apiKey")
        if k and len(k) > 16:
            return k, name
    for name, pv in provs.items():
        k = (pv.get("options") or {}).get("apiKey")
        if k and len(k) > 16:
            return k, name
    return None, "本机全局配置里没有可用的 Key"


# ------------------------------------------------------------------ HTTP
class Handler(BaseHTTPRequestHandler):
    server_version = "AgentConsole/2.0"

    def log_message(self, fmt, *args):
        pass

    def _send(self, code, body, ctype="application/json; charset=utf-8"):
        if isinstance(body, (dict, list)):
            body = json.dumps(body, ensure_ascii=False)
        data = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        u = urlparse(self.path)
        q = parse_qs(u.query)
        if u.path in ("/", "/index.html"):
            html = PAGE.replace("__ROOT__", rel(ROOT)).replace("__CTFUI__", ctf_ui.BLOCK)
            return self._send(200, html, "text/html; charset=utf-8")
        if u.path == "/api/pipe/live":
            key = (q.get("key") or [""])[0]
            try:
                meta, text = PIPE.live_text(key)
                return self._send(200, {"ok": True, "meta": meta, "text": text,
                                        "items": PIPE.live_state()})
            except Exception as e:
                return self._send(500, {"ok": False, "msg": "读过程失败：%s" % e})
        if u.path == "/api/pipe/state":
            return self._send(200, PIPE.state(CTF.find_root()))
        if u.path == "/api/state":
            runs = read_runs()
            with LOCK:
                running = JOB["proc"] is not None and JOB["proc"].poll() is None
                job = {"id": JOB["id"], "started": JOB["started"], "exit": JOB["exit"],
                       "running": running, "argv": JOB["argv"]}
            return self._send(200, {
                "root": rel(ROOT), "now": now_str(), "model": (PIPE.default_model(CTF.find_root()) if CTF.find_root() else current_model()),
                "key": key_state(), "agents": read_agents(),
                "runs": runs, "overlaps": compute_overlaps(runs),
                "artifacts": read_artifacts(),
                "actions": [dict(id=k, title=v["title"], sub=v["sub"], group=v["group"])
                            for k, v in ACTIONS.items()],
                "job": job, "sys": dict(SYS),
            })
        if u.path == "/api/usage":
            qq = parse_qs(u.query)
            force = (qq.get("force") or [""])[0] in ("1", "true")
            scope = (qq.get("scope") or ["console"])[0]
            if scope not in ("console", "all"):
                scope = "console"
            try:
                return self._send(200, USG.snapshot(force, scope))
            except Exception as exc:
                return self._send(500, {"ok": False, "msg": "读用量失败：%s" % exc})
        if u.path == "/api/models":
            root = CTF.find_root()
            provs = PIPE.providers(root) if root else {}
            configured = False
            try:
                raw = open(os.path.join(root, "opencode.json"), encoding="utf-8").read()
                for mm in re.finditer(r'"apiKey"\s*:\s*"([^"]*)"', raw):
                    v = mm.group(1)
                    if v and "REPLACE" not in v and "YOUR" not in v:
                        configured = True
                        break
            except Exception:
                pass
            return self._send(200, {"ok": True, "providers": provs,
                                    "current": PIPE.default_model(root) if root else "",
                                    "configured": configured})
        if u.path == "/api/experts":
            try:
                return self._send(200, EXP.snapshot(CTF.find_root()))
            except Exception as exc:
                import traceback
                traceback.print_exc()
                return self._send(500, {"ok": False, "msg": "读专家失败：%s" % exc})
        if u.path == "/api/swarm/state":
            root = CTF.find_root()
            app = CTF.app_dir(root) if root else ""
            db = os.path.join(app, ".cf_blackboard.db") if app else ""
            rel_filter = (q.get("rel") or [""])[0][:500]
            data = {"ok": True, "db_exists": bool(db and os.path.isfile(db)),
                    "db_path": rel(db) if db else "", "tasks": [], "messages": [], "agents": [],
                    "agent_counts": {"running": 0, "succeeded": 0, "failed": 0, "cancelled": 0, "stale": 0},
                    "counts": {"queued": 0, "running": 0, "done": 0, "dead": 0},
                    "message_count": 0}
            if db and os.path.isfile(db):
                try:
                    conn = sqlite3.connect("file:" + db.replace("\\", "/") + "?mode=ro", uri=True, timeout=2)
                    conn.row_factory = sqlite3.Row
                    try:
                        counts = conn.execute("SELECT status,COUNT(*) n FROM swarm_tasks GROUP BY status").fetchall()
                        data["counts"].update({str(x["status"]): int(x["n"]) for x in counts})
                        sql = "SELECT task_id,scope,status,attempts,max_attempts,owner,lease_until,available_at,last_error,updated FROM swarm_tasks"
                        args = []
                        if rel_filter:
                            sql += " WHERE scope=? OR task_id=?"
                            args = [rel_filter, rel_filter]
                        sql += " ORDER BY updated DESC LIMIT 100"
                        data["tasks"] = [dict(x) for x in conn.execute(sql, args).fetchall()]
                        if rel_filter:
                            rows = conn.execute("SELECT id,rel,sender,recipient,kind,substr(body,1,1800) body,created FROM swarm_messages WHERE rel=? ORDER BY id DESC LIMIT 100", (rel_filter,)).fetchall()
                        else:
                            rows = conn.execute("SELECT id,rel,sender,recipient,kind,substr(body,1,1800) body,created FROM swarm_messages ORDER BY id DESC LIMIT 100").fetchall()
                        data["messages"] = [dict(x) for x in rows]
                        data["message_count"] = int(conn.execute("SELECT COUNT(*) FROM swarm_messages").fetchone()[0])
                        try:
                            agent_sql = ("SELECT agent_id,task_id,role,model,status,started_at,"
                                         "heartbeat_at,finished_at,last_error FROM swarm_agents")
                            agent_args = []
                            if rel_filter:
                                agent_sql += " WHERE task_id=?"
                                agent_args = [rel_filter]
                            agent_sql += " ORDER BY started_at DESC LIMIT 100"
                            agent_rows = [dict(x) for x in conn.execute(agent_sql, agent_args).fetchall()]
                            now = time.time()
                            for agent_row in agent_rows:
                                if agent_row["status"] == "running" and now - float(agent_row["heartbeat_at"]) > 30:
                                    agent_row["status"] = "stale"
                                status = agent_row["status"]
                                data["agent_counts"][status] = data["agent_counts"].get(status, 0) + 1
                            data["agents"] = agent_rows
                        except sqlite3.Error:
                            # Older blackboards may not have the lifecycle table yet.
                            data["agents"] = []
                    finally:
                        conn.close()
                except sqlite3.Error as exc:
                    data["db_error"] = str(exc)[:300]
            return self._send(200, data)
        if u.path == "/api/ctf/state":
            root = CTF.find_root()
            evs = CTF.events(root) if root else []
            event = (q.get("ev") or [evs[0]["key"] if evs else ""])[0]
            chs = CTF.challenges(root, event) if root else []
            bbs = CTF.bb_list(root) if root else {}
            return self._send(200, {
                "ok": bool(root), "root": root,
                "app": CTF.app_dir(root) if root else "",
                "oc": CTF.opencode_bin(), "ocver": CTF.oc_version(),
                "events": evs, "event": event,
                "challenges": [{k: v for k, v in c.items() if k not in ("dir",)} for c in chs],
                "chats": CTF.chats(),
             "psessions": CTF.list_ctf_sessions(60),
                "bbpath": bbs.get("path", ""),
                "bb": {k: len(bbs.get(k, [])) for k in ("facts", "attempts", "solved")},
                "model": (PIPE.default_model(root) if root else current_model()),
            })
        if u.path == "/api/ctf/chal":
            crel = (q.get("rel") or [""])[0]
            root = CTF.find_root()
            d = CTF.challenge(root, crel) if root else {}
            if not d:
                return self._send(404, {"ok": False, "msg": "找不到题目：" + crel})
            for f in d["files"]:
                f["sha"] = ""
                if f["size"] <= 30 * 1024 * 1024:
                    try:
                        f["sha"] = CTF.sha256(CTF.safe_join(root, f["path"]))
                    except Exception:
                        pass
            d["ok"] = True
            d.pop("dir", None)
            return self._send(200, d)
        if u.path == "/api/ctf/file":
            frel = (q.get("path") or [""])[0]
            raw_file = (q.get("raw") or ["0"])[0] == "1"
            root = CTF.find_root()
            try:
                path = CTF.safe_join(root, frel)
            except ValueError as exc:
                return self._send(403, {"ok": False, "msg": str(exc)})
            if not os.path.isfile(path):
                return self._send(404, {"ok": False, "msg": "文件不存在"})
            if raw_file:
                data = open(path, "rb").read()
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Disposition",
                                 "attachment; filename*=UTF-8''" + quote(os.path.basename(path)))
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                return
            try:
                text = open(path, encoding="utf-8", errors="replace").read(300000)
            except OSError as exc:
                return self._send(500, {"ok": False, "msg": str(exc)})
            return self._send(200, text, "text/plain; charset=utf-8")
        if u.path == "/api/ctf/psess":
            return self._send(200, {"ok": True, "items": CTF.list_ctf_sessions(60)})
        if u.path == "/api/ctf/session":
            sid = (q.get("session") or [""])[0]
            if not sid:
                return self._send(400, {"ok": False, "error": "缺 session"})
            return self._send(200, CTF.session_transcript(sid))
        if u.path == "/api/oc/sessions":
            return self._send(200, {"ok": True, "items": CTF.list_oc_sessions()})
        if u.path == "/api/ctf/chat":
            sess = (q.get("session") or [""])[0]
            return self._send(200, {"ok": True, "messages": CTF.chat_messages(sess)})
        if u.path == "/api/ctf/bb":
            root = CTF.find_root()
            return self._send(200, CTF.bb_list(root))
        if u.path == "/api/output":
            since = int((q.get("since") or ["0"])[0])
            with LOCK:
                lines = list(JOB["lines"])
                running = JOB["proc"] is not None and JOB["proc"].poll() is None
            return self._send(200, {"lines": lines[since:], "next": len(lines),
                                    "running": running, "exit": JOB["exit"], "id": JOB["id"]})
        if u.path == "/api/preview":
            p = unquote((q.get("path") or [""])[0]).replace("\\", "/").lstrip("/")
            if ".." in p or not (p.startswith(PREVIEW_OK) or p in PREVIEW_FILES):
                return self._send(403, {"error": "路径不在允许范围内"})
            full = os.path.join(ROOT, p)
            if not os.path.isfile(full):
                return self._send(404, {"error": "文件不存在：" + p})
            with open(full, encoding="utf-8", errors="replace") as fh:
                text = fh.read(400 * 1024)
            return self._send(200, {"path": p, "size": os.path.getsize(full), "text": text})
        return self._send(404, {"error": "not found"})

    def do_POST(self):
        u = urlparse(self.path)
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n) if n else b""
        try:
            body = json.loads(raw or b"{}")
        except Exception:
            body = {}
        if u.path == "/api/provider":
            name = re.sub(r"[^A-Za-z0-9_.-]", "", (body.get("name") or ""))[:32]
            base = (body.get("baseURL") or "").strip()
            key = (body.get("apiKey") or "").strip()
            models = [m.strip() for m in (body.get("models") or "").replace("，", ",").split(",") if m.strip()]
            if not name or not base or not models:
                return self._send(400, {"ok": False, "msg": "名称 / baseURL / 模型 三项都要填"})
            if not re.match(r"^https?://", base):
                return self._send(400, {"ok": False, "msg": "baseURL 要以 http:// 或 https:// 开头"})
            ok, msg = add_provider(name, base, key, models)
            return self._send(200 if ok else 400, {"ok": ok, "msg": msg, "provider": name})
        if u.path == "/api/model":
            root = CTF.find_root()
            want = (body.get("model") or "").strip()
            if not want or "/" not in want:
                return self._send(400, {"ok": False, "msg": "模型名要写成 provider/model"})
            prov, mod = want.split("/", 1)
            provs = PIPE.providers(root) if root else {}
            warn = ""
            if provs and prov not in provs:
                warn = "opencode.json 里还没有这个 provider，先到「调用方」加一个，否则派单会回退到默认模型"
                provs = {}
            if provs and provs.get(prov) and mod not in provs[prov]:
                return self._send(400, {"ok": False, "msg": "该 provider 下没有模型：" + mod})
            conf = CTF.conf()
            conf["model"] = want
            CTF.save_conf(conf)
            return self._send(200, {"ok": True, "model": want, "warning": warn})
        if u.path == "/api/pipe/new":
            _n = str(body.get("name") or "").strip()
            _u = str(body.get("url") or "").strip()
            if not (_n or _u):
                return self._send(400, {"ok": False, "msg": "至少填题名或目标地址"})
            _r = PIPE.create(CTF.find_root(), _n or _u, body.get("hint", ""), _u)
            if _r.get("ok"):
                _r["auto"] = PIPE.ensure(CTF.find_root())
            return self._send(200, _r)
        if u.path == "/api/pipe/hint":
            _n = str(body.get("name") or body.get("id") or "")
            if not _n:
                return self._send(400, {"ok": False, "msg": "缺少题名"})
            return self._send(200, PIPE.set_hint(CTF.find_root(), _n,
                                                 body.get("hint", ""), body.get("url", "")))
        if u.path == "/api/pipe/verdict":
            body = json.loads(raw or b"{}")
            root = CTF.find_root()
            if not root:
                return self._send(400, {"ok": False, "error": "找不到现场"})
            return self._send(200, PIPE.verdict(root, body.get("name") or body.get("id"), body.get("verdict"), body.get("note") or ""))
        if u.path == "/api/pipe/delete":
            _n = str(body.get("name") or body.get("id") or "")
            if not _n:
                return self._send(400, {"ok": False, "msg": "缺少题名"})
            return self._send(200, PIPE.delete_row(CTF.find_root(), _n, purge=bool(body.get("purge")), keep_files=bool(body.get("keep_files"))))
        if u.path == "/api/pipe/delete_done":
            return self._send(200, PIPE.delete_done(CTF.find_root(), purge=bool(body.get("purge"))))
        if u.path == "/api/pipe/upload":
            root = CTF.find_root()
            parts = parse_multipart(raw, self.headers.get("Content-Type"))
            files = [(n or "file", d, f) for (n, d, f) in parts if f]
            if not files:
                return self._send(400, {"ok": False, "msg": "没收到文件"})
            name = ""
            hint = ""
            url = ""
            split = True
            for (fn2, d, f) in parts:
                if f:
                    continue
                try:
                    val = d.decode("utf-8")
                except Exception:
                    val = ""
                if fn2 == "hint":
                    hint = val
                elif fn2 == "url":
                    url = val
                if fn2 == "name":
                    name = val
                elif fn2 == "split":
                    split = val not in ("0", "false", "")
            if split and len(files) > 1 and not name:
                res = PIPE.upload_many(root, files, True)
            else:
                res = PIPE.upload(root, name, files)
            if res.get("ok"):
                res["auto"] = PIPE.ensure(root)
            return self._send(200 if res.get("ok") else 400, res)
        if u.path == "/api/pipe/start":
            return self._send(200, PIPE.start(CTF.find_root(), body.get("slots", 3)))
        if u.path == "/api/pipe/stop":
            return self._send(200, PIPE.stop())
        if u.path == "/api/pipe/scan":
            return self._send(200, PIPE.ensure(CTF.find_root(), body.get("slots")))
        if u.path == "/api/pipe/inbox":
            return self._send(200, {"ok": True, "inbox": PIPE.set_inbox(CTF.find_root(), body.get("path", ""))})
        if u.path == "/api/pipe/enqueue":
            r = PIPE.enqueue_path(CTF.find_root(), body.get("path", ""))
            if r.get("ok"):
                r["auto"] = PIPE.ensure(CTF.find_root())
            return self._send(200 if r.get("ok") else 400, r)
        if u.path == "/api/pipe/mark":
            return self._send(200, PIPE.mark(body.get("id", 0), body.get("status", "submitted")))
        if u.path == "/api/run":
            ok, msg = start_action(body.get("action", ""))
            return self._send(200 if ok else 409, {"ok": ok, "msg": msg})
        if u.path == "/api/stop":
            ok, msg = stop_action()
            return self._send(200 if ok else 409, {"ok": ok, "msg": msg})
        if u.path == "/api/ctf/upload":
            root = CTF.find_root()
            parts = parse_multipart(raw, self.headers.get("Content-Type") or "")
            urel = ""
            for k, v, fn in parts:
                if fn is None and k == "rel":
                    urel = v.decode("utf-8", "replace")
            saved = []
            for k, v, fn in parts:
                if fn is None or not v:
                    continue
                r = CTF.save_upload(root, urel, fn, v)
                if r.get("ok"):
                    saved.append(r)
            if not saved:
                return self._send(400, {"ok": False, "msg": "没收到文件"})
            return self._send(200, {"ok": True, "saved": saved})
        if u.path == "/api/ctf/restore":
            root = CTF.find_root()
            name = (body.get("name") or "").strip() if isinstance(body, dict) else ""
            if not name:
                arch = CTF.archives(root) if root else []
                name = arch[0]["name"] if arch else ""
            if not root or not name:
                return self._send(400, {"ok": False, "msg": "没有可恢复的归档"})
            try:
                moved = CTF.restore_archive(root, name)
            except Exception as exc:
                return self._send(400, {"ok": False, "msg": "恢复失败：%s" % exc})
            return self._send(200, {"ok": True, "moved": moved, "name": name,
                                    "challenges": len(CTF.challenges(root, (CTF.events(root) or [{}])[0].get("key", "")))})
        if u.path == "/api/ctf/chal_del":
            root = CTF.find_root()
            try:
                out = CTF.delete_challenge(root, body.get("rel", ""), bool(body.get("purge")))
            except Exception as exc:
                return self._send(500, {"ok": False, "msg": "删除失败：%s" % exc})
            return self._send(200, out)
        if u.path == "/api/ctf/sess_del":
            root = CTF.find_root()
            try:
                out = CTF.delete_session(root, body.get("session", ""), bool(body.get("purge")))
            except Exception as exc:
                return self._send(500, {"ok": False, "msg": "删除会话失败：%s" % exc})
            return self._send(200, out)
        if u.path == "/api/experts/probe":
            root = CTF.find_root()
            if not root:
                return self._send(400, {"ok": False, "msg": "没找到 CTF 现场"})
            try:
                out = EXP.probe_model(root, body.get("model", ""),
                                      body.get("agent") or "ctf-misc")
            except Exception as exc:
                return self._send(500, {"ok": False, "msg": "测速失败：%s" % exc})
            return self._send(200, out)
        if u.path == "/api/experts/set":
            root = CTF.find_root()
            if not root:
                return self._send(400, {"ok": False, "msg": "没找到 CTF 现场"})
            try:
                out = EXP.set_agent(root, body.get("agent", ""),
                                    body.get("model"), body.get("skills"))
            except Exception as exc:
                return self._send(500, {"ok": False, "msg": "保存失败：%s" % exc})
            return self._send(200 if out.get("ok") else 400, out)
        if u.path == "/api/experts/catalog":
            root = CTF.find_root()
            if not root:
                return self._send(400, {"ok": False, "msg": "没找到 CTF 现场"})
            try:
                out = EXP.refresh_catalog(root, int(body.get("timeout") or 20))
            except Exception as exc:
                return self._send(500, {"ok": False, "msg": "拉模型目录失败：%s" % exc})
            mc = EXP.model_choices(root)
            return self._send(200, {"ok": True, "ts": out.get("ts", ""),
                                    "providers": out.get("providers") or {},
                                    "models": mc})
        if u.path == "/api/experts/relay_new":
            root = CTF.find_root()
            if not root:
                return self._send(400, {"ok": False, "msg": "没找到 CTF 现场"})
            try:
                out = EXP.add_relay_manual(root, body.get("name", ""),
                                           body.get("baseURL", ""), body.get("apiKey", ""),
                                           bool(body.get("live", True)))
            except Exception as exc:
                return self._send(500, {"ok": False, "msg": "添加失败：%s" % exc})
            return self._send(200 if out.get("ok") else 400, out)
        if u.path == "/api/experts/relay_add":
            root = CTF.find_root()
            if not root:
                return self._send(400, {"ok": False, "msg": "没找到 CTF 现场"})
            name = (body.get("name") or "").strip()
            if not name:
                return self._send(400, {"ok": False, "msg": "要指定中转站名字"})
            try:
                out = EXP.import_relay(root, name, bool(body.get("live", True)))
            except Exception as exc:
                return self._send(500, {"ok": False, "msg": "导入失败：%s" % exc})
            return self._send(200 if out.get("ok") else 400, out)
        if u.path == "/api/ctf/flag":
            root = CTF.find_root()
            return self._send(200, CTF.set_flag(
                root, body.get("rel", ""), body.get("flag", ""),
                body.get("status", "pending"), body.get("source", "console"),
                body.get("worker", "web")))
        if u.path == "/api/ctf/bb":
            root = CTF.find_root()
            return self._send(200, CTF.bb_add(root, body.get("kind", "fact"), body))
        if u.path == "/api/ctf/chat_new":
            return self._send(200, CTF.chat_new(body.get("agent") or "ctf-commander",
                                                body.get("title") or ""))
        if u.path == "/api/ctf/ask":
            ok, msg = start_chat(body)
            return self._send(200 if ok else 409, {"ok": ok, "msg": msg})
        if u.path == "/api/key":
            _pv = (body.get("provider") or "").strip()
            ok, msg = (set_key_for(_pv, body.get("key", "")) if _pv else set_key(body.get("key", "")))
            return self._send(200 if ok else 400, {"ok": ok, "msg": msg})
        if u.path == "/api/key_local":
            k, info = local_key()
            if not k:
                return self._send(400, {"ok": False, "msg": info})
            ok, msg = set_key(k)
            return self._send(200 if ok else 400, {"ok": ok, "msg": "%s（来源：%s）" % (msg, info)})
        if u.path == "/api/key_clear":
            ok, msg = clear_key()
            return self._send(200 if ok else 400, {"ok": ok, "msg": msg})
        return self._send(404, {"error": "not found"})


# ------------------------------------------------------------------ 页面
PAGE = r"""<!doctype html>
<html lang="zh-CN" data-theme="dark">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>CTF 控制台 · 附件投递自动解题</title>
<script>
(function(){try{var s=localStorage.getItem('ac-theme')||'dark';
document.documentElement.setAttribute('data-theme',s);
document.documentElement.style.colorScheme=s;}catch(e){}})();
</script>
<style>
:root{
--hdr:60px;--sider:224px;--r:12px;--gap:20px;
--accent:#3266e3;--accent-h:#2758cc;--accent-a:#2049ae;--accent-d:#b6c8f3;
--accent-soft:#edf2ff;--accent-soft-h:#e3ebff;
--bg0:#f5f7fb;--bg1:#ffffff;--bg2:#f9fafe;--nav:#ffffff;
--t0:#192438;--t1:#465269;--t2:#737f93;--t3:#a0a9b8;
--bd:#2437581a;--border:#2437581a;--fill0:#24375809;--fill1:#24375811;--fill2:#24375811;
--ok:#00b42a;--okbg:#e8ffea;--warn:#ff7d00;--warnbg:#fff7e8;--bad:#f53f3f;--badbg:#ffece8;
--shadow:0 2px 6px #12203a06;
--mono:ui-monospace,SFMono-Regular,"Cascadia Mono",Consolas,monospace;
}
html[data-theme=dark]{
--accent:#81a7ff;--accent-h:#a0bdff;--accent-a:#b9ceff;--accent-d:#34486e;
--accent-soft:#202d48;--accent-soft-h:#293954;
--bg0:#111620;--bg1:#1a212e;--bg2:#202837;--nav:#161c27;
--t0:#e8edf6;--t1:#bdc7d8;--t2:#929fb5;--t3:#66738b;
--bd:#a7b8d71f;--border:#a7b8d71f;--fill0:#a7b8d70b;--fill1:#a7b8d716;--fill2:#a7b8d716;
--ok:#5fd97a;--okbg:#14301c;--warn:#ffb357;--warnbg:#33240d;--bad:#ff7b72;--badbg:#3a1a1a;
--shadow:0 2px 8px #00000026;
}
*{box-sizing:border-box}
html,body{height:100%;margin:0}
body{background:var(--bg0);color:var(--t0);font-family:-apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif;font-size:13px;line-height:1.6;-webkit-font-smoothing:antialiased}
a{color:var(--accent);text-decoration:none}
.app{display:flex;height:100vh;overflow:hidden}

/* ---- 侧栏 224 ---- */
.sider{width:var(--sider);flex:0 0 var(--sider);background:var(--nav);border-right:1px solid var(--bd);display:flex;flex-direction:column;padding:0 12px 12px;overflow:hidden}
.brand{display:flex;align-items:center;gap:10px;padding:18px 12px 16px}
.brand .logo{width:30px;height:30px;border-radius:9px;background:var(--accent-soft);color:var(--accent);display:grid;place-items:center;flex:0 0 30px}
.brand .name{font-size:15px;font-weight:750;letter-spacing:-.2px;line-height:1.25}
.brand .name i{font-style:normal;font-weight:750;color:var(--accent)}
.brand .sub{font-size:11px;color:var(--t3);line-height:16px;margin-top:2px}
.nav{flex:1;min-height:0;overflow-y:auto;padding:0 0 8px}
.nav .grp{font-size:11px;font-weight:500;letter-spacing:.8px;color:var(--t2);padding:14px 12px 8px}
.nav .grp:first-child{padding-top:0}
.nav a{display:flex;align-items:center;gap:10px;height:36px;padding:0 12px;border-radius:7px;font-size:13px;font-weight:450;color:var(--t1);margin-bottom:3px;transition:background .15s,color .15s}
.nav a svg{width:16px;height:16px;flex:0 0 16px;color:var(--t3)}
.nav a:hover{background:var(--fill1);color:var(--t0)}
.nav a.on{background:var(--accent-soft);color:var(--accent);font-weight:600}
.nav a.on svg{color:var(--accent)}
.sider .foot{margin-top:6px;border-top:1px solid var(--bd);padding:12px 12px 0;font-size:11px;line-height:1.65;color:var(--t3)}

/* ---- 主区 ----
.main{flex:1;min-width:0;display:flex;flex-direction:column}
.header{height:var(--hdr);flex:0 0 var(--hdr);display:flex;align-items:center;gap:8px;padding:0 28px;background:var(--bg1);border-bottom:1px solid var(--bd)}
.header>div:first-child{display:flex;flex-direction:column;justify-content:center;min-width:0}
.header h1{margin:0;font-size:14px;font-weight:600;letter-spacing:-.2px;line-height:1.3}
.header .crumb{max-width:46vw;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;margin-top:1px;font-size:12px;color:var(--t2);max-width:62vw;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.header .spacer{flex:1}
.pill{display:inline-flex;align-items:center;gap:6px;height:28px;padding:0 10px;border-radius:8px;background:var(--fill0);font-size:12px;color:var(--t2);white-space:nowrap}
.pill b{font-weight:500;color:var(--t0)}
.dot{width:7px;height:7px;border-radius:50%;background:var(--t3);flex:0 0 7px}
.dot.on{background:var(--ok);box-shadow:0 0 0 3px #00b42a2e}
.iconbtn{width:30px;height:30px;display:grid;place-items:center;border-radius:8px;border:1px solid var(--bd);background:var(--bg1);color:var(--t2);cursor:pointer;transition:.15s}
.iconbtn:hover{border-color:var(--accent-d);color:var(--accent);background:var(--accent-soft)}
.content{flex:1;min-height:0;overflow:auto;padding:24px 28px 36px}

/* ---- 页头 ---- */
.pagehd{display:flex;align-items:flex-start;justify-content:space-between;gap:16px;flex-wrap:wrap;margin-bottom:20px}
.ptitle{margin:0;font-size:24px;font-weight:650;letter-spacing:-.5px;line-height:1.35}
.pdesc{margin-top:5px;font-size:13px;line-height:1.7;color:var(--t2);max-width:74ch}
.pextra{display:flex;align-items:center;gap:8px;flex-wrap:wrap}

/* ---- 卡片 ---- */
.card{background:var(--bg1);border:1px solid var(--bd);border-radius:var(--r);box-shadow:var(--shadow);margin-bottom:var(--gap);min-width:0}
.card .hd{display:flex;align-items:center;gap:10px;padding:18px 20px 0;flex-wrap:wrap}
.card .hd h2{margin:0;font-size:14px;font-weight:600}
.card .hd .spacer{flex:1}
.card .hd .note{font-size:12px;color:var(--t3)}
.card .bd{padding:14px 20px 20px}
.card .bd.flush{padding:0}

/* ---- 指标 ---- */
.stats{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:16px;margin-bottom:var(--gap)}
.stat{position:relative;background:var(--bg1);border:1px solid var(--bd);border-radius:var(--r);box-shadow:var(--shadow);padding:18px 20px;min-width:0}
.stat .k{font-size:12px;color:var(--t2)}
.stat .v{margin-top:2px;font-size:30px;font-weight:650;letter-spacing:-.5px;line-height:1.3}
.stat .v small{margin-left:3px;font-size:12px;font-weight:500;color:var(--t2)}
.stat .hint{margin-top:6px;font-size:11px;line-height:1.6;color:var(--t3)}
.stat .ico{position:absolute;top:18px;right:18px;display:inline-flex;padding:6px;border-radius:8px;background:var(--accent-soft);color:var(--accent)}

/* ---- 表格 ---- */
.tablewrap{overflow:auto;border-radius:10px}
table{width:100%;border-collapse:collapse}
th{font-size:12px;font-weight:500;color:var(--t2);text-align:left;padding:10px 12px;background:var(--fill0);border-bottom:1px solid var(--bd);white-space:nowrap}
td{font-size:13px;padding:11px 12px;border-bottom:1px solid var(--bd);vertical-align:middle}
tr:last-child td{border-bottom:0}
tbody tr:hover td{background:var(--fill0)}
td.mono,.mono{font-family:var(--mono);font-size:12px}
td.num{text-align:right;font-variant-numeric:tabular-nums}
td.ellip{max-width:300px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}

/* ---- 状态徽标 ---- */
.st{display:inline-flex;align-items:center;height:22px;padding:0 8px;border-radius:6px;font-size:11.5px;font-weight:500;background:var(--fill1);color:var(--t1);white-space:nowrap}
.st.done{background:var(--okbg);color:var(--ok)}
.st.failed,.st.timeout{background:var(--badbg);color:var(--bad)}
.st.timeout{background:var(--warnbg);color:var(--warn)}
.st.running{background:var(--accent-soft);color:var(--accent)}
.st.skipped,.st.dry{background:var(--fill1);color:var(--t2)}

/* ---- 按钮 ---- */
button{height:32px;padding:0 14px;border-radius:6px;border:1px solid var(--bd);background:var(--bg1);color:var(--t0);font-family:inherit;font-size:13px;font-weight:500;cursor:pointer;transition:.15s;white-space:nowrap}
button:hover:not(:disabled){border-color:var(--accent-d);color:var(--accent)}
button:disabled{opacity:.45;cursor:not-allowed}
button.primary{background:var(--accent);border-color:var(--accent);color:#fff}
button.primary:hover:not(:disabled){background:var(--accent-h);border-color:var(--accent-h);color:#fff}
button.ghost{background:transparent}
button.danger{background:var(--badbg);border-color:transparent;color:var(--bad)}
button.sm,button.mini{height:26px;padding:0 10px;font-size:12px;border-radius:6px;font-weight:450}

/* ---- 派单卡 ---- */
.agrid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:12px}
.act{text-align:left;height:auto;padding:13px 15px;border-radius:10px;background:var(--bg1);border:1px solid var(--bd);display:block}
.act .t{font-size:13px;font-weight:600;color:var(--t0)}
.act .s{margin-top:4px;font-size:11.5px;line-height:1.6;color:var(--t2);white-space:normal}
.act:hover:not(:disabled){border-color:var(--accent-d);background:var(--accent-soft)}
.act:hover:not(:disabled) .t{color:var(--accent)}

/* ---- 角色卡 ---- */
.roles{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:16px}
.role{height:100%;display:flex;flex-direction:column;background:var(--bg1);border:1px solid var(--bd);border-radius:var(--r);box-shadow:var(--shadow);padding:18px 20px}
.role .top{display:flex;align-items:center;gap:10px}
.role .av{width:32px;height:32px;border-radius:9px;background:var(--accent-soft);color:var(--accent);display:grid;place-items:center;font-weight:700;font-size:12px;flex:0 0 32px}
.role h3{margin:0;font-size:14px;font-weight:600}
.role .rid{margin-top:2px;font-family:var(--mono);font-size:11px;color:var(--t3)}
.role p{margin:12px 0 0;font-size:12.5px;line-height:1.7;color:var(--t2)}
.role .kv{margin-top:auto;padding-top:14px;display:grid;gap:6px}
.role .kv .k{font-size:11px;color:var(--t3);letter-spacing:.3px}
.role .kv .v{font-size:12.5px;color:var(--t1);word-break:break-all}

/* ---- 标签 ---- */
.tag{display:inline-flex;align-items:center;height:22px;padding:0 8px;border-radius:6px;background:var(--fill1);color:var(--t1);font-size:11.5px;font-weight:500}
.tag.ok{background:var(--okbg);color:var(--ok)}

/* ---- 终端 ---- */
pre.term{margin:0;padding:14px 16px;border-radius:10px;background:#0d1117;color:#c9d1d9;font-family:var(--mono);font-size:12px;line-height:1.65;overflow:auto;max-height:420px;min-height:180px;white-space:pre-wrap}
pre.term.idle{min-height:150px;max-height:220px}
html[data-theme=dark] pre.term{background:#0b0f16;border:1px solid var(--bd)}

/* ---- 证据页 ---- */
.split{display:grid;grid-template-columns:300px minmax(0,1fr);gap:16px;align-items:start}
.flist{max-height:calc(100vh - 300px);overflow:auto;padding:6px;display:grid;gap:2px}
.flist .f{display:flex;flex-direction:column;gap:2px;padding:8px 10px;border-radius:8px;cursor:pointer;font-size:12.5px;line-height:1.45}
.flist .f:hover{background:var(--fill1)}
.flist .f.on{background:var(--accent-soft);color:var(--accent)}
.flist .f b{font-weight:500;color:var(--t0)}
.flist .f span{font-family:var(--mono);font-size:11px;color:var(--t3)}
pre.doc{margin:0;padding:16px 18px;border-radius:10px;background:var(--bg2);border:1px solid var(--bd);font-family:var(--mono);font-size:12px;line-height:1.7;white-space:pre-wrap;overflow:auto;max-height:calc(100vh - 300px)}

/* ---- 条形图 ---- */
.bars{display:grid;gap:12px}
.bar{display:grid;grid-template-columns:210px minmax(0,1fr) 56px;align-items:center;gap:12px}
.bar .lab{font-size:12px;color:var(--t1);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.bar .track{height:8px;border-radius:999px;background:var(--fill1);overflow:hidden}
.bar .fill{display:block;height:100%;border-radius:999px;background:linear-gradient(90deg,var(--accent),#6f9bff);min-width:2px}
.bar .val{font-family:var(--mono);font-size:12px;color:var(--t2);text-align:right}

/* ---- 表单 ---- */
input[type=text],input[type=password],select,textarea{font-family:inherit;font-size:13px;color:var(--t0);background:var(--bg2);border:1px solid var(--bd);border-radius:6px;height:32px;padding:0 10px;outline:none;transition:.15s}
textarea{height:auto;padding:9px 11px;line-height:1.65}
input:focus,select:focus,textarea:focus{border-color:var(--accent);box-shadow:0 0 0 3px var(--accent-soft)}
label{font-size:12px;color:var(--t2)}
.row{display:flex;align-items:center;gap:10px;flex-wrap:wrap}
.empty{padding:32px 0;text-align:center;font-size:12.5px;color:var(--t3)}

/* ---- toast ---- */
.tw{overflow:auto;max-height:420px}
.tw table{width:100%;border-collapse:collapse}
.tw td,.tw th{white-space:nowrap}
.tw a{color:var(--accent)}\n.fnote{font-size:10.5px;color:var(--bad);margin-top:2px;max-width:420px;white-space:normal;line-height:1.4}
.toast{position:fixed;left:50%;bottom:28px;transform:translate(-50%,16px);padding:9px 16px;border-radius:8px;background:var(--t0);color:var(--bg1);font-size:12.5px;opacity:0;pointer-events:none;transition:.2s;z-index:99;box-shadow:0 8px 24px #12203a26}
.toast.on{opacity:1;transform:translate(-50%,0)}
@media(max-width:1180px){.stats{grid-template-columns:repeat(2,minmax(0,1fr))}.split{grid-template-columns:1fr}}

/* ===== refine：层级与行距 ===== */
.note{font-size:12px;line-height:1.65;color:var(--t2)}
.header h1{font-size:13px;font-weight:600;color:var(--t1);letter-spacing:0}
.header .crumb{margin-top:2px;font-size:11.5px;color:var(--t3)}
.header .pill{margin-left:2px}
.nav .grp{font-size:10.5px;font-weight:600;letter-spacing:1.1px;color:var(--t3);padding:18px 12px 7px}
.nav .grp:not(:first-child){border-top:1px solid var(--bd);margin-top:12px;padding-top:15px}
.nav a{font-size:12.8px}
.nav a.on{background:var(--accent-soft);box-shadow:inset 2px 0 0 var(--accent)}
th{font-size:12.5px;font-weight:500;color:var(--t1);padding:10px 12px;position:sticky;top:0;z-index:1}
td{font-size:12.8px;padding:12px}
.st{font-size:12px;height:23px}
.card{margin-bottom:16px}
.card .hd{padding:16px 20px 0}
.card .hd h2{font-size:14px;font-weight:600;letter-spacing:-.1px}
.card .bd{padding:14px 20px 20px}
.stats{gap:14px;margin-bottom:16px}
.stat{padding:17px 20px}
.stat .k{font-size:12.5px}
.stat .hint{font-size:11.5px;color:var(--t2);opacity:.85}
.pagehd{margin-bottom:18px}
.ptitle{letter-spacing:-.4px}
.pdesc{color:var(--t2);max-width:80ch}
.bars{gap:14px}
.bar{grid-template-columns:220px minmax(0,1fr) 58px;gap:14px}
.bar .lab{font-size:12.5px;color:var(--t1)}
.bar .val{font-size:12px}
.bar .track{height:9px}
.tag{font-size:12px}
.role p{font-size:13px;color:var(--t2)}
.role .kv .v{font-size:12.5px}
.flist .f{font-size:12.8px;padding:9px 10px}
.flist .f span{font-size:11px;color:var(--t3)}
pre.term{font-size:12px;line-height:1.7;padding:15px 17px}
td.mono,.mono{font-size:11.8px}
.agrid{gap:12px}
.act{padding:14px 16px}
.act .t{font-size:13px}
.act .s{font-size:12px;color:var(--t2)}
select,input[type=text],input[type=password]{height:32px;font-size:12.8px}
button{font-size:12.8px}
button.sm,button.mini{font-size:11.8px;height:26px}
.empty{font-size:13px;color:var(--t3);padding:36px 0}

.grid2{display:grid;grid-template-columns:minmax(0,1.45fr) minmax(0,1fr);gap:16px;align-items:stretch}
.grid2 > .card{display:flex;flex-direction:column}
.grid2 > .card > .bd{flex:1}
.grid2 > .card{margin-bottom:0}
@media(max-width:1180px){.grid2{grid-template-columns:1fr}}
.card .hd h2{font-size:15px;color:var(--t0);font-weight:600}

@media(max-width:1320px){.roles{grid-template-columns:repeat(2,minmax(0,1fr))}.agrid{grid-template-columns:repeat(2,minmax(0,1fr))}}
@media(max-width:820px){.roles,.agrid{grid-template-columns:1fr}}

/* ===== 流水线 ===== */
.pipebox{border:1px dashed var(--bd);background:var(--fill0);border-radius:10px;padding:14px 16px}
.inboxpath{font-size:12px;color:var(--t1);word-break:break-all;line-height:1.6;margin-top:4px}
.rowbtns{display:flex;align-items:center;gap:8px;margin-top:12px;flex-wrap:wrap}
.pipeflow{display:flex;align-items:center;gap:8px;margin-top:14px;flex-wrap:wrap;font-size:12px;color:var(--t2)}
.pipeflow span{background:var(--bg2);border:1px solid var(--bd);border-radius:999px;padding:4px 10px;color:var(--t1)}
.pipeflow i{color:var(--t3);font-style:normal}
.pstats{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:10px}
.pstat{background:var(--bg2);border:1px solid var(--bd);border-radius:10px;padding:10px 12px}
.pstat .k{font-size:11.5px;color:var(--t2)}
.pstat .v{font-size:20px;font-weight:650;color:var(--t0);line-height:1.4}
.pitem{border:1px solid var(--bd);border-radius:10px;padding:12px 14px;margin-bottom:10px;background:var(--bg1)}
.pitem:last-child{margin-bottom:0}
.pitem .ptop{display:flex;align-items:center;gap:10px;font-size:13px}
.pitem .pmeta{display:flex;gap:14px;flex-wrap:wrap;margin-top:6px;font-size:11.5px;color:var(--t2)}
.pitem .pflag{margin-top:8px;font-size:12.5px;color:var(--ok);background:var(--fill0);border-radius:6px;padding:6px 9px;word-break:break-all;cursor:pointer;position:relative;padding-right:78px}
.pitem .pflag .cph{position:absolute;right:9px;top:6px;font-size:10.5px;color:var(--t3);font-family:var(--font);letter-spacing:0}
.pitem .pflag:hover .cph{color:var(--accent)}
.pitem .pflag:hover{background:var(--accent-soft)}
.pitem .pact{display:flex;gap:14px;margin-top:9px;font-size:12px}
.pitem .pact a{color:var(--accent)}

/* ===== 流水线细节 ===== */
.pagehd{margin-bottom:18px}
.inboxpath{max-height:44px;overflow:hidden}
.tag.idle{color:var(--t2);background:var(--fill0);border-color:var(--bd)}
.tag.run{color:var(--ok);background:rgba(30,160,90,.10);border-color:rgba(30,160,90,.28)}
.tag i{display:inline-block;width:6px;height:6px;border-radius:50%;background:currentColor;margin-right:6px;vertical-align:1px;opacity:.85}
.nav .grp{color:var(--t2)}
.pitem .pact a:hover{text-decoration:underline}
.pitem .pflag{font-family:var(--mono)}

.drop2{border:1.5px dashed var(--bd);border-radius:10px;background:var(--bg2);padding:18px 16px;text-align:center;cursor:pointer;margin:12px 0 4px;transition:.15s}
.drop2 b{display:block;font-size:13px;color:var(--t0);margin-bottom:4px}
.drop2.hot{border-color:var(--accent);background:var(--accent-soft)}
.drop2:hover{border-color:var(--accent)}

.brow{display:grid;grid-template-columns:52px minmax(0,1fr) 66px;gap:10px;align-items:center;padding:3px 0}
.brow .bl{font-size:11.5px;color:var(--t3);font-family:var(--mono)}
.brow .bv{font-size:11.5px;color:var(--t2);text-align:right;font-family:var(--mono)}
.brow .bar{height:9px;background:var(--fill1);border-radius:5px;overflow:hidden}
.brow .bar .fill{display:block;height:100%;min-width:2px;background:var(--accent);border-radius:5px}
[data-theme="dark"] .brow .bar .fill{background:#81a7ff}

.exgrid{display:flex;flex-wrap:wrap;justify-content:center;gap:14px}
.exgrid>.excard{flex:1 1 300px;max-width:380px}
.rlrow{display:flex;align-items:center;gap:8px;padding:7px 10px;border-radius:10px;
  background:rgba(255,255,255,.028);border:1px solid rgba(255,255,255,.07)}
.rlname{font-size:12px;min-width:64px;color:var(--t0)}
.rlbase{flex:1 1 auto;min-width:0;font-size:11px;color:rgba(238,240,248,.5)}
.rlnew{display:grid;gap:10px;margin-top:4px;padding:12px;border-radius:12px;
  border:1px dashed rgba(255,255,255,.14);background:rgba(255,255,255,.022)}
.rlnew label{display:block;font-size:11px;color:rgba(238,240,248,.55);margin-bottom:4px}
@media(max-width:1500px){.exgrid{grid-template-columns:repeat(3,minmax(0,1fr))}}
@media(max-width:980px){.exgrid{grid-template-columns:repeat(2,minmax(0,1fr))}}
@media(max-width:680px){.exgrid{grid-template-columns:1fr}}
.excard{border:1px solid var(--bd);border-radius:var(--r);background:var(--bg2);padding:14px;display:flex;flex-direction:column;gap:10px}
.exhead{display:flex;gap:9px;align-items:flex-start}
.exdot{width:9px;height:9px;border-radius:50%;margin-top:5px;flex:0 0 auto}
.exname{font-size:14px;font-weight:600;color:var(--t0)}
.exagent{font-size:11px;color:var(--t3);margin-top:2px}
.exdesc{font-size:12px;color:var(--t2);line-height:1.6;min-height:58px}
.exstat{display:grid;grid-template-columns:repeat(4,1fr);gap:6px;text-align:center}
.exstat b{display:block;font-size:16px;font-weight:650;color:var(--t0)}
.exstat span{font-size:11px;color:var(--t3)}
.exbar{height:4px;border-radius:3px;background:var(--fill1);overflow:hidden}
.exbar i{display:block;height:100%;border-radius:3px}
.exrecent{display:grid;gap:5px;min-height:46px}
.exrow{display:flex;gap:8px;align-items:center;font-size:12px;color:var(--t1)}
.exfoot{display:flex;gap:8px;margin-top:auto;padding-top:4px}
.excfg{display:grid;gap:7px;padding:9px 0 2px;border-top:1px dashed var(--bd)}
.exrowc{display:flex;align-items:center;gap:8px}
.exrowc .lbl{flex:0 0 30px;font-size:11px;color:var(--t3);letter-spacing:.06em}
.exrowc select{flex:1 1 auto;min-width:0;height:28px;font-size:11.5px;padding:0 22px 0 7px;border-radius:8px;
  text-overflow:ellipsis}
.skwrap{display:flex;flex-wrap:wrap;gap:5px;flex:1 1 auto;min-width:0}
.sk{font-size:10.5px;padding:2px 7px;border-radius:7px;cursor:pointer;user-select:none;
  border:1px solid var(--bd);background:transparent;color:var(--t3);font-weight:500;
  transition:background .16s ease,color .16s ease,border-color .16s ease}
.sk:hover{border-color:rgba(150,136,255,.5);color:var(--t1)}
.sk.on{background:rgba(124,107,255,.20);border-color:rgba(124,107,255,.55);color:#D9D3FF}
.exwarn{font-size:10.5px;line-height:1.45;flex-wrap:wrap;gap:4px}

#lvterm{max-height:460px;min-height:220px;overflow:auto;white-space:pre-wrap;
  word-break:break-word;overflow-wrap:anywhere;font-size:12px;line-height:1.6}
#lvterm::-webkit-scrollbar{width:10px;height:10px}
.nameline{display:flex;align-items:center;gap:8px;margin-top:10px;width:100%}
.nameline input{font-size:12.5px;padding:6px 9px}
.porigin{margin-top:8px;font-size:12px;color:var(--t2);background:var(--fill0);
  border:1px solid var(--bd);border-radius:8px;padding:6px 9px}
.porigin b{color:var(--t0);font-weight:600}
.hintline{font-size:11px;color:var(--t3);margin-top:2px}

/* ==== 滚动条：始终可见 ==== */
.content::-webkit-scrollbar{width:12px;height:12px}
.content::-webkit-scrollbar-track{background:var(--fill0);border-radius:8px}
.content::-webkit-scrollbar-thumb{background:var(--t3);border-radius:8px;border:3px solid transparent;background-clip:content-box}
.content::-webkit-scrollbar-thumb:hover{background:var(--t1);background-clip:content-box}
.tablewrap::-webkit-scrollbar,.tw::-webkit-scrollbar,.flist::-webkit-scrollbar,pre.doc::-webkit-scrollbar,#lvterm::-webkit-scrollbar{width:11px;height:11px}
.tablewrap::-webkit-scrollbar-thumb,.tw::-webkit-scrollbar-thumb,.flist::-webkit-scrollbar-thumb,pre.doc::-webkit-scrollbar-thumb,#lvterm::-webkit-scrollbar-thumb{background:var(--t3);border-radius:6px;border:3px solid transparent;background-clip:content-box}
.tablewrap::-webkit-scrollbar-track,.tw::-webkit-scrollbar-track,.flist::-webkit-scrollbar-track,pre.doc::-webkit-scrollbar-track,#lvterm::-webkit-scrollbar-track{background:transparent}

/* ==== 工作流 ==== */
.flowbar{display:flex;align-items:center;gap:10px;margin-bottom:14px;flex-wrap:wrap}
.flowbar .chip{cursor:pointer}
.flow{display:grid;grid-template-columns:repeat(5,minmax(0,1fr));gap:14px;align-items:start}
.fcol{min-width:0}
.fcolhd{font-size:11px;letter-spacing:.9px;text-transform:uppercase;color:var(--t3);margin:0 0 8px 2px;font-weight:600}
.fstage{position:relative;background:var(--bg2);border:1px solid var(--bd);border-radius:12px;padding:10px}
.fstage+.fstage{margin-top:10px}
.fcol{position:relative}
.fcol:not(:last-child):after{content:"";position:absolute;right:-14px;top:47px;width:18px;height:2px;background:var(--t2)}
.fcol:not(:last-child):before{content:"";position:absolute;right:-16px;top:42px;border-left:8px solid var(--t2);border-top:6px solid transparent;border-bottom:6px solid transparent}
.flow{width:100%}
.fgrid2{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:8px;margin-top:0}
.fgrid2 .fnode+.fnode{margin-top:0}
.fstage .fnode.leaf:before{content:"";position:absolute;left:-11px;top:18px;width:10px;height:1px;background:var(--t3)}
.fnode{position:relative}
.legend{display:flex;gap:14px;align-items:center;font-size:11.5px;color:var(--t2)}
.legend i{display:inline-block;width:15px;height:7px;border-radius:2px;margin-right:5px;vertical-align:1px}
.legend .l-run{background:#2ecc71}.legend .l-flag{background:#3266e3}.legend .l-er{background:#e74c3c}.legend .l-idle{background:var(--fill2)}
.lanebar .grid{position:absolute;top:-2px;bottom:-2px;width:1px;background:var(--bd)}
.fnode{background:var(--bg1);border:1px solid var(--bd);border-radius:9px;padding:9px 11px;cursor:pointer;transition:border-color .15s,box-shadow .15s}
.fnode+.fnode{margin-top:8px}
.fnode:hover{border-color:var(--accent);box-shadow:0 1px 6px #12203a10}
.fnode .t{display:flex;align-items:center;gap:7px;font-size:12.5px;font-weight:600;color:var(--t0)}
.fnode .m{font-size:11.5px;color:var(--t2);margin-top:3px;line-height:1.5}
.fnode .n{font-family:var(--mono);font-size:11px;color:var(--t3);margin-top:4px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.flow .dot{width:7px;height:7px;border-radius:50%;background:var(--t3);flex:0 0 auto}
.flow .dot.on{background:#2ecc71;box-shadow:0 0 0 3px rgba(46,204,113,.18);animation:fpulse 1.3s infinite}
.flow .dot.q{background:#e6a23c}
.flow .dot.ok{background:#3266e3}
.flow .dot.er{background:#e74c3c}
@keyframes fpulse{0%,100%{opacity:1}50%{opacity:.35}}
.fbadge{font-family:var(--mono);font-size:10.5px;padding:1px 6px;border-radius:20px;background:var(--fill1);color:var(--t1);margin-left:auto}
.lanes{display:grid;gap:7px;margin-top:4px}
.lane{display:grid;grid-template-columns:170px 1fr 62px;align-items:center;gap:10px;font-size:12px}
.lane .nm{overflow:hidden;text-overflow:ellipsis;white-space:nowrap;color:var(--t1)}
.lanebar{position:relative;height:18px;background:var(--fill0);border-radius:5px;border:1px solid var(--bd)}
.lanebar i{position:absolute;top:2px;bottom:2px;border-radius:4px;background:var(--accent);min-width:3px}
.lanebar i.run{background:#2ecc71}
.lanebar i.er{background:#e74c3c}
.lanebar i.flag{background:#3266e3}
.lane .du{text-align:right;font-family:var(--mono);font-size:11px;color:var(--t2)}
.axis{display:grid;grid-template-columns:170px 1fr 62px;gap:10px;margin-top:6px;font-size:10.5px;color:var(--t3);font-family:var(--mono)}
.axis span:nth-child(2){display:flex;justify-content:space-between}

/* ==== 强制经典滚动条（覆盖式滚动条会看不见） ==== */
html,body{overflow:hidden}
.app{height:100vh;overflow:hidden}
.content{overflow-y:scroll !important;overflow-x:auto;scrollbar-gutter:stable}
.content::-webkit-scrollbar{width:13px;height:13px}
.content::-webkit-scrollbar-track{background:var(--fill2);border-left:1px solid var(--bd)}
.content::-webkit-scrollbar-thumb{background:var(--t2);border-radius:0;min-height:48px}
.content::-webkit-scrollbar-thumb:hover{background:var(--t1)}
.content::-webkit-scrollbar-thumb:active{background:var(--t0)}
.content::-webkit-scrollbar-button:single-button{display:block;height:13px;background:var(--fill2);border-left:1px solid var(--bd)}
.tablewrap::-webkit-scrollbar,.tw::-webkit-scrollbar,.flist::-webkit-scrollbar,pre.doc::-webkit-scrollbar,#lvterm::-webkit-scrollbar{width:12px;height:12px}
.tablewrap::-webkit-scrollbar-track,.tw::-webkit-scrollbar-track,.flist::-webkit-scrollbar-track,pre.doc::-webkit-scrollbar-track,#lvterm::-webkit-scrollbar-track{background:var(--fill1);border-radius:6px}
.tablewrap::-webkit-scrollbar-thumb,.tw::-webkit-scrollbar-thumb,.flist::-webkit-scrollbar-thumb,pre.doc::-webkit-scrollbar-thumb,#lvterm::-webkit-scrollbar-thumb{background:var(--t3);border-radius:6px;border:3px solid transparent;background-clip:padding-box}

/* ==== 布局修正：.main 必须是 flex 列，否则 .content 会长高到内容高度，整页无法滚动 ==== */
.app{display:flex;height:100vh;overflow:hidden}
.main{flex:1;min-width:0;min-height:0;display:flex;flex-direction:column;overflow:hidden}
.content{flex:1;min-height:0;overflow-y:scroll;overflow-x:auto;padding:24px 28px 36px}

.frow{display:flex;align-items:center;gap:6px;min-width:0}
.frow .ft{flex:1 1 auto;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.frow .fx{flex:0 0 auto;font-size:11px;color:var(--t3);cursor:pointer;padding:0 2px;border-radius:4px;line-height:1.5;opacity:.5}
.frow:hover .fx{opacity:1}
.fx:hover{color:#e74c3c;background:var(--fill1)}
.fx:hover{color:#e74c3c;background:var(--fill1)}
.fnode{padding-right:26px}

.fnode .n{white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.fgrid2 .fnode{height:100%;min-height:104px;display:flex;flex-direction:column}
.fgrid2 .fnode .m{flex:0 0 auto}
.fgrid2 .fnode .n:last-child{margin-top:auto}
#lvterm{}
.ssov{position:fixed;inset:0;background:#0b1220a8;z-index:99;display:flex;align-items:center;justify-content:center;padding:40px}
.ssbox{width:min(1080px,94vw);max-height:86vh;display:flex;flex-direction:column;background:var(--bg1);border:1px solid var(--bd);border-radius:12px;overflow:hidden;box-shadow:0 18px 50px #0b122055}
.sshd{display:flex;align-items:center;gap:10px;padding:12px 16px;border-bottom:1px solid var(--bd);font-size:13px}
.ssbody{overflow:auto;padding:14px 16px}
.smeta{font-size:12px;color:var(--t2);margin-bottom:12px}
.sitem{border:1px solid var(--bd);border-radius:10px;padding:10px 12px;margin-bottom:10px;background:var(--bg2)}
.sitem.me{border-left:3px solid var(--accent)}
.sitem.ai{border-left:3px solid var(--ok)}
.swho{font-size:12px;color:var(--t2);margin-bottom:6px;font-weight:600;letter-spacing:.2px}
.sitem.me .swho{color:var(--accent)}
.sitem.ai .swho{color:var(--ok)}
.stb{display:inline-block;font-family:var(--mono);font-size:10.5px;padding:1px 6px;margin-right:6px;border-radius:5px;background:var(--fill1);color:var(--t1);border:1px solid var(--bd)}
.stime{opacity:.7;margin-left:6px}
.stext{font-size:13px;line-height:1.75;white-space:pre-wrap;word-break:break-word;max-height:340px;overflow:auto}
.stool{font-family:var(--mono);font-size:11.5px;color:var(--t2);margin-top:6px;white-space:pre-wrap;word-break:break-all}

/* ===== 工作流实时看板 ===== */
.ops{display:flex;align-items:center;gap:10px;flex-wrap:wrap;margin:0 0 14px}
.ops .opill{display:inline-flex;align-items:center;gap:7px;height:30px;padding:0 12px;border:1px solid var(--bd);border-radius:999px;background:var(--bg1);font-size:12px;color:var(--t1);white-space:nowrap}
.ops .opill b{font-size:13.5px;color:var(--t0);font-variant-numeric:tabular-nums}
.ops .opill .lv{width:7px;height:7px;border-radius:50%;background:var(--ok);animation:fpulse 1.2s infinite}
.ops .opill.wait .lv{background:var(--t3);animation:none}
.kbwrap{display:grid;grid-template-columns:repeat(5,minmax(0,1fr));gap:26px}
.kb{align-self:start;position:relative;background:var(--bg1);border:1px solid var(--bd);border-radius:var(--r);padding:12px;min-height:200px}
.kb:not(:last-child):after{content:"";position:absolute;right:-21px;top:30px;width:15px;height:15px;border-right:3px solid var(--t2);border-top:3px solid var(--t2);transform:rotate(45deg);opacity:.85}
.kb.act{border-color:var(--ok);box-shadow:0 0 0 1px var(--ok) inset,0 0 18px -8px var(--ok)}
.kb .kbh{display:flex;align-items:center;justify-content:space-between;margin-bottom:10px;gap:6px}
.kb .kbh span{font-size:12.5px;font-weight:600;color:var(--t1);white-space:nowrap}
.kb .kbh em{font-style:normal;font-size:11px;color:var(--t3);font-variant-numeric:tabular-nums}
.ktask{border:1px solid var(--bd);border-left:3px solid var(--bd);border-radius:9px;padding:8px 10px;background:var(--bg2);margin-bottom:8px;position:relative;overflow:hidden}
.ktask .kt{font-size:12.5px;font-weight:600;color:var(--t0);word-break:break-all;display:flex;gap:6px;align-items:center;flex-wrap:wrap}
.ktask .ks{font-size:11px;color:var(--t2);margin-top:4px;display:flex;gap:8px;flex-wrap:wrap}
.pg{position:relative;height:7px;border-radius:4px;background:var(--fill1);margin-top:8px;overflow:hidden;box-shadow:inset 0 0 0 1px var(--bd)}
.pg:before,.pg:after{content:"";position:absolute;top:0;bottom:0;width:1px;background:var(--bd);opacity:.55}
.pg:before{left:25%}.pg:after{left:75%}
.pg i{display:block;height:100%;background:linear-gradient(90deg,var(--ok),#39c46a);box-shadow:0 0 6px -2px var(--ok);transition:width .55s ease}
.pg.over i{background:var(--warn)}
.pg.wait i{background:var(--t3)}
.pgt{font-size:11px;color:var(--t2);margin-top:5px;font-variant-numeric:tabular-nums;display:flex;gap:6px;align-items:center;flex-wrap:wrap}
.pgt .pst{color:var(--t1)}
.pgt b{color:var(--t1);font-weight:600}
.ktask .kflag{font-family:var(--mono);font-size:11px;color:var(--t1);margin-top:5px;word-break:break-all;cursor:pointer}
.ktask.on{border-left-color:var(--ok);border-color:var(--ok);box-shadow:0 0 0 1px var(--ok) inset,0 0 14px -6px var(--ok);cursor:pointer}
.ktask.on:after{content:"";position:absolute;top:0;bottom:0;width:40%;left:-40%;background:linear-gradient(90deg,transparent,rgba(120,200,150,.18),transparent);animation:ksweep 1.8s linear infinite}
.ktask.ok{border-left-color:var(--ok)}
.ktask.bad{border-left-color:var(--bad);opacity:.9}
.ktask.sus{border-left-color:var(--warn)}
.fempty{font-size:11.5px;color:var(--t3);padding:4px 2px 8px}
.exmini{display:flex;align-items:center;gap:7px;font-size:12px;padding:5px 0;color:var(--t1);border-bottom:1px dashed var(--bd)}
.exmini:last-child{border-bottom:0}
.exmini i{width:8px;height:8px;border-radius:2px;display:inline-block}
.exmini b{margin-left:auto;font-variant-numeric:tabular-nums;color:var(--t0)}
.fl2{display:grid;grid-template-columns:minmax(0,1.6fr) minmax(0,1fr);gap:16px;margin-top:16px;align-items:start}
#flterm{height:380px;min-height:200px;overflow:auto;background:#0d1117;color:#c9d1d9;border-radius:10px;padding:12px 14px;font-family:var(--mono);font-size:11.5px;line-height:1.65;white-space:pre-wrap;word-break:break-word;overflow-wrap:anywhere}
#flterm .dim{color:#8b949e}
.tl2 .row{display:grid;grid-template-columns:66px 12px minmax(0,1fr);gap:8px;font-size:12px;padding:5px 0;color:var(--t1);align-items:start}
.tl2 .row time{color:var(--t3);font-variant-numeric:tabular-nums;font-size:11.5px}
.tl2 .row i{width:9px;height:9px;border-radius:50%;background:var(--t3);margin-top:4px;box-shadow:0 0 0 2px var(--fill2)}
.tl2 .row i.ok{background:var(--ok)}
.tl2 .row i.run{background:var(--warn);animation:fpulse 1.2s infinite}
.tl2 .row i.bad{background:var(--bad)}
@keyframes ksweep{0%{left:-40%}100%{left:120%}}
@media(max-width:1400px){.kbwrap{grid-template-columns:repeat(3,minmax(0,1fr))}.fl2{grid-template-columns:1fr}}

.brow .bar.zero{background:linear-gradient(var(--fill1),var(--fill1))}
.brow .bar.zero:after{content:"";position:absolute;left:0;right:0;top:50%;border-top:1px dashed var(--bd)}
.pz{display:inline-flex;gap:5px;font-variant-numeric:tabular-nums;white-space:nowrap}
.pz i{color:var(--t3);font-style:normal}
.kvz{display:grid;grid-template-columns:1fr auto;gap:7px 14px;font-size:12.5px}
.kvz span{color:var(--t2)}
.kvz b{font-weight:600;color:var(--t0);font-variant-numeric:tabular-nums}
/* ===== lg-skin v1 ===== */
:root{
  --bg0:#07080F; --bg1:rgba(255,255,255,.06); --bg2:rgba(255,255,255,.055); --nav:rgba(255,255,255,.045);
  --t0:#EEF0F8; --t1:rgba(238,240,248,.76); --t2:rgba(238,240,248,.60); --t3:rgba(238,240,248,.42);
  --bd:rgba(255,255,255,.10); --border:rgba(255,255,255,.10);
  --fill0:rgba(255,255,255,.045); --fill1:rgba(255,255,255,.07); --fill2:rgba(255,255,255,.07);
  --accent:#A99BFF; --accent-h:#BFB3FF; --accent-a:#8E7CF5; --accent-d:#4A3E8C;
  --accent-soft:rgba(124,107,255,.20); --accent-soft-h:rgba(124,107,255,.30);
  --ok:#4BD8A4; --okbg:rgba(75,216,164,.14);
  --warn:#F2B457; --warnbg:rgba(242,180,87,.14);
  --bad:#FF8B84; --badbg:rgba(255,123,114,.14);
  --r:22px; --gap:20px; --shadow:none;
  --mono:"JetBrains Mono","Cascadia Code",Consolas,ui-monospace,monospace;
}
body{background:#07080F;color:var(--t0);
  font-family:"Segoe UI Variable Display","Segoe UI",-apple-system,"Noto Sans SC","Microsoft YaHei",system-ui,sans-serif}
.aurora{position:fixed;inset:-20vmax;z-index:0;pointer-events:none;
  background:
    radial-gradient(46vmax 34vmax at 16% 8%, rgba(124,107,255,.52), transparent 62%),
    radial-gradient(40vmax 30vmax at 86% 16%, rgba(92,124,255,.34), transparent 62%),
    radial-gradient(52vmax 40vmax at 58% 80%, rgba(120,96,255,.32), transparent 66%),
    radial-gradient(38vmax 30vmax at 10% 62%, rgba(72,182,214,.18), transparent 68%),
    radial-gradient(34vmax 28vmax at 94% 74%, rgba(160,96,255,.24), transparent 64%);
  filter:blur(36px) saturate(122%);
  animation:lg-breathe 18s cubic-bezier(.22,.68,0,1) infinite alternate}
@keyframes lg-breathe{from{transform:scale(1)}to{transform:scale(1.06) translate3d(-1%,2%,0)}}
body::after{content:"";position:fixed;inset:0;z-index:1;pointer-events:none;opacity:.045;
  background-image:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='140' height='140'%3E%3Cfilter id='n'%3E%3CfeTurbulence type='fractalNoise' baseFrequency='.9' numOctaves='2'/%3E%3C/filter%3E%3Crect width='140' height='140' filter='url(%23n)'/%3E%3C/svg%3E")}
.app{position:relative;z-index:2}

/* 玻璃面板 */
.sider,.header,.card,.stat{position:relative;
  background:linear-gradient(158deg, rgba(255,255,255,.105), rgba(255,255,255,.05) 46%, rgba(255,255,255,.035));
  backdrop-filter:blur(24px) saturate(150%);-webkit-backdrop-filter:blur(24px) saturate(150%);
  border:0;
  box-shadow:
    inset 0 1px 0 rgba(255,255,255,.5),
    inset 1px 0 0 rgba(255,255,255,.16),
    inset 0 -1px 0 rgba(0,0,0,.34),
    inset -1px 0 0 rgba(0,0,0,.2),
    0 0 0 1px rgba(255,255,255,.065),
    0 26px 64px -30px rgba(124,107,255,.34),
    0 3px 14px rgba(0,0,0,.22)}
.card,.stat{border-radius:22px}
.card::before,.stat::before{content:"";position:absolute;inset:0;border-radius:inherit;pointer-events:none;
  background:radial-gradient(56% 74% at 8% -8%, rgba(124,107,255,.26), transparent 68%)}
.card>*,.stat>*{position:relative;z-index:1}
.sider{border-right:0;box-shadow:inset -1px 0 0 rgba(255,255,255,.06),inset 0 1px 0 rgba(255,255,255,.28),12px 0 60px -40px rgba(124,107,255,.6)}
.header{background:rgba(255,255,255,.045);backdrop-filter:blur(22px) saturate(140%);
  box-shadow:inset 0 -1px 0 rgba(255,255,255,.07),0 12px 30px -26px rgba(0,0,0,.9);border-bottom:0}
.card .hd,.card .bd{position:relative}
.card{margin-bottom:16px}

/* 玻璃上的文字与分隔线 */
th{background:rgba(10,11,18,.42);border-bottom:1px solid rgba(255,255,255,.09);color:var(--t2);
  backdrop-filter:blur(10px)}
td{border-bottom:1px solid rgba(255,255,255,.055)}
tbody tr:hover td{background:rgba(255,255,255,.035)}
.st{border-radius:8px}
.pill{background:rgba(255,255,255,.06);border-radius:10px;
  box-shadow:inset 0 1px 0 rgba(255,255,255,.22),inset 0 -1px 0 rgba(0,0,0,.22)}
.stb{border-radius:7px;background:rgba(255,255,255,.06);border:1px solid rgba(255,255,255,.08)}
.nav a{border-radius:12px}
.nav a.on{background:rgba(124,107,255,.2);color:#EFEAFF;box-shadow:inset 2px 0 0 var(--accent)}
.nav a:hover{background:rgba(255,255,255,.06)}
.brand .logo{border-radius:10px;background:rgba(124,107,255,.2);color:#CFC6FF;
  box-shadow:inset 0 1px 0 rgba(255,255,255,.3)}
.stat .ico{background:rgba(124,107,255,.18);color:#CFC6FF}

/* 表单 */
input[type=text],input[type=password],select,textarea{
  background:rgba(255,255,255,.06);border:1px solid rgba(255,255,255,.12);border-radius:12px;color:var(--t0)}
input[type=text]::placeholder,textarea::placeholder{color:rgba(238,240,248,.34)}
input:focus,select:focus,textarea:focus{border-color:rgba(150,136,255,.55);box-shadow:0 0 0 3px rgba(124,107,255,.2)}
input[type=range]{accent-color:var(--accent)}

/* 按钮：水滴张力 */
.btn,.iconbtn{border-radius:12px;border:0;
  background:rgba(255,255,255,.08);
  box-shadow:inset 0 1px 0 rgba(255,255,255,.32),inset 0 -1px 0 rgba(0,0,0,.3);
  transition:transform .24s cubic-bezier(.32,.72,0,1), background .2s, box-shadow .2s}
.btn:hover,.iconbtn:hover{background:rgba(255,255,255,.12);transform:translateY(-1px)}
.btn:active,.iconbtn:active{transform:scale(.97);transition-duration:.1s}
.btn.primary{background:linear-gradient(180deg, rgba(122,105,246,.92), rgba(100,84,226,.86));
  box-shadow:inset 0 1px 0 rgba(255,255,255,.42),inset 0 -1px 0 rgba(0,0,0,.26),0 14px 30px -18px rgba(124,107,255,.9)}

/* 进度 / 图 */
.pg i,.bar .fill,.bl .fill{background:linear-gradient(90deg,rgba(124,107,255,.62),rgba(169,155,255,.95)) !important}
.brow .bar,.bar{background:rgba(255,255,255,.08) !important}

/* 终端 */
#lvterm,#flterm,pre,.term{
  background:linear-gradient(180deg, rgba(6,7,13,.62), rgba(6,7,13,.5)) !important;
  border-radius:14px !important;
  box-shadow:inset 0 1px 0 rgba(255,255,255,.1),inset 0 0 0 1px rgba(255,255,255,.05) !important}

/* 滚动条 */
.content::-webkit-scrollbar{width:13px;height:13px}
.content::-webkit-scrollbar-track{background:rgba(255,255,255,.04);border-left:1px solid rgba(255,255,255,.07)}
.content::-webkit-scrollbar-thumb{background:rgba(255,255,255,.22);border-radius:0;min-height:48px}
.content::-webkit-scrollbar-thumb:hover{background:rgba(255,255,255,.34)}

@media (prefers-reduced-motion: reduce){
  .aurora{animation:none}
  .btn,.iconbtn,.card,.stat{transition-duration:.01ms !important}
}
/* ===== lg-skin v2 ===== */
input:not([type=checkbox]):not([type=radio]):not([type=range]):not([type=file]):not([type=submit]):not([type=button]),
select,textarea{
  background:rgba(255,255,255,.07) !important;
  border:1px solid rgba(255,255,255,.13) !important;
  border-radius:12px !important;
  color:var(--t0) !important;
  box-shadow:inset 0 1px 0 rgba(255,255,255,.14)
}
input::placeholder,textarea::placeholder{color:rgba(238,240,248,.36) !important}
input:focus,select:focus,textarea:focus{
  border-color:rgba(150,136,255,.6) !important;
  box-shadow:0 0 0 3px rgba(124,107,255,.22),inset 0 1px 0 rgba(255,255,255,.16) !important;
  outline:0
}
select option{background:#12141d;color:#EEF0F8}

/* 表格：去浅底、hover 只提亮一点 */
td,tr{background-color:transparent}
tbody tr:hover td{background:rgba(255,255,255,.045)}
th{background:rgba(10,11,18,.5) !important}

/* 内层小面板：统一玻璃分隔，避免糊在一起 */
.pstat,.pitem,.drop2,.excard,.fstage,.sitem,.kb,.ktask,.fnode,.pipeflow span,.role,.act,.bub,.dcard{
  border-color:rgba(255,255,255,.09) !important;
  box-shadow:inset 0 1px 0 rgba(255,255,255,.14)
}
.pipeflow span{background:rgba(255,255,255,.06) !important}
.drop2{background:rgba(255,255,255,.03) !important}

/* 卡片棱线再加强半档，拉开与背景的层次 */
.card,.stat{
  box-shadow:
    inset 0 1px 0 rgba(255,255,255,.62),
    inset 1px 0 0 rgba(255,255,255,.22),
    inset 0 -1px 0 rgba(0,0,0,.42),
    inset -1px 0 0 rgba(0,0,0,.26),
    0 0 0 1px rgba(255,255,255,.08),
    0 30px 70px -32px rgba(124,107,255,.46),
    0 4px 16px rgba(0,0,0,.3) !important
}

/* 状态标签：暗底 + 亮字，保证对比度 */
.st,.tag{box-shadow:inset 0 0 0 1px rgba(255,255,255,.10)}
.st.done{background:rgba(75,216,164,.16) !important;color:#8FF0C8 !important}
.st.failed{background:rgba(255,123,114,.18) !important;color:#FFB7B1 !important}
.st.running{background:rgba(124,107,255,.24) !important;color:#DCD5FF !important}
.st.timeout{background:rgba(242,180,87,.18) !important;color:#FFD9A3 !important}
.st.skipped,.st.dry{background:rgba(255,255,255,.08) !important;color:var(--t2) !important}
/* ===== lg-skin v3 ===== */
@media (max-width: 960px){
  .app{flex-direction:column}
  .sider{
    width:auto; flex:0 0 auto; flex-direction:row; align-items:center;
    padding:8px 12px; gap:10px; overflow:visible; border-right:0;
    background:linear-gradient(180deg, rgba(255,255,255,.1), rgba(255,255,255,.04));
    box-shadow:inset 0 -1px 0 rgba(255,255,255,.08),0 10px 30px -22px rgba(0,0,0,.9)
  }
  .brand{padding:4px 2px; gap:8px}
  .brand .logo{width:26px;height:26px;flex:0 0 26px}
  .brand .name{font-size:13.5px}
  .brand .sub{display:none}
  .nav{display:flex;flex-direction:row;gap:4px;overflow-x:auto;padding:0;min-height:0;flex:1;
    scrollbar-width:none}
  .nav::-webkit-scrollbar{display:none}
  .nav .grp{display:none}
  .nav a{height:32px;margin:0;padding:0 10px;white-space:nowrap;font-size:12.5px}
  .nav a.on{box-shadow:inset 0 -2px 0 var(--accent),inset 0 1px 0 rgba(255,255,255,.2)}
  .sider .foot{display:none}

  .header{height:auto;min-height:54px;flex:0 0 auto;padding:8px 14px;flex-wrap:wrap;gap:6px}
  .header h1{font-size:13px}
  .header .crumb{max-width:100%;font-size:11px}
  .header .pill{height:26px;font-size:11.5px}

  .content{padding:14px 14px 28px}
  .stats{grid-template-columns:repeat(2,minmax(0,1fr));gap:10px}
  .stat{padding:12px 14px}
  .stat .v{font-size:24px}
  .card{border-radius:18px}
  .card .hd{padding:14px 14px 0}
  .card .bd{padding:12px 14px 16px}
  .grid2,.roles,.agrid,.exgrid,.lanes,.qwrap,.flow,.fgrid,.grid3{
    grid-template-columns:minmax(0,1fr) !important
  }
  .content table{display:block;overflow-x:auto;-webkit-overflow-scrolling:touch}
  .content table td,.content table th{padding:9px 10px}
  th{position:static}
  .kv{grid-template-columns:minmax(0,1fr) auto}
}
@media (max-width: 520px){
  .stats{grid-template-columns:minmax(0,1fr)}
  .header .pill:nth-of-type(n+3){display:none}
}
</style>
</head>
<body>
<div class="aurora" aria-hidden="true"></div>

<div class="app">
  <aside class="sider">
    <div class="brand">
      <div class="logo"><svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2"><path d="M3 12h4l2-6 3 12 2.5-8 2 4h4"/></svg></div>
      <div>
        <div class="name">CTF<i>控制台</i></div>
        <div class="sub"></div>
      </div>
    </div>
    <nav class="nav" id="nav"></nav>
    <div class="foot">
      OpenCode 2.1.0<br>
      <span id="footmodel">—</span>
    </div>
  </aside>
  <div class="main">
    <header class="header">
      <div>
        <h1 id="ptitle">概览</h1>
        <div class="crumb" id="pcrumb">__ROOT__</div>
      </div>
      <div class="spacer"></div>
      <span class="pill"><span class="dot" id="dot"></span><span id="jobstate">空闲</span></span>
      <span class="pill"><span>模型</span><b id="modelpill">—</b></span>
      <button class="iconbtn" id="theme" title="切换主题">
        <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M2 12h2M20 12h2M5 5l1.5 1.5M17.5 17.5L19 19M19 5l-1.5 1.5M6.5 17.5L5 19"/></svg>
      </button>
      <button class="iconbtn" onclick="refresh(true)" title="刷新">
        <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 12a9 9 0 1 1-3-6.7"/><path d="M21 3v6h-6"/></svg>
      </button>
    </header>
    <main class="content" id="view"></main>
  </div>
</div>
<div class="toast" id="toast"></div>
<script>
const $=id=>document.getElementById(id);
function toast(msg, ms){
  let t=document.getElementById("toast");
  if(!t){ t=document.createElement("div"); t.id="toast"; t.className="toast"; document.body.appendChild(t); }
  t.textContent=msg; t.classList.add("on");
  clearTimeout(window.__tt); window.__tt=setTimeout(()=>t.classList.remove("on"), ms||1600);
}
function cp(v){
  v=String(v==null?"":v); if(!v) return;
  function done(){ toast("已复制  "+v); }
  function fallback(){
    const ta=document.createElement("textarea");
    ta.value=v; ta.style.position="fixed"; ta.style.opacity="0";
    document.body.appendChild(ta); ta.focus(); ta.select();
    try{ document.execCommand("copy"); done(); }catch(e){ toast("复制失败，请手动选中"); }
    document.body.removeChild(ta);
  }
  if(navigator.clipboard && window.isSecureContext){ navigator.clipboard.writeText(v).then(done, fallback); }
  else fallback();
}
const esc=s=>String(s==null?"":s).replace(/[&<>]/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;"}[c]));
const NAV=[["flow","工作流","M4 4h6v6H4zM14 14h6v6h-6zM10 7h5M12.5 7v10M4 10.5v6.5h6"],["dashboard","概览","M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z"],["swarm","蜂群指挥中心","M12 3v4M12 17v4M3 12h4M17 12h4M5.6 5.6l2.8 2.8m7.2 7.2 2.8 2.8m0-12.8-2.8 2.8m-7.2 7.2-2.8 2.8"],
["experts","专家","M12 3l8 4v5c0 5-3.4 7.6-8 9-4.6-1.4-8-4-8-9V7z"],["pipe","流水线","M3 5h18l-7 8v6l-4 2v-8z"],
["roles","角色","M17 20v-1a4 4 0 0 0-4-4H7a4 4 0 0 0-4 4v1M10 11a4 4 0 1 0 0-8 4 4 0 0 0 0 8M21 20v-1a4 4 0 0 0-3-3.9"],
["runs","任务","M8 6h13M8 12h13M8 18h13M3 6h.01M3 12h.01M3 18h.01"],
["evidence","证据","M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8zM14 3v5h5"],
["console","执行","M4 5h16v14H4zM8 10l2.5 2L8 14M12.5 14H16"],
["usage","用量","M3 3v18h18M7 15l4-5 3 3 4-6"],
  ["settings","设置","M12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6M19 12a7 7 0 0 0-.1-1l2-1.6-2-3.4-2.4 1a7 7 0 0 0-1.7-1L14.5 3h-4l-.3 2a7 7 0 0 0-1.7 1l-2.4-1-2 3.4L6 11a7 7 0 0 0 0 2l-2 1.6 2 3.4 2.4-1a7 7 0 0 0 1.7 1l.3 2h4l.3-2a7 7 0 0 0 1.7-1l2.4 1 2-3.4-2-1.6c.06-.33.1-.66.1-1z"]];
const FILES=[["outputs/final/report.md","最终报告"],
["outputs/cluster/anomalies.json","聚类异常清单"],
["outputs/attribute/attribution.json","访问链归因"],
["outputs/coordinator/consistency.md","一致性校验"],
["outputs/coordinator/revision-log-r20261127e.md","修订留痕"],
["outputs/verifier/acceptance_report.json","初验报告"],
["outputs/verifier/acceptance_report_r2.json","复验报告"],
["logs/taskboard.jsonl","任务板 jsonl"],
["README.md","项目说明"],
["AGENTS.md","协作约定"]];
let MODELS=null, EXPS=null, EXPBUSY=false;
let S=null, since=0, running=false, curFile="outputs/final/report.md", pollTimer=null;

function toast(msg,bad){const t=$("toast");t.textContent=msg;t.style.borderLeftColor=bad?"var(--bad)":"var(--accent)";t.classList.add("on");
  clearTimeout(t._h);t._h=setTimeout(()=>t.classList.remove("on"),4200)}

function icon(p){return '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="'+p+'"/></svg>'}

const PAGEMETA={
  flow:["工作流","投递进来的附件在这里一路变成 flag：分类 → 领域专家 → flag 绑定 → 出 WP。点任意节点跳到对应页面。"],
 dashboard:["概览","上半部分是 CTF 现场：题库规模、已出 flag、流水线出旗与队列（当前为空则先投题）。"],
 chat:["对话","直接和现场里的 OpenCode agent 说话：选会话、选 agent 与模型、带附件发问，输出实时回流。"],
 attach:["题目与附件","73 道题与每题附件：SHA256、落盘位置、上传入口，以及这道题对应的 flag 登记。"],
 bb:["共享黑板","facts / attempts / solved 三张表，就是 agent 的共用记忆。在这里写入，下一轮派单立刻生效。"],
 swarm:["蜂群指挥中心","多模型协作队列、Agent 交接消息、验证与 Rescue 过程的只读监控。"],
 roles:["角色与权限","四个角色：三个生产者 + 一个独立验收者，写权限互不重叠。"],
 runs:["任务板","每一次真实运行的 run_id、起止时间、状态与日志路径。"],
 evidence:["证据","逐条回查产物：每条结论指向哪个文件哪一行。"],
 console:["执行","一键派单，agent 输出直接进终端。"],
 settings:["设置","模型、Key 与工程路径。"]};
const NAVGROUP={dashboard:"总览",flow:"CTF 工作台",experts:"CTF 工作台",pipe:"CTF 工作台",chat:"CTF 工作台",attach:"CTF 工作台",bb:"CTF 工作台",swarm:"CTF 工作台",
  roles:"高级诊断 / 历史考核",runs:"高级诊断 / 历史考核",evidence:"高级诊断 / 历史考核",console:"高级诊断 / 历史考核",settings:"配置"};
const NAVORDER=["dashboard","flow","experts","pipe","chat","attach","bb","swarm","roles","runs","evidence","console","settings"];
function renderNav(){
  const items=NAV.slice().sort((a,b)=>{
    const ia=NAVORDER.indexOf(a[0]), ib=NAVORDER.indexOf(b[0]);
    return (ia<0?99:ia)-(ib<0?99:ib);
  });
  let last="";
  const off=navHidden();
  $("nav").innerHTML=items.map(([id,label,p])=>{
    const g=NAVGROUP[id]||"";
    let head="";
    if(g&&g!==last){
      const shut=off.indexOf(g)>=0;
      head='<div class="grp'+(shut?" shut":"")+'" onclick="navToggle(\''+g.replace(/'/g,"\\'")+'\')"><span>'+g+'</span><i>'+(shut?"+":"−")+'</i></div>';
    }
    last=g||last;
    if(g&&off.indexOf(g)>=0) return head;
    return head+'<a href="#/'+id+'" data-r="'+id+'">'+icon(p)+'<span>'+label+'</span></a>';
  }).join("");
}


function navHidden(){
  try{ return JSON.parse(localStorage.getItem("ac-nav-off")||'["高级诊断 / 历史考核"]') }catch(e){ return [] }
}
function navToggle(g){
  let off=navHidden();
  if(off.indexOf(g)>=0) off=off.filter(x=>x!==g); else off.push(g);
  try{ localStorage.setItem("ac-nav-off",JSON.stringify(off)) }catch(e){}
  renderNav();
  // 当前页被收起来了就跳回概览
  const cur=(location.hash||"").replace(/^#\/?/,"");
  if(off.indexOf(NAVGROUP[cur])>=0) location.hash="#/dashboard";
}

function fmtDur(r){if(!r.started_at||!r.finished_at)return "—";const d=(new Date(r.finished_at)-new Date(r.started_at))/1000;return d.toFixed(1)+"s"}
function runRows(rs){return rs.map(r=>{const t=r.started_at?r.started_at.slice(5,19).replace("T"," "):"—";
  return '<tr><td class="mono">'+esc(r.run_id)+'</td><td class="mono">'+esc(r.task_id)+'</td>'+
  '<td>'+esc(r.role)+'</td><td><span class="st '+esc(r.status)+'">'+esc(r.status)+'</span></td>'+
  '<td class="mono">'+t+'</td><td class="num mono">'+fmtDur(r)+'</td></tr>'}).join("")}


function loopHtml(){
  const pick=["T-005","T-006","T-007"];
  const rs=S.runs.filter(r=>pick.indexOf(r.task_id)>=0);
  if(!rs.length) return "";
  const dur=r=>r.finished_at?((new Date(r.finished_at)-new Date(r.started_at))/1000).toFixed(1)+"s":"—";
  return '<div style="margin-top:16px;padding-top:14px;border-top:1px solid var(--bd)">'
    +'<div class="note" style="margin-bottom:10px">验收闭环 · 初验 → 修订 → 复验</div>'
    +rs.map(r=>'<div class="bar" style="grid-template-columns:78px minmax(0,1fr) 56px;gap:12px;margin-bottom:9px">'
      +'<span class="lab mono" style="font-size:12px">'+esc(r.task_id)+'</span>'
      +'<span class="lab" style="font-size:12px;color:var(--t2)">'+esc(r.role)+'</span>'
      +'<span class="val">'+dur(r)+'</span></div>').join("")
    +'<div class="note" style="margin-top:10px">复验 <b style="color:var(--ok)">verdict=pass</b> · 4 条 finding 全部 closed</div></div>';
}

function viewDashboard(){
  const runs=S.runs, done=runs.filter(r=>r.finished_at).length;
  const ovs=S.overlaps, maxOv=ovs.length?ovs[0].sec:0;
  const arts=S.agents.filter(a=>a.output_exists).length;
  const durs=runs.filter(r=>r.finished_at).map(r=>({id:r.task_id+" · "+r.role,d:(new Date(r.finished_at)-new Date(r.started_at))/1000})).sort((a,b)=>b.d-a.d).slice(0,8);
  const maxD=Math.max(1,...durs.map(x=>x.d));
  let ctfStrip="";
  if(typeof CTF!=="undefined"&&CTF&&CTF.challenges){
    const chs=CTF.challenges, got=chs.filter(c=>c.flag).length;
    const pc=(PIPE_S&&PIPE_S.counts)||{}, q=(PIPE_S&&PIPE_S.queue)||[];
    const pend=q.filter(r=>r.status==="queued").length, run=q.filter(r=>r.status==="running").length;
    if(!PIPE_S) pipeLoad();
    ctfStrip=`<div class="stats">
      <div class="stat"><span class="ico">${icon("M3 5h18l-7 8v6l-4 2v-8z")}</span>
        <div class="k">题库</div><div class="v">${chs.length}<small>题</small></div><div class="hint">${esc((CTF.event||"").split("/").pop())}</div></div>
      <div class="stat"><span class="ico">${icon("M5 13l4 4L19 7")}</span>
        <div class="k">已有 flag</div><div class="v">${got}<small>题</small></div><div class="hint">覆盖率 ${chs.length?Math.round(got*100/chs.length):0}%</div></div>
      <div class="stat"><span class="ico">${icon("M4 5h16v14H4zM8 10l2.5 2L8 14M12.5 14H16")}</span>
        <div class="k">流水线已出旗</div><div class="v">${pc.flag||0}<small>题</small></div><div class="hint">失败 ${pc.failed||0} · 在册 ${q.length}</div></div>
      <div class="stat"><span class="ico">${icon("M12 6v6l4 2M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18")}</span>
        <div class="k">队列</div><div class="v">${pend+run}<small>题</small></div><div class="hint">${PIPE_S&&PIPE_S.running?"运行中":"已停止"} · 等 ${pend} / 跑 ${run}</div></div>
    </div>`;
  }
  return `
  ${ctfStrip}
  <div class="stats">
    <div class="stat"><span class="ico">${icon("M17 20v-1a4 4 0 0 0-4-4H7a4 4 0 0 0-4 4v1M10 11a4 4 0 1 0 0-8 4 4 0 0 0 0 8")}</span>
      <div class="k">协作角色</div><div class="v">4<small>个</small></div><div class="hint">3 生产者 + 1 独立验收</div></div>
    <div class="stat"><span class="ico">${icon("M8 6h13M8 12h13M8 18h13")}</span>
      <div class="k">任务记录</div><div class="v">${runs.length}<small>条</small></div><div class="hint">已完成 ${done} · run ${new Set(runs.map(r=>r.run_id)).size}</div></div>
    <div class="stat"><span class="ico">${icon("M12 6v6l4 2M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18")}</span>
      <div class="k">并发重叠</div><div class="v">${maxOv.toFixed(0)}<small>秒</small></div><div class="hint">${ovs.length?esc(ovs[0].a+" × "+ovs[0].b):"暂无重叠对"}</div></div>
    <div class="stat"><span class="ico">${icon("M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8z")}</span>
      <div class="k">角色产物</div><div class="v">${arts}<small>/ 4</small></div><div class="hint">${arts===4?"全部落盘":"有角色缺产物"}</div></div>
  </div>
  <div class="grid2"><div class="card">
    <div class="hd"><h2>任务用时</h2><span class="spacer"></span><span class="note">按 .board.db 真实起止时间</span></div>
    <div class="bd"><div class="bars">${durs.length?durs.map(x=>`<div class="bar"><span class="lab" title="${esc(x.id)}">${esc(x.id)}</span>
      <span class="track"><span class="fill" style="width:${(x.d/maxD*100).toFixed(1)}%"></span></span><span class="val">${x.d.toFixed(1)}s</span></div>`).join(""):
      '<div class="empty">还没有完成的记录</div>'}</div></div>
  </div>
  <div class="card">
    <div class="hd"><h2>并发证据</h2><span class="spacer"></span><span class="note">max(start) &lt; min(end) 且有两份日志</span></div>
    <div class="bd">${ovs.length?ovs.slice(0,3).map(o=>`<div style="margin-bottom:14px">
      <div><span class="tag ok">重叠 ${o.sec}s</span> <b>${esc(o.a)} × ${esc(o.b)}</b>
      <span class="note mono" style="float:right">${esc(o.run_id)} · ${o.start}→${o.end}</span></div>
      <div class="mono" style="font-size:11px;color:var(--t3);margin-top:6px">${esc(o.log_a)}<br>${esc(o.log_b)}</div></div>`).join(""):
      '<div class="empty">暂无重叠任务对</div>'}${loopHtml()}</div>
  </div>
  </div>
  <div class="card">
    <div class="hd"><h2>最近任务</h2><span class="spacer"></span><a href="#/runs"><button class="sm ghost">查看全部</button></a></div>
    <div class="bd flush"><table><thead><tr><th>run</th><th>task</th><th>角色</th><th>状态</th><th>开始</th><th>用时</th></tr></thead>
    <tbody>${runs.length?runRows(runs.slice(0,6)):'<tr><td colspan="6"><div class="empty">无记录</div></td></tr>'}</tbody></table></div>
  </div>`;
}

let SWARM_DATA=null, SWARM_EXCEPTIONS_ONLY=false;
function swarmRender(){
  const root=$("swarm-root"); if(!root)return;
  if(!SWARM_DATA){
    root.innerHTML='<div class="empty">正在读取蜂群状态…</div>'; return;
  }
  const d=SWARM_DATA, c=d.counts||{}, tasks=d.tasks||[], messages=d.messages||[];
  const shown=SWARM_EXCEPTIONS_ONLY?tasks.filter(x=>x.status==="dead"||x.last_error):tasks;
  const rows=shown.map(x=>'<tr><td class="mono">'+esc(x.task_id)+'</td><td>'+esc(x.scope||"—")+'</td>'+
    '<td><span class="st '+(x.status==="running"?"running":x.status==="done"?"done":x.status==="dead"?"failed":"")+'">'+esc(x.status)+'</span></td>'+
    '<td class="num mono">'+esc(x.attempts)+' / '+esc(x.max_attempts)+'</td>'+
    '<td class="mono">'+esc(x.updated||"—")+'</td><td class="note">'+esc(x.last_error||"—")+'</td></tr>').join("");

  const roleDefs=[["总指挥","ctf-commander",50,12],["侦察专家","recon",18,42],["Web 专家","web",34,78],["Crypto 专家","crypto",50,88],["Pwn 专家","pwn",66,78],["Reverse 专家","reverse",82,42],["Misc 专家","misc",50,52],["独立验证","verifier",50,25],["救援专家","rescue",82,12]];
  const agents=d.agents||[], agentCounts=d.agent_counts||{};
  const nodes=roleDefs.map(([label,key,x,y])=>{
    const matches=agents.filter(a=>String(a.role||"").split("/").some(part=>part===key || part==="ctf-"+key));
    const active=matches.some(a=>a.status==="running"), stale=matches.some(a=>a.status==="stale");
    const failed=matches.some(a=>a.status==="failed");
    const status=active?"运行中":stale?"心跳过期":failed?"执行失败":matches.length?"已结束":"空闲";
    return {label,x,y,active,stale,failed,status};
  });
  const edges=[[0,1],[0,7],[1,2],[1,3],[1,4],[1,5],[1,6],[6,7],[7,8]];
  const topology='<div class="card swarm-topology"><div class="hd"><h2>蜂群协作拓扑</h2><span class="spacer"></span><span class="note">真实 Agent 心跳 · 5 秒更新</span></div><div class="bd"><div class="swarm-map"><svg viewBox="0 0 100 100" preserveAspectRatio="none">'+edges.map(([a,b])=>'<line x1="'+nodes[a].x+'" y1="'+nodes[a].y+'" x2="'+nodes[b].x+'" y2="'+nodes[b].y+'" />').join("")+'</svg>'+nodes.map(n=>'<div class="swarm-node '+(n.active?"active":n.stale?"stale":n.failed?"failed":"")+'" style="left:'+n.x+'%;top:'+n.y+'%"><i></i><b>'+n.label+'</b><small>'+n.status+'</small></div>').join("")+'</div><div class="note">没有 Agent 执行记录时显示空闲；心跳过期只表示监控数据陈旧，不代表进程已停止。</div><div class="stats"><div class="stat"><div class="k">运行中</div><div class="v">'+(agentCounts.running||0)+'</div></div><div class="stat"><div class="k">心跳过期</div><div class="v">'+(agentCounts.stale||0)+'</div></div><div class="stat"><div class="k">失败</div><div class="v">'+(agentCounts.failed||0)+'</div></div><div class="stat"><div class="k">成功结束</div><div class="v">'+(agentCounts.succeeded||0)+'</div></div></div></div></div>';
  const agentRows=agents.map(a=>'<tr><td class="mono">'+esc(a.agent_id)+'</td><td>'+esc(a.role)+'</td><td>'+esc(a.model||"—")+'</td><td>'+esc(a.status)+'</td><td class="mono">'+new Date(a.started_at*1000).toLocaleTimeString("zh-CN",{hour12:false})+'</td><td class="mono">'+new Date(a.heartbeat_at*1000).toLocaleTimeString("zh-CN",{hour12:false})+'</td><td>'+esc(a.last_error||"—")+'</td></tr>').join("");
  const uv=USAGE&&USAGE.view?USAGE.view:null, ub=uv&&uv.block?uv.block:{};
  const costCard='<div class="card"><div class="hd"><h2>模型用量速览</h2><span class="spacer"></span><a href="#/usage">完整用量与费用</a></div><div class="bd"><div class="stats"><div class="stat"><div class="k">控制台 Token</div><div class="v">'+(uv?tu(ub.total||0):"—")+'</div></div><div class="stat"><div class="k">估算费用</div><div class="v">'+(uv?money(ub.est||0):"—")+'</div></div><div class="stat"><div class="k">会话数</div><div class="v">'+(uv?(ub.sessions||0):"—")+'</div></div></div><div class="note">'+(uv?"费用按本地价目表估算，实际账单以服务商为准。":"用量尚未加载，可打开用量页查看。")+'</div></div></div>';
  const msgs=messages.slice(0,40).map(x=>'<div class="swarm-msg"><div class="swarm-msghead"><b>'+esc(x.sender)+' → '+esc(x.recipient||"全体")+'</b>'+
    '<span class="tag">'+esc(x.kind)+'</span><span class="spacer"></span><span class="note mono">'+esc(x.created||"")+'</span></div>'+
    '<div class="swarm-msgbody">'+esc(x.body||"")+'</div><div class="note mono">'+esc(x.rel||"")+'</div></div>').join("");
  root.innerHTML=
    topology+costCard+
    '<div class="stats">'+
      '<div class="stat"><div class="k">等待调度</div><div class="v">'+(c.queued||0)+'</div><div class="hint">等待专家认领</div></div>'+
      '<div class="stat"><div class="k">正在执行</div><div class="v">'+(c.running||0)+'</div><div class="hint">当前运行中的任务</div></div>'+
      '<div class="stat"><div class="k">已完成</div><div class="v">'+(c.done||0)+'</div><div class="hint">队列已完成</div></div>'+
      '<div class="stat"><div class="k">异常终止</div><div class="v">'+(c.dead||0)+'</div><div class="hint">需要人工排查</div></div>'+
    '</div>'+
    '<div class="card"><div class="hd"><h2>任务队列</h2><span class="spacer"></span>'+
      '<span class="note">'+(d.db_exists?"黑板数据库已连接":"尚未发现蜂群数据库")+'</span>'+
      '<button class="sm ghost" onclick="swarmLoad(true)">刷新</button>'+
      '<button class="sm '+(SWARM_EXCEPTIONS_ONLY?"primary":"ghost")+'" onclick="swarmToggleExceptions()">'+(SWARM_EXCEPTIONS_ONLY?"显示全部":"只看异常")+'</button></div>'+
      '<div class="bd flush"><div class="tablewrap"><table><thead><tr><th>任务 ID</th><th>范围</th><th>状态</th><th>尝试次数</th><th>更新时间</th><th>最后错误</th></tr></thead><tbody>'+
      (rows||'<tr><td colspan="6"><div class="empty">'+(SWARM_EXCEPTIONS_ONLY?"当前没有异常任务":"队列暂时为空；启动 DACTF monitor 并派发题目后会显示在这里")+'</div></td></tr>')+
      '</tbody></table></div></div></div>'+
    '<div class="card"><div class="hd"><h2>Agent 实时运行记录</h2><span class="spacer"></span><span class="note">心跳超时阈值 30 秒</span></div><div class="bd flush"><div class="tablewrap"><table><thead><tr><th>Agent ID</th><th>角色</th><th>模型</th><th>状态</th><th>启动</th><th>最近心跳</th><th>最后错误</th></tr></thead><tbody>'+(agentRows||'<tr><td colspan="7"><div class="empty">暂无真实 Agent 运行记录；启动蜂群任务后自动显示</div></td></tr>')+'</tbody></table></div></div></div>'+
    '<div class="card"><div class="hd"><h2>专家协作消息</h2><span class="spacer"></span><span class="note">最近 '+messages.length+' 条 · 总计 '+(d.message_count||0)+' 条</span></div>'+
      '<div class="bd">'+(msgs||'<div class="empty">暂时没有专家交接消息</div>')+'</div></div>'+
    (d.db_error?'<div class="card"><div class="bd"><span class="tag failed">数据库读取异常</span> '+esc(d.db_error)+'</div></div>':'');
}
async function swarmLoad(silent){
  const root=$("swarm-root"); if(!root)return;
  const relInput=$("swarm-rel"), relValue=relInput?relInput.value.trim():"";
  try{
    const d=await jget("/api/swarm/state"+(relValue?"?rel="+encodeURIComponent(relValue):""));
    SWARM_DATA=d; swarmRender();
    if(!USAGE || Date.now()-USAGE_AT>30000) loadUsage(true);
    const stamp=$("swarm-updated"); if(stamp)stamp.textContent="最近刷新："+new Date().toLocaleTimeString("zh-CN",{hour12:false});
  }catch(e){
    if(root)root.innerHTML='<div class="empty">读取蜂群状态失败：'+esc(e.message)+'</div>';
    if(!silent)toast("蜂群状态读取失败",1);
  }
}
function swarmToggleExceptions(){SWARM_EXCEPTIONS_ONLY=!SWARM_EXCEPTIONS_ONLY;swarmRender();}

function swarmTopologyCss(){
 return '<style>'+
 '.swarm-map{height:310px;position:relative;overflow:hidden;border-radius:14px;background:radial-gradient(ellipse at center,rgba(111,96,220,.12),rgba(8,13,25,.08) 70%);border:1px solid rgba(180,190,255,.10)}'+
 '.swarm-map svg{position:absolute;inset:0;width:100%;height:100%;overflow:visible}'+
 '.swarm-map line{stroke:rgba(151,143,255,.38);stroke-width:.45;stroke-dasharray:1.3 1.1;vector-effect:non-scaling-stroke}'+
 '.swarm-node{position:absolute;transform:translate(-50%,-50%);min-width:90px;padding:9px 10px;border:1px solid rgba(195,190,255,.20);border-radius:12px;background:rgba(25,31,49,.84);backdrop-filter:blur(14px);box-shadow:0 8px 26px rgba(0,0,0,.20);display:flex;flex-direction:column;align-items:center;gap:4px;text-align:center}'+
 '.swarm-node b{font-size:11px;color:var(--t1)}.swarm-node small{font-size:9px;color:var(--t2)}'+
 '.swarm-node i{width:7px;height:7px;border-radius:50%;background:#7c8296;box-shadow:0 0 0 3px rgba(124,130,150,.12)}'+
 '.swarm-node.active{border-color:rgba(117,213,180,.55);box-shadow:0 0 22px -10px rgba(75,220,170,.65),0 8px 26px rgba(0,0,0,.20)}'+
 '.swarm-node.active i{background:#63d6a8;box-shadow:0 0 0 3px rgba(99,214,168,.16),0 0 12px #63d6a8}'+
 '.swarm-node.stale{border-color:rgba(245,190,90,.65)}.swarm-node.stale i{background:#e9b85b;box-shadow:0 0 10px #e9b85b}'+
 '.swarm-node.failed{border-color:rgba(245,105,125,.65)}.swarm-node.failed i{background:#f06b80;box-shadow:0 0 10px #f06b80}'+
 '.swarm-topology .bd{padding-top:8px}'+
 '@media(max-width:700px){.swarm-map{height:260px}.swarm-node{min-width:65px;padding:7px 5px}.swarm-node b{font-size:9px}.swarm-node small{font-size:8px}}'+
 '/* ===== DACTF Workflow visual refresh · glass command deck ===== */
#flowroot{--wf-line:rgba(170,183,255,.16);--wf-glow:rgba(126,111,255,.24)}
#flowroot .flow-metrics{display:grid;grid-template-columns:repeat(5,minmax(0,1fr));gap:12px;margin:0 0 18px}
#flowroot .flow-metric{position:relative;overflow:hidden;min-height:108px;padding:15px 17px;border-radius:16px;border:1px solid rgba(191,201,255,.14);background:linear-gradient(145deg,rgba(41,48,76,.72),rgba(17,23,39,.82));box-shadow:inset 0 1px 0 rgba(255,255,255,.13),0 14px 36px -26px rgba(0,0,0,.9);backdrop-filter:blur(18px) saturate(140%)}
#flowroot .flow-metric:after{content:"";position:absolute;width:110px;height:110px;right:-42px;top:-55px;border-radius:50%;background:radial-gradient(circle,rgba(132,116,255,.22),transparent 70%);pointer-events:none}
#flowroot .flow-metric .mk{display:block;font-size:11.5px;letter-spacing:.3px;color:var(--t2)}
#flowroot .flow-metric .mv{display:block;margin-top:6px;font-size:29px;line-height:1.1;font-weight:750;letter-spacing:-.8px;font-variant-numeric:tabular-nums;color:var(--t0)}
#flowroot .flow-metric .mv.live{color:#b9adff;text-shadow:0 0 22px rgba(151,130,255,.35)}
#flowroot .flow-metric .mv.success{color:#7de4b4}
#flowroot .flow-metric .mv.danger{color:#ff9c96}
#flowroot .flow-metric small{display:block;margin-top:6px;color:var(--t3);font-size:10.5px}
#flowroot .flowbar{padding:10px 13px;border:1px solid rgba(180,193,255,.12);border-radius:13px;background:rgba(22,28,45,.56);backdrop-filter:blur(16px);margin-bottom:15px}
#flowroot .flow-live-dot{width:7px;height:7px;display:inline-block;border-radius:50%;background:#79e6b4;box-shadow:0 0 0 4px rgba(121,230,180,.12),0 0 14px rgba(121,230,180,.65)}
#flowroot .flow-refresh{cursor:pointer;color:#c5bbff;font-size:12px;padding:5px 10px;border:1px solid rgba(154,140,255,.22);border-radius:8px;background:rgba(128,111,255,.10)}
#flowroot .flow-refresh:hover{background:rgba(128,111,255,.2);border-color:rgba(154,140,255,.5)}
#flowroot .flow{grid-template-columns:repeat(5,minmax(0,1fr));gap:18px;align-items:stretch}
#flowroot .fcol{padding:13px 12px 12px;border-radius:17px;border:1px solid rgba(179,192,255,.12);background:linear-gradient(180deg,rgba(33,41,65,.52),rgba(15,21,35,.42));box-shadow:inset 0 1px 0 rgba(255,255,255,.06);min-height:100%}
#flowroot .fcolhd{display:flex;align-items:center;gap:8px;margin:0 0 12px;padding:0 1px 10px;border-bottom:1px solid rgba(183,194,255,.12);font-size:11px;letter-spacing:.8px;color:#bcb3ff}
#flowroot .fstage{padding:0;background:transparent;border:0;box-shadow:none;backdrop-filter:none}
#flowroot .fnode{padding:12px 12px 11px;margin:0 0 9px;border-radius:12px;background:linear-gradient(145deg,rgba(52,61,91,.64),rgba(24,31,49,.72));border:1px solid rgba(194,204,255,.13);box-shadow:inset 0 1px 0 rgba(255,255,255,.08),0 8px 20px -18px #000;transition:transform .18s ease,border-color .18s ease,background .18s ease}
#flowroot .fnode:hover{transform:translateY(-2px);border-color:rgba(160,146,255,.48);background:linear-gradient(145deg,rgba(67,73,115,.72),rgba(28,35,57,.82));box-shadow:0 10px 24px -18px rgba(139,121,255,.8),inset 0 1px 0 rgba(255,255,255,.12)}
#flowroot .fnode .t{font-size:12.5px;line-height:1.5;gap:8px}
#flowroot .fnode .m{font-size:11px;line-height:1.65;color:#aeb9ce}
#flowroot .fnode .n{font-size:10.5px;color:#8290aa}
#flowroot .fgrid2{grid-template-columns:1fr;gap:0}
#flowroot .fgrid2 .fnode{min-height:0;height:auto}
#flowroot .fcol:not(:last-child):after{right:-17px;top:34px;width:15px;height:1px;background:linear-gradient(90deg,rgba(157,145,255,.15),rgba(157,145,255,.7))}
#flowroot .fcol:not(:last-child):before{right:-19px;top:30px;border-left-color:#9b8cff;opacity:.8}
#flowroot .flow .dot.on{background:#78e6b2;box-shadow:0 0 0 4px rgba(120,230,178,.12),0 0 14px rgba(120,230,178,.7)}
#flowroot .flow .dot.ok{background:#8d80ff;box-shadow:0 0 0 3px rgba(141,128,255,.14)}
#flowroot .flow .dot.q{background:#f0bd72;box-shadow:0 0 0 3px rgba(240,189,114,.12)}
#flowroot .fbadge{background:rgba(142,128,255,.13);border:1px solid rgba(157,145,255,.18);color:#c9c0ff;padding:2px 7px}
#flowroot .card{border-radius:17px;border:1px solid rgba(184,196,255,.13);background:linear-gradient(145deg,rgba(32,40,62,.76),rgba(16,22,36,.82));box-shadow:inset 0 1px 0 rgba(255,255,255,.08),0 18px 46px -34px rgba(0,0,0,.9);backdrop-filter:blur(18px)}
#flowroot .card .hd{padding:16px 18px 0}
#flowroot .card .hd h2{font-size:13px;letter-spacing:.2px}
#flowroot .card .bd{padding:13px 18px 17px}
#flowroot .lanes{gap:9px}
#flowroot .lane{grid-template-columns:minmax(90px,170px) minmax(100px,1fr) 58px;gap:9px}
#flowroot .lanebar{height:15px;border:1px solid rgba(180,193,255,.12);background:rgba(255,255,255,.045)}
#flowroot .lanebar i.run{background:linear-gradient(90deg,#55dba5,#8ef0c3);box-shadow:0 0 12px rgba(85,219,165,.35)}
#flowroot .lanebar i.flag{background:linear-gradient(90deg,#7b6cff,#a89bff);box-shadow:0 0 12px rgba(123,108,255,.32)}
#flowroot .lanebar i.er{background:linear-gradient(90deg,#ee7777,#ffaaa0)}
#flowroot table th{font-size:10.5px;letter-spacing:.4px;color:#9caac2;background:rgba(12,17,29,.58)!important}
#flowroot table td{font-size:11.5px;border-bottom:1px solid rgba(180,193,255,.07)}
#flowroot table tbody tr:hover td{background:rgba(144,130,255,.055)}
@media(max-width:1280px){#flowroot .flow{grid-template-columns:repeat(3,minmax(0,1fr))}#flowroot .fcol:nth-child(3):after,#flowroot .fcol:nth-child(3):before{display:none}#flowroot .flow-metrics{grid-template-columns:repeat(3,minmax(0,1fr))}}
@media(max-width:760px){#flowroot .flow{grid-template-columns:1fr}#flowroot .flow-metrics{grid-template-columns:repeat(2,minmax(0,1fr))}#flowroot .fcol:not(:last-child):after{right:auto;left:25px;top:auto;bottom:-14px;width:1px;height:14px}#flowroot .fcol:not(:last-child):before{display:none}#flowroot .lane{grid-template-columns:minmax(68px,110px) minmax(70px,1fr) 46px}}
@media(prefers-reduced-motion:reduce){#flowroot .fnode{transition:none}}
/* Live Agent telemetry panel for workflow view */
#flowroot .flow-agent-card{margin:0 0 16px;border-color:rgba(132,151,210,.17)}
#flowroot .flow-agent-summary{display:flex;flex-wrap:wrap;gap:8px 18px;padding:0 0 12px;color:var(--t2);font-size:11px}
#flowroot .flow-agent-summary b{margin-left:4px;color:var(--t0);font-size:14px;font-variant-numeric:tabular-nums}
#flowroot .flow-agent-summary b.live{color:#7de4b4}
#flowroot .flow-agent-summary b.danger{color:#ff9c96}
#flowroot .flow-agent-empty{padding:14px;border:1px dashed rgba(180,193,255,.16);border-radius:10px;color:var(--t3);font-size:11px;background:rgba(13,19,32,.28)}
#flowroot .flow-agent-error{margin-top:10px;color:#ffaaa0}
#flowroot .flow-agent-card table td{vertical-align:middle}
@media(max-width:760px){#flowroot .flow-agent-card .tablewrap{overflow-x:auto}#flowroot .flow-agent-card table{min-width:760px}}
/* Interactive task-scoped DAG */\n#flowroot .flow-dag-card{margin:0 0 16px;border-color:rgba(150,135,255,.25)}\n#flowroot .flow-dag-task{padding:12px 0;border-bottom:1px solid rgba(170,180,230,.09)}\n#flowroot .flow-dag-task:last-of-type{border-bottom:0}\n#flowroot .flow-dag-taskhead{display:flex;justify-content:space-between;gap:12px;color:var(--t2);font-size:10px;margin-bottom:10px}\n#flowroot .flow-dag-lane{display:flex;align-items:center;gap:8px;min-width:760px}\n#flowroot .flow-dag-stage{display:flex;flex:1;flex-direction:column;gap:6px;min-width:112px}\n#flowroot .flow-dag-stage.flow-dag-parallel{flex:1.35}\n#flowroot .flow-dag-lane>i{font-style:normal;color:rgba(164,150,255,.75);font-size:17px}\n#flowroot .flow-dag-node{display:flex;align-items:center;gap:7px;text-align:left;padding:8px 9px;border:1px solid rgba(167,163,230,.20);border-radius:9px;background:rgba(24,30,49,.72);color:var(--t1);cursor:pointer;min-width:0}\n#flowroot .flow-dag-node b{font-size:10px;white-space:nowrap}\n#flowroot .flow-dag-node small{margin-left:auto;color:var(--t3);font-size:9px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}\n#flowroot .flow-dag-dot{width:7px;height:7px;flex:0 0 7px;border-radius:50%;background:#85899b}\n#flowroot .flow-dag-node.running .flow-dag-dot{background:#70e1b0;box-shadow:0 0 10px #70e1b0}\n#flowroot .flow-dag-node.failed .flow-dag-dot,#flowroot .flow-dag-node.stale .flow-dag-dot{background:#ff938d}\n#flowroot .flow-dag-node.succeeded .flow-dag-dot{background:#8e9cff}\n#flowroot .flow-dag-node:hover{border-color:rgba(163,147,255,.65);transform:translateY(-1px)}\n#flowroot .flow-dag-missing{padding:8px;border:1px dashed rgba(160,170,210,.14);border-radius:8px;color:var(--t3);font-size:9px;text-align:center}\n#flowroot .flow-dag-detail{display:flex;flex-wrap:wrap;align-items:center;gap:8px 16px;padding:12px;margin-top:10px;border:1px solid rgba(145,132,255,.25);border-radius:10px;background:rgba(45,40,82,.18);font-size:10px;color:var(--t2)}\n#flowroot .flow-dag-detail b{color:var(--t0)}#flowroot .flow-dag-error{color:#ffaaa0}\n#flowroot .flow-dag-legend{margin-top:10px;color:var(--t3);font-size:9px}\n@media(max-width:800px){#flowroot .flow-dag-card .bd{overflow-x:auto}#flowroot .flow-dag-lane{min-width:760px}}\n#flowroot .flow-message-card{margin:0 0 16px;border-color:rgba(111,180,220,.18)}
#flowroot .flow-message-list{display:flex;flex-direction:column;gap:8px}
#flowroot .flow-message-item{display:grid;grid-template-columns:100px 70px minmax(90px,150px) auto;gap:6px 10px;align-items:center;padding:10px 12px;border:1px solid rgba(155,178,218,.12);border-radius:10px;background:rgba(15,24,39,.38)}
#flowroot .flow-message-time,#flowroot .flow-message-item small{font-size:9px;color:var(--t3);font-variant-numeric:tabular-nums}
#flowroot .flow-message-kind{font-size:9px;color:#b5a8ff;border:1px solid rgba(160,140,255,.2);border-radius:5px;padding:3px 5px;width:max-content}
#flowroot .flow-message-item b{font-size:10px;color:var(--t1);overflow:hidden;text-overflow:ellipsis}
#flowroot .flow-message-arrow{font-size:9px;color:var(--t3)}
#flowroot .flow-message-item p{grid-column:1/-1;margin:2px 0 0;white-space:pre-wrap;overflow-wrap:anywhere;color:var(--t2);font-size:10px;line-height:1.6}
#flowroot .flow-message-item small{grid-column:1/-1}
@media(max-width:620px){#flowroot .flow-message-item{grid-template-columns:1fr 1fr}#flowroot .flow-message-arrow{justify-self:end}}
</style>';
}
function viewSwarm(){
  setTimeout(()=>swarmLoad(true),0);
  return swarmTopologyCss()+'<div class="card"><div class="bd"><div class="row">'+
    '<label for="swarm-rel">题目范围</label><input id="swarm-rel" placeholder="留空查看全部；也可输入题目相对路径或 task_id" style="flex:1;min-width:220px">'+
    '<button class="primary" onclick="swarmLoad(false)">应用筛选</button><span class="note" id="swarm-updated">等待刷新</span></div>'+
    '<div class="note" style="margin-top:8px">只读监控：本页不会启动 Agent、访问比赛平台或提交 Flag。</div></div></div>'+
    '<div id="swarm-root"><div class="empty">正在读取蜂群状态…</div></div>';
}

function viewRoles(){
  return '<div class="roles">'+S.agents.map((a,i)=>`<div class="role">
    <div class="top"><div class="av">${i+1}</div>
      <div style="flex:1"><h3>${esc(a.cn)}</h3><div class="rid">${esc(a.role)}</div></div>
      <span class="tag ${a.output_exists?"ok":""}">${a.output_exists?"已产出":"无产物"}</span></div>
    <p>${esc(a.duty)}</p>
    <div class="kv">
      <span class="k">写权限</span><span class="v">${esc(a.perm)}</span>
      <span class="k">产物</span><span class="v">${esc(a.output)}</span>
      <span class="k">更新时间</span><span class="v">${esc(a.output_mtime||"—")}</span>
    </div></div>`).join("")+'</div>';
}

function pipeVerdict(name, v){
  const msg = v==='real' ? '确认这个 flag 是真的？' : '标记为诱饵（假 flag）？';
  if(!confirm(msg+'\n\n'+name)) return;
  jpost('/api/pipe/verdict',{name:name,verdict:v}).then(d=>{
    if(d&&d.ok){ toast(v==='real'?'已确认为真实 flag':'已标记为诱饵'); pipeLoad(true); if(typeof flowLoad==='function') try{flowLoad()}catch(e){} }
    else toast('操作失败：'+((d&&d.error)||'未知'));
  }).catch(e=>toast('操作失败：'+e.message));
}
function viewRuns(){
  if(!PIPE_S) pipeLoad();
  const q=((PIPE_S&&PIPE_S.queue)||[]).slice().sort((a,b)=>String(b.started||b.created||'').localeCompare(String(a.started||a.created||'')));
  const dur=(r)=>{
    if(!r.started) return '—';
    const a=new Date(String(r.started).replace(' ','T')), b=r.finished?new Date(String(r.finished).replace(' ','T')):null;
    if(!b) return '进行中';
    const s=Math.max(0,Math.round((b-a)/1000));
    return s<60? s+'s' : Math.floor(s/60)+'m'+(s%60)+'s';
  };
  const rows=q.map(r=>'<tr>'+
    '<td>'+esc(r.name)+'</td>'+
    '<td class="mono">'+esc(r.agent||'')+'</td>'+
    '<td>'+esc(r.category||'')+'</td>'+
    '<td class="mono">'+(r.session?'<a href="javascript:void(0)" onclick="showSess(\''+esc(r.session)+'\')">'+esc(r.session.slice(-8))+'</a>':'—')+'</td>'+
    '<td class="mono">'+esc((r.started||'—').slice(5,19))+'</td>'+
    '<td class="mono">'+dur(r)+'</td>'+
    '<td style="min-width:132px">'+(function(){
        const g=r.prog||{}; const pc=Math.max(0,Math.min(100,g.pct||0));
        const cls=g.over?' over':(g.wait?' wait':'');
        const txt=g.wait?'排队中':(r.status==='running'?((g.el||0)+'s / '+(g.budget||0)+'s · '+pc+'%'+(g.over?' 超预算':' · 剩 '+(g.eta||0)+'s')):(r.status==='failed'?'失败 · '+(g.el||0)+'s':(g.el?'完成 · '+g.el+'s':'—')));
        return '<div class="pg'+cls+'"><i style="width:'+Math.max(2,pc)+'%"></i></div><div class="pgt">'+txt+'</div>';
      })()+'</td>'+
    '<td><span class="tag '+(r.status==='flag'?'ok':r.status==='failed'?'bad':r.status==='running'?'run':'')+'">'+esc(r.status)+'</span>'+
      (r.suspect===2?' <span class="tag warn" title="'+esc(r.suspect_reason||'')+'">诱饵?</span>':r.suspect===1?' <span class="tag" title="'+esc(r.suspect_reason||'')+'">待确认</span>':r.suspect===3?' <span class="tag bad" title="'+esc(r.suspect_reason||'')+'">已判假</span>':'')+'</td>'+
    '<td class="mono">'+(r.flag?'<a href="javascript:void(0)" onclick="cp(\''+esc(r.flag)+'\')">'+esc(r.flag)+'</a>':'—')+
      (r.flag?' <a class="mini" href="javascript:void(0)" onclick="pipeVerdict(\''+esc(r.name)+'\',\'real\')">真</a> <a class="mini" href="javascript:void(0)" onclick="pipeVerdict(\''+esc(r.name)+'\',\'fake\')">假</a>':'')+'</td>'+
    '<td class="mono ellip" title="'+esc(r.log||'')+'">'+(r.log?'<a href="javascript:void(0)" onclick="pipeLog(\''+esc(r.log)+'\')">日志</a>':'—')+'</td>'+
  '</tr>').join('');
  return '<div class="card"><div class="hd"><h2>解题任务</h2><span class="spacer"></span>'+
      '<span class="note">'+q.length+' 条 · 出旗 '+q.filter(r=>r.status==='flag').length+' · 失败 '+q.filter(r=>r.status==='failed').length+'</span></div>'+
    '<div class="bd flush" style="overflow:auto"><table><thead><tr><th>题</th><th>领域</th><th>分类</th><th>会话</th><th>开始</th><th>耗时</th><th>进度</th><th>状态</th><th>flag</th><th>日志</th></tr></thead><tbody>'+
    (rows||'<tr><td colspan="10"><div class="empty">还没有解题任务。去「流水线」投一道题。</div></td></tr>')+'</tbody></table></div></div>'+
    '<details class="demo"><summary>考核工程（演示）的真实并发证据 · '+S.runs.length+' 条</summary>'+viewRunsDemo()+'</details>';
}
function viewRunsDemo(){
  return `<div class="card">
    <div class="hd"><h2>任务板</h2><span class="spacer"></span>
      <span class="note">共 ${S.runs.length} 条 · ${new Set(S.runs.map(r=>r.run_id)).size} 个 run</span></div>
    <div class="bd flush" style="overflow:auto"><table>
      <thead><tr><th>run</th><th>task</th><th>角色</th><th>状态</th><th>开始</th><th>用时</th><th>输出</th><th>日志</th></tr></thead>
      <tbody>${S.runs.length?S.runs.map(r=>`<tr>
        <td class="mono">${esc(r.run_id)}</td><td class="mono">${esc(r.task_id)}</td><td>${esc(r.role)}</td>
        <td><span class="st ${esc(r.status)}">${esc(r.status)}</span></td>
        <td class="mono">${r.started_at?esc(r.started_at.slice(5,19).replace("T"," ")):"—"}</td>
        <td class="num mono">${fmtDur(r)}</td>
        <td class="mono ellip" title="${esc(r.output_path||"")}">${esc((r.output_path||"").replace(/\\/g,"/"))}</td>
        <td class="mono ellip" title="${esc(r.log_path||"")}">${esc((r.log_path||"").replace(/\\/g,"/"))}</td></tr>`).join(""):
        '<tr><td colspan="8"><div class="empty">无记录</div></td></tr>'}</tbody></table></div>
  </div>
  <div class="card">
    <div class="hd"><h2>重叠任务对</h2><span class="spacer"></span><span class="note">tools/board.py overlaps 同源</span></div>
    <div class="bd">${S.overlaps.length?S.overlaps.map(o=>`<div style="padding:10px 0;border-bottom:1px solid var(--border)">
      <b>${esc(o.a)} × ${esc(o.b)}</b> <span class="tag ok">${o.sec}s</span>
      <span class="note mono" style="float:right">${o.start} → ${o.end}</span>
      <div class="mono" style="font-size:11px;color:var(--t3);margin-top:4px">${esc(o.log_a)} ｜ ${esc(o.log_b)}</div></div>`).join(""):
      '<div class="empty">暂无重叠</div>'}</div></div>`;
}

function viewEvidence(){
  return `<div class="card"><div class="hd"><h2>证据与产物</h2><span class="spacer"></span>
    <span class="note">点左侧文件名预览</span></div>
    <div class="bd flush"><div class="split">
      <div class="flist" id="flist">${FILES.map(([p,n])=>
        `<div class="f ${p===curFile?"on":""}" data-p="${p}" onclick="openFile('${p}')"><b>${esc(p.split("/").pop())}</b><span>${esc(n)}</span></div>`).join("")}</div>
      <div><pre class="doc" id="doc">载入中…</pre></div>
    </div></div></div>`;
}

function viewConsole(){
  const groups={};S.actions.forEach(a=>{(groups[a.group]=groups[a.group]||[]).push(a)});
  return `<div class="card"><div class="hd"><h2>派单</h2><span class="spacer"></span>
      <span class="note">执行走 tools/runner.py，记录写 .board.db</span></div>
    <div class="bd">${Object.entries(groups).map(([g,list])=>`
      <div style="margin-bottom:16px"><div class="note" style="margin-bottom:8px">${esc(g)}</div>
      <div class="agrid">${list.map(a=>`<button class="act" onclick="run('${a.id}')">
        <span class="t">${esc(a.title)}</span><span class="s">${esc(a.sub)}</span></button>`).join("")}</div></div>`).join("")}
      <div class="row"><button class="danger" onclick="stopJob()" ${""}${running?"":"disabled"}>停止当前任务</button>
      <span class="note" id="jobline">${running?("运行中："+esc(S.job.id||"")):"空闲"}</span></div>
    </div></div>
  <div class="card"><div class="hd"><h2>实时输出</h2><span class="spacer"></span><span class="note" id="exitline"></span></div>
    <div class="bd flush"><pre class="term" id="term">等待执行…</pre></div></div>`;
}

function viewSettings(){
  const k=S.key;
  const MM=MODELS||{providers:{},current:S.model};
  const MOpts=[];
  for(const pv in MM.providers){ for(const mm of MM.providers[pv]) MOpts.push([pv+"/"+mm, mm, pv]); }
  const mcur=MM.current||S.model;
  const msel=MOpts.length?MOpts.map(o=>`<option value="${esc(o[0])}" ${o[0]===mcur?"selected":""}>${esc(o[1])} — ${esc(o[2])}</option>`).join(""):`<option value="${esc(mcur)}">${esc(mcur)}</option>`;
  return `<div class="card"><div class="hd"><h2>题目目录</h2><span class="spacer"></span>
      <span class="note">投递的题只扫这里</span></div>
    <div class="bd" style="display:grid;gap:10px;max-width:720px">
      <input id="inboxpath" value="${esc((PIPE_S&&PIPE_S.inbox)||'')}" placeholder="D:\\ctf\\inbox" spellcheck="false" style="font-family:var(--mono)">
      <div class="row"><button class="primary" onclick="pipeInboxSave()">保存目录</button>
        <span class="note">改完立即生效；目录不存在会自动建。</span></div>
    </div></div>`+
  `<div class="card"><div class="hd"><h2>模型</h2></div>
    <div class="bd" style="display:grid;gap:14px;max-width:720px">
      <div><label>流水线与对话使用的模型</label>
        <select id="mdlsel">${msel}</select></div>
      <div class="row"><button class="primary" onclick="pickModel($('mdlsel').value)">应用这个模型</button>
        <button onclick="loadModels()">重新读取</button>
        <span class="note">${MOpts.length?("可选 "+MOpts.length+" 个"):"没读到 provider"}</span></div>
      <div class="note" style="line-height:1.7">
        · 换的是<b>流水线与对话</b>用的模型，写进 <span class="mono">console.json</span>，不改现场 <span class="mono">opencode.json</span>。<br>
        · 只列出该现场 <span class="mono">opencode.json</span> 里真实声明的 provider / 模型；下道题生效，正在跑的题不受影响。
      </div>
      <div><label>自己输入（调用方/模型）</label>
        <div class="row"><input id="mdlfree" placeholder="例如 aliyun/deepseek-v4.1-flash-1017 或 deepseek/deepseek-chat" style="flex:1" spellcheck="false">
          <button class="primary" onclick="pickFreeModel()">用这个</button></div>
        <div class="note">provider 必须先在下面的「调用方」里存在，否则派单会回退到默认模型。</div>
      </div>
    </div></div>`+
  `<div class="card"><div class="hd"><h2>调用方（provider）</h2><span class="note">写入现场 opencode.json，自动备份 .bak</span></div>
    <div class="bd" style="display:grid;gap:12px;max-width:720px">
      <div class="row" style="gap:12px">
        <div style="flex:1"><label>名称</label><input id="pvname" placeholder="如 aliyun / deepseek / myapi" spellcheck="false"></div>
        <div style="flex:2"><label>baseURL</label><input id="pvbase" placeholder="https://api.example.com/v1" spellcheck="false"></div>
      </div>
      <div><label>API Key</label><input id="pvkey" type="password" placeholder="sk-… / sk-ws-…（留空则先不写）" autocomplete="off" spellcheck="false"></div>
      <div><label>模型列表（逗号分隔）</label><input id="pvmodels" placeholder="deepseek-chat, deepseek-reasoner" spellcheck="false"></div>
      <div class="row"><button class="primary" onclick="saveProvider()">写入 opencode.json</button>
        <span class="note">写的是 openai-compatible 协议；写完回上面「模型」卡刷新就能选到</span></div>
    </div></div>`+
  `<div class="card"><div class="hd"><h2>模型与 Key</h2></div>
    <div class="bd" style="display:grid;gap:16px;max-width:720px">
      <div class="row"><span class="tag ${k.configured?"ok":""}">${k.configured?"已配置":"未配置"}</span>
        <span class="mono">${esc(S.model)}</span>${k.configured?'<span class="note">来源 '+esc(k.provider)+" "+esc(k.prefix)+'</span>':""}</div>
      <div><label>写到哪个调用方</label>
        <select id="keypv"><option value="">自动判断（按 Key 前缀）</option>
          ${Object.keys(MM.providers).map(pv=>`<option value="${esc(pv)}">${esc(pv)}</option>`).join("")}</select></div>
      <div><label>API Key</label><input type="password" id="keyinput" placeholder="粘贴 API Key：sk-…（百炼以 sk-ws- 开头的会自动切 provider）" autocomplete="off" spellcheck="false"></div>
      <div class="row"><button class="primary" onclick="saveKey()">保存 Key</button>
        <button onclick="localKey()">用本机已有 Key</button>
        <button class="danger" onclick="clearKey()">清空 Key（外发前）</button></div>
      <div class="note" style="line-height:1.7">
        · 本项目文档里的模型是 <span class="mono">deepseek/deepseek-chat</span>；用百炼 Key 会切到 <span class="mono">aliyun/deepseek-v4.1-flash-1017</span>。<br>
        · 保存前原文件会自动备份成 <span class="mono">opencode.json.bak</span>，注释不会被 json 重排破坏。<br>
        · 这份副本里有你的 Key，就别从这个目录直接打包外发。
      </div>
    </div></div>
  <div class="card"><div class="hd"><h2>工程</h2></div>
    <div class="bd" style="display:grid;gap:8px;font-size:13px">
      <div class="row"><span class="note" style="width:88px">根目录</span><span class="mono">${esc(S.root)}</span></div>
      <div class="row"><span class="note" style="width:88px">当前时间</span><span class="mono">${esc(S.now)}</span></div>
      <div class="row"><span class="note" style="width:88px">产物登记</span><span class="mono">${S.artifacts.length} 条</span></div>
      <div class="row"><span class="note" style="width:88px">任务板</span><span class="mono">${S.runs.length} 任务 / ${new Set(S.runs.map(r=>r.run_id)).size} 次运行 / ${new Set(S.runs.map(r=>r.role)).size} 角色</span></div>
    </div></div>
  <div class="card"><div class="hd"><h2>快速校验</h2><span class="note">只读命令，不改产物</span></div>
    <div class="bd" style="display:grid;gap:14px">
      <div class="row">
        <button onclick="go('evidence')">证据逐行回查 38 条</button>
        <button onclick="go('selfcheck')">工程自检 21 项</button>
        <button onclick="go('overlaps')">重算并发重叠</button>
      </div>
      <div class="kv" style="display:grid;grid-template-columns:104px 1fr;gap:6px 12px;font-size:12px">
        <span class="note">运行契约</span><span>单任务互斥；产物同路径不同哈希一律拒收；<span class="mono">finished_at</span> 只填一次</span>
        <span class="note">完成条件</span><span>复验 <span class="mono">final_verdict=pass</span> 且 <span class="mono">findings_recheck</span> 全 <span class="mono">closed</span></span>
      </div>
    </div></div>
  <div class="card"><div class="hd"><h2>服务与接口</h2><span class="note">本地只读端口，不对外监听</span></div>
    <div class="bd" style="display:grid;gap:10px;font-size:13px">
      <div class="row"><span class="note" style="width:88px">监听</span><span class="mono">http://${esc(S.sys.host)}:${S.sys.port}</span>
        <span class="note">Python ${esc(S.sys.python)}</span><span class="note">启动于 ${esc(S.sys.started)}</span></div>
      <div class="kv" style="display:grid;grid-template-columns:150px 1fr;gap:5px 12px;font-size:12px;margin-top:2px">
        <span class="mono">GET /api/state</span><span class="note">角色、任务板、重叠对、产物、动作清单</span>
        <span class="mono">GET /api/output?since=N</span><span class="note">实时输出增量</span>
        <span class="mono">GET /api/preview?path=</span><span class="note">白名单内文件预览</span>
        <span class="mono">POST /api/run</span><span class="note">派单，单任务互斥</span>
        <span class="mono">POST /api/stop</span><span class="note">taskkill /T /F 整棵进程树</span>
        <span class="mono">POST /api/key · key_local · key_clear</span><span class="note">改 Key，写前自动备份 .bak</span>
      </div>
    </div></div>`;
}

const ROUTES={flow:["工作流","/flow",viewFlow],dashboard:["概览","/dashboard",viewDashboard],swarm:["蜂群指挥中心","/swarm",viewSwarm],experts:["专家","/experts",viewExperts],pipe:["流水线","/pipe",viewPipe],
  roles:["角色","/roles",viewRoles],runs:["任务","/runs",viewRuns],
  evidence:["证据","/evidence",viewEvidence],console:["执行","/console",viewConsole],
  usage:["用量","/usage",viewUsage],
  settings:["设置","/settings",viewSettings]};

function go(x){ if(ROUTES[x]){ location.hash="#/"+x; return } else { run(x) } }

let CTPAGE='';
let LASTH="", SCROLLY=0, SCROLLW=0;
function scrollBox(){ return document.querySelector(".content"); }
function snapY(){
  const c=scrollBox(); SCROLLY=c?c.scrollTop:0; SCROLLW=window.scrollY||0;
  return SCROLLY;
}
function keepY(y){
  const put=function(){ const c=scrollBox(); if(c&&y){ c.scrollTop=y; } if(SCROLLW) window.scrollTo(0,SCROLLW); };
  put(); requestAnimationFrame(put); setTimeout(put,60); setTimeout(put,180);
}
function render(){
  if(!S) return;
  const h=(location.hash||"#/dashboard").replace(/^#\/?/,"").split("?")[0]||"dashboard";
  const r=ROUTES[h]; const v=document.getElementById("view");
  if(!r||!v) return;
  const y=snapY();
  v.innerHTML=r[2]();
  if(y) keepY(y);
}
function route(){
  if((location.hash||"").indexOf("settings")>=0){ if(!MODELS) loadModels(); if(!PIPE_S) pipeLoad(); }
  CTPAGE=(location.hash||"#/dashboard").replace(/^#\/?/,"").split("?")[0]||"dashboard";
  let h=(location.hash||"#/dashboard").replace(/^#\/?/,"")||"dashboard";
  if(!ROUTES[h])h="dashboard";
  if(!S)return;
  const samePage=(h===LASTH); LASTH=h;
  const keep= samePage ? snapY() : 0;
  const [title,crumb,fn]=ROUTES[h];
  // 同页刷新：不重建整页（否则滚动位置、输入内容、终端滚动全被冲掉），只回调本页的取数函数
  // 若当前页面还停在「正在读取现场…」占位，必须走整页渲染，不能走同页回调
  const placeholder = document.querySelector(".content [data-ph]");
  const hasLocal = (h==="flow" && document.getElementById("flowroot")) ||
                   (h==="pipe" && document.getElementById("piperoot")) ||
                   (h!=="flow" && h!=="pipe");
  const localOk = hasLocal && !placeholder;
  if(samePage && localOk && document.getElementById("view")){
    if(h==="flow"){ FLOWT=0; flowTick(); }
    else if(h==="pipe"){ pipeLoad(); pipePoll(); lvTick(); }
    else if(h==="attach"){ if(typeof CTFSEL!=="undefined" && CTFSEL) chalReload(CTFSEL); else if(CTFSEL!==undefined) ctfLoad(true); }
    else if(h==="chat"){ if(typeof psessRefresh==="function") psessRefresh(); }
    else if(h==="usage"){ loadUsage(true); }
    else if(h==="experts"){ loadExperts(true); }
    else if(h==="swarm"){ swarmLoad(true); }
    return;
  }
  if(h==="flow"){ FLOWT=0; flowTick(); }
  $("ptitle").textContent="CTF 控制台";
  $("pcrumb").textContent=title+" · "+((typeof CTF!=="undefined"&&CTF&&CTF.root)?CTF.root:S.root);
  document.querySelectorAll(".nav a").forEach(a=>a.classList.toggle("on",a.dataset.r===h));
  const v=$("view");
  const ae=document.activeElement;
  if(samePage && ae && /^(INPUT|TEXTAREA|SELECT)$/.test(ae.tagName) && v.contains(ae)){
    keepY(keep);
    if(h==="pipe"){ lvTick(); }
    return;
  }
  v.innerHTML=fn();
  const meta=PAGEMETA[h]||[title,""];
  v.insertAdjacentHTML("afterbegin",'<div class="pagehd"><div><h2 class="ptitle">'+esc(meta[0])+'</h2>'+
    (meta[1]?'<div class="pdesc">'+esc(meta[1])+'</div>':'')+'</div><div class="pextra" id="pextra"></div></div>');
  if(h==="evidence")openFile(curFile,true);
  if(h==="console"){renderTerm();if(running)poll()}
  if(h==="pipe"){ if(PIPERENDER){PIPERENDER=false} else {pipeLoad();pipePoll()} lvTick(); }
  if(keep) keepY(keep);
}
window.addEventListener("hashchange",route);
setInterval(function(){ if(CTPAGE==="swarm") swarmLoad(true); },5000);

async function jget(u){const r=await fetch(u);return r.json()}
async function jpost(u,b){const r=await fetch(u,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(b||{})});return r.json()}

async function refresh(manual){
  try{S=await jget("/api/state")}catch(e){toast("连不上本地服务",1);return}
  running=S.job.running;
  $("modelpill").textContent=S.model;
  $("modelpill").style.cursor="pointer";
  $("modelpill").title="点击换模型";
  $("modelpill").onclick=function(){go("settings")};
  $("footmodel").textContent=S.model;
  $("dot").className="dot"+(running?" on":"");
  $("jobstate").textContent=running?("运行中 "+(S.job.id||"")):"空闲";
  route();
  if(manual)toast("已刷新");
}

async function openFile(p,silent){
  curFile=p;
  document.querySelectorAll(".flist .f").forEach(f=>f.classList.toggle("on",f.dataset.p===p));
  const d=await jget("/api/preview?path="+encodeURIComponent(p));
  const el=$("doc");if(!el)return;
  el.textContent=d.error?("× "+d.error):d.text;
  if(!silent)el.scrollTop=0;
}

function renderTerm(){const t=$("term");if(!t)return;t.classList.toggle("idle",!running);t.textContent=TXT.join("\n");t.scrollTop=t.scrollHeight}
let TXT=["等待执行…"];

async function poll(){
  const d=await jget("/api/output?since="+since);
  if(d.lines.length){since=d.next;TXT=TXT.concat(d.lines);if(TXT.length>1&&TXT[0]==="等待执行…")TXT=TXT.slice(1);
    renderTerm();}
  const el=$("exitline");if(el)el.textContent=(d.exit!==null&&d.exit!==undefined)?("退出码 "+d.exit):"";
  if(d.running){pollTimer=setTimeout(poll,900)}else{running=false;refresh()}
}

async function run(id){
  const r=await jpost("/api/run",{action:id});
  if(!r.ok){toast(r.msg,1);return}
  toast(r.msg);
  TXT=[];since=0;running=true;
  if(location.hash!=="#/console")location.hash="#/console";else{renderTerm();poll()}
  setTimeout(poll,500);
}
async function stopJob(){const r=await jpost("/api/stop",{});toast((r.ok?"":"失败：")+r.msg,!r.ok)}
function loadModels(){
  jget("/api/models").then(d=>{ if(d&&d.ok){ MODELS={providers:d.providers||{},current:d.current||""}; if(CTPAGE==="settings") render(); } });
}
async function pickFreeModel(){
  const v=(($("mdlfree")||{}).value||"").trim();
  if(!v||v.indexOf("/")<0){ toast("要写成 provider/model",1); return; }
  pickModel(v);
}
async function pipeInboxSave(){
  const el=document.getElementById('inboxpath'); if(!el) return;
  jpost('/api/pipe/inbox',{path:el.value}).then(d=>{
    if(d.ok){ toast('题目目录已改为 '+(d.inbox||''),0); PIPE_S=null; route(); }
    else toast(d.msg||'改不了',1);
  }).catch(e=>toast('改不了：'+e.message,1));
}
async function saveProvider(){
  const body={name:(($("pvname")||{}).value||"").trim(),
              baseURL:(($("pvbase")||{}).value||"").trim(),
              apiKey:(($("pvkey")||{}).value||"").trim(),
              models:(($("pvmodels")||{}).value||"").trim()};
  if(!body.name||!body.baseURL||!body.models){ toast("名称 / baseURL / 模型都要填",1); return; }
  const d=await jpost("/api/provider",body);
  toast((d.ok?"":"× ")+(d.msg||""),!d.ok);
  if(d.ok){ MODELS=null; loadModels(); }
}
async function pickModel(m){
  if(!m) return;
  const d=await jpost("/api/model",{model:m});
  if(!d.ok){ toast(d.msg||"切换失败",1); return; }
  MODELS=null; toast("已切到 "+d.model+(d.warning?("（"+d.warning+"）"):""),0); await refresh(); if(CTPAGE==="settings"){ loadModels(); }
}
async function saveKey(){const pv=($("keypv")||{}).value||"";const r=await jpost("/api/key",{key:($("keyinput")||{}).value||"",provider:pv});
  toast((r.ok?"":"× ")+r.msg,!r.ok);refresh()}
async function localKey(){const r=await jpost("/api/key_local",{});toast((r.ok?"":"× ")+r.msg,!r.ok);refresh()}
async function clearKey(){const r=await jpost("/api/key_clear",{});toast((r.ok?"":"× ")+r.msg,!r.ok);refresh()}

setInterval(function(){
  if(document.hidden) return;
  if(typeof CTPAGE!=="undefined" && CTPAGE==="usage") loadUsage(true);
  else refresh();
}, 60000);

$("theme").onclick=()=>{const cur=document.documentElement.getAttribute("data-theme");
  const next=cur==="dark"?"light":"dark";
  document.documentElement.setAttribute("data-theme",next);
  document.documentElement.style.colorScheme=next;
  try{localStorage.setItem('ac-theme',next)}catch(e){}}

/* ===================== 用量 ===================== */
let USAGE=null, USAGE_AT=0;
function tu(n){n=n||0;if(n>=1e9)return (n/1e9).toFixed(2)+"B";if(n>=1e6)return (n/1e6).toFixed(2)+"M";if(n>=1e3)return (n/1e3).toFixed(1)+"k";return String(n);}
function money(n){n=n||0;return "¥"+n.toFixed(4);}
function loadUsage(force){
  const usc=(USAGE&&USAGE.view&&USAGE.view.scope)||"console";
  jget("/api/usage?scope="+encodeURIComponent(usc)+(force?"&force=1":"")).then(d=>{
    if(d&&d.ok){USAGE=d;USAGE_AT=Date.now();if(CTPAGE==="usage")render();else if(CTPAGE==="swarm")swarmRender();}
    else if(d) toast(d.msg||"读不到用量",1);
  });
}
function usageHtml(){
  if(!USAGE) return `<div class="card"><div class="bd note">正在读 opencode.db…</div></div>`;
  const u=USAGE, v=u.view||{}, b=v.block||{}, o=v.other||{};
  const sc=v.scope||"console";
  const isC=sc==="console";
  const mx=Math.max(1,...(v.days||[]).map(d=>d.total));
  const bars=(v.days||[]).map(d=>{
    const w=d.total?Math.max(2,Math.round(d.total*100/mx)):0;
    return `<div class="brow" title="${esc(d.day)} · ${tu(d.total)} token · 约 ${money(d.est)}">
    <span class="bl">${esc(d.day)}</span>
    <div class="bar ${d.total?'':'zero'}"><i class="fill" style="width:${w}%"></i></div>
    <span class="bv">${d.total?tu(d.total):"—"}</span></div>`;}).join("");
  const mm=(v.by_model||[]).map(m=>`<tr>
    <td class="mono ellip" title="${esc(m.model)}">${esc(m.model)}</td>
    <td>${m.sessions}</td>
    <td class="mono">${tu(m.in)}</td>
    <td class="mono">${tu(m.out)}</td>
    <td class="mono">${tu(m.cache_r)}</td>
    <td class="mono pz"><span>${m.p_in}</span><i>/</i><span>${m.p_cache}</span><i>/</i><span>${m.p_out}</span></td>
    <td class="mono">${money(m.est)}</td></tr>`).join("")
    ||`<tr><td colspan="7" class="note">没有记录。</td></tr>`;
  const rr=(v.recent||[]).map(r=>`<tr><td class="ellip" title="${esc(r.title)}">${esc(r.title||'(无标题)')}</td>
    <td class="mono">${esc(r.agent)}</td><td class="mono ellip" title="${esc(r.model)}">${esc(r.model)}</td>
    <td class="mono">${tu(r.total)}</td><td class="mono">${money(r.est)}</td>
    <td class="mono">${esc(r.at)}</td></tr>`).join("")
    ||`<tr><td colspan="6" class="note">没有记录。</td></tr>`;
  const td=b.today||{}, wk=b.week||{};
  return `<div class="card"><div class="hd"><h2>用量与费用</h2><span class="spacer"></span>
      <div class="pillbar" style="margin:0">
        <span class="mini ${isC?'on':''}" onclick="setScope('console')">本控制台</span>
        <span class="mini ${isC?'':'on'}" onclick="setScope('all')">全部历史</span>
      </div><span class="note">上次 ${esc(u.at)}</span></div>
    <div class="bd" style="padding-top:0"><span class="note">${isC
      ? '只算这台控制台起的会话（流水线 / 对话）。全部历史另计 '+tu(o.total)+'，那是课堂 CTF 与其它项目的量。'
      : 'opencode 里的全部会话，含课堂 CTF、Blender 等历史项目。'}</span></div></div>
    <div class="stats">
      <div class="stat"><span class="ico">${icon("M12 3v18M6 8l6-5 6 5")}</span><div class="k">${isC?'本控制台':'全部'} token</div>
        <div class="v">${tu(b.total)}</div><div class="hint">输出 ${tu(b.out)} · 缓存读 ${tu(b.cache_r)}</div></div>
      <div class="stat"><span class="ico">${icon("M4 6h16v12H4z")}</span><div class="k">估算费用</div>
        <div class="v">${money(b.est)}</div><div class="hint">今日 ${money(td.est)} · 近 7 天 ${money(wk.est)}</div></div>
      <div class="stat"><span class="ico">${icon("M3 17l6-6 4 4 8-8")}</span><div class="k">会话数</div>
        <div class="v">${b.sessions||0}</div><div class="hint">今日 ${td.sessions||0} 个 · 近 7 天 ${wk.sessions||0} 个</div></div>
      <div class="stat"><span class="ico">${icon("M12 2l9 5v10l-9 5-9-5V7z")}</span><div class="k">时间跨度</div>
        <div class="v" style="font-size:18px">${esc(b.from||"—")} → ${esc(b.to||"—")}</div>
        <div class="hint">共 ${b.sessions||0} 个会话</div></div>
    </div>
    <div class="grid2">
      <div class="card"><div class="hd"><h2>近 14 天</h2><span class="spacer"></span>
        <span class="note">${money((v.days||[]).reduce((a,x)=>a+(x.est||0),0))}</span></div>
        <div class="bd" style="padding-top:6px">${bars||'<span class="note">没有数据。</span>'}</div></div>
      <div class="card"><div class="hd"><h2>费用构成</h2><span class="spacer"></span>
        <span class="note">¥ ${(b.total?b.est*1e6/b.total:0).toFixed(2)} / 百万 token</span></div>
        <div class="bd" style="padding-top:8px">
        <div class="kvz">
          <span>输入 token</span><b class="mono">${tu(b.in)}</b>
          <span>缓存读 token</span><b class="mono">${tu(b.cache_r)}</b>
          <span>输出 token</span><b class="mono">${tu(b.out)}</b>
          <span>推理 token</span><b class="mono">${tu(b.reason)}</b>
          <span>opencode 记账</span><b class="mono">${money(b.cost)}</b>
          <span>按价目表估算</span><b class="mono">${money(b.est)}</b>
          <span>平均每个会话</span><b class="mono">${b.sessions?money(b.est/b.sessions):"—"}</b>
          <span>平均每百万 token</span><b class="mono">${b.total?money(b.est*1e6/b.total):"—"}</b>
        </div>
        <div class="note" style="margin-top:10px">价目表 ¥/百万 token（输入 / 缓存读 / 输出），可写工程根 prices.json 覆盖默认值。</div>
      </div></div>
    </div>
    <div class="card"><div class="hd"><h2>按模型</h2><span class="spacer"></span>
      <span class="note">单价 ¥/百万：输入 / 缓存读 / 输出</span></div>
      <div class="bd" style="padding-top:0">
      <table><thead><tr><th>模型</th><th>会话</th><th>输入</th><th>输出</th><th>缓存读</th><th>单价</th><th>估算</th></tr></thead>
      <tbody>${mm}</tbody></table></div></div>
    <div class="card"><div class="hd"><h2>最近会话</h2></div><div class="bd" style="padding-top:0">
      <table><thead><tr><th>标题</th><th>角色</th><th>模型</th><th>token</th><th>估算</th><th>时间</th></tr></thead>
      <tbody>${rr}</tbody></table></div></div>`;
}

function setScope(sc){ USAGE=null;
  jget("/api/usage?force=1&scope="+encodeURIComponent(sc)).then(d=>{
    if(d&&d.ok){ USAGE=d; if(CTPAGE==="usage") render(); } else if(d) toast(d.msg||"读不到用量",1); }); }

function loadExperts(force){
  if(EXPBUSY) return;
  if(EXPS && !force) return;
  EXPBUSY=true;
  jget("/api/experts").then(d=>{ EXPS=d; EXPBUSY=false; if(CTPAGE==="experts") render(); })
    .catch(e=>{ EXPBUSY=false; toast("读专家失败："+e,1); });
}
function exSkChips(x){
  const lib=(EXPS&&EXPS.skills)||[];
  const on=new Set(x.skills||[]);
  const names=lib.map(s=>s.name);
  (x.skills||[]).forEach(n=>{ if(!names.includes(n)) names.push(n); });
  if(!names.length) return `<span class="note" style="font-size:11px">技能库为空</span>`;
  return names.map(n=>{
    const s=lib.find(v=>v.name===n)||{name:n,desc:"技能库里已没有这个目录"};
    return `<b class="sk${on.has(n)?" on":""}" title="${esc(s.desc||s.title||n)}"
      onclick="exToggleSk('${esc(x.agent)}','${esc(n)}')">${esc(n)}</b>`;
  }).join("");
}
function exModelSel(x){
  const mc=(EXPS&&EXPS.models)||{};
  const h=mc.health||{};
  const cur=x.model||"";
  const provs=mc.providers||{};
  const mark=v=>{ const r=h[v]; return r? (r.ok?" ✓":" ✗") : ""; };
  const groups=Object.keys(provs).map(p=>{
    const list=(provs[p]||[]).slice();
    if(cur && cur.indexOf(p+"/")===0 && !list.includes(cur.slice(p.length+1))) list.unshift(cur.slice(p.length+1));
    const opts=list.map(m=>{
      const full=p+"/"+m;
      return `<option value="${esc(full)}"${full===cur?" selected":""}>${esc(m+mark(full))}</option>`;
    }).join("");
    return `<optgroup label="${esc(p)}（${list.length}）">${opts}</optgroup>`;
  }).join("");
  const head=`<option value=""${cur?"":" selected"}>跟全局 · ${esc(mc.default||"默认")}</option>`;
  const stray=(cur && !Object.keys(provs).some(p=>cur.indexOf(p+"/")===0))
    ? `<option value="${esc(cur)}" selected>${esc(cur+mark(cur))}</option>` : "";
  return `<select onchange="exSetModel('${esc(x.agent)}',this.value)"
    title="${cur?"本专家独占这个模型":"没有单独指定，跟随全局模型"}">${head}${stray}${groups}</select>
    <button class="mini" style="flex:0 0 auto" onclick="exProbe('${esc(x.agent)}',event)">测</button>`;
}
function exHealth(x){
  const h=((EXPS&&EXPS.models)||{}).health||{};
  const cur=x.model||((EXPS.models||{}).default||"");
  const r=h[cur];
  if(!r) return `<div class="exrowc exwarn note"><span class="lbl">状态</span>未测过，点「测」发一句话验证</div>`;
  const head=r.ok?"可用":("不可用：" + esc(r.msg||""));
  return `<div class="exrowc exwarn note" style="color:${r.ok?"var(--ok)":"var(--bad)"}">
    <span class="lbl">状态</span>${head} <span class="sep">·</span> ${esc(r.ts||"")}</div>`;
}
function exCard(x){
  const tot=x.total||0, sol=x.solved||0;
  const pct=tot?Math.round(sol*100/tot):0;
  const rows=(x.recent||[]).slice(0,3).map(r=>`<div class="exrow">
    <span class="exrn ellip" title="${esc(r.name)}">${esc(r.name)}</span>
    <span class="tag ${r.status==="flag"?"ok":(r.status==="failed"?"bad":"")}">${r.status==="flag"?"flag":(r.status==="failed"?"失败":(r.status==="running"?"运行":"排队"))}</span>
  </div>`).join("")||`<div class="exrow note">—</div>`;
  const nsk=(x.skills||[]).length;
  return `<div class="excard">
    <div class="exhead"><i class="exdot" style="background:${x.color||"#888"}"></i>
      <span class="exname">${esc(x.name)}</span><span class="spacer"></span>
      <span class="exagent mono">${esc(x.agent||"")}</span></div>
    <div class="exdesc note">${esc(x.desc||"")}</div>
    <div class="exstat"><b>${tot}</b> 题 <span class="sep">·</span> <b>${sol}</b> 已解
      <span class="sep">·</span> 排队 ${x.queued||0} <span class="sep">·</span> 运行 ${x.running||0}
      <span class="sep">·</span> 出旗 ${x.flagged||0}${x.failed?` <span class="sep">·</span> <span style="color:var(--bad)">失败 ${x.failed}</span>`:""}</div>
    <div class="exbar"><i style="width:${pct}%;background:${x.color||"#888"}"></i></div>
    <div class="excfg">
      <div class="exrowc"><span class="lbl">模型</span>${exModelSel(x)}</div>
      ${exHealth(x)}
      <div class="exrowc"><span class="lbl">技能</span><span class="skwrap">${exSkChips(x)}</span></div>
    </div>
    <div class="exrecent">${rows}</div>
    <div class="exfoot"><span class="note">${x.exists?`${x.bytes||0} B · 技能 ${nsk}`:"缺 agent 文件"}</span><span class="spacer"></span>
      <button class="mini" onclick="exFilter('${esc(x.key)}')">题目</button>
      <button class="mini" onclick="go('pipe')">上传</button></div>
  </div>`;
}
function exPatch(agent, body){
  const b={agent:agent};
  if("model" in body) b.model=body.model;
  if("skills" in body) b.skills=body.skills;
  return jpost("/api/experts/set", b).then(r=>{
    if(!r||!r.ok){ toast((r&&r.msg)||"保存失败",1); return r||{ok:false}; }
    const x=((EXPS&&EXPS.domains)||[]).find(v=>v.agent===agent);
    if(x){ if("model" in body) x.model=r.model||""; if("skills" in body) x.skills=r.skills||[]; }
    if("model" in body) toast("模型已设为 "+(r.model||"跟全局"));
    else toast("技能："+((r.skills||[]).join(" / ")||"已清空"));
    return r;
  }).catch(e=>{ toast("保存失败："+e,1); return {ok:false}; });
}
function exSetModel(agent, v){ exPatch(agent,{model:v}).then(()=>render()); }
function exProbe(agent, ev){
  const card=ev&&ev.target?ev.target.closest(".excard"):null;
  const sel=card?card.querySelector("select"):null;
  const model=sel?sel.value:(((EXPS&&EXPS.models)||{}).default||"");
  if(!model){ toast("先选一个具体模型（不能是「跟全局」）",1); return; }
  if(ev&&ev.target){ ev.target.disabled=true; ev.target.textContent="测…"; }
  toast("正在测 "+model+"（发一句「ok」）…");
  jpost("/api/experts/probe",{model:model,agent:agent}).then(r=>{
    if(ev&&ev.target){ ev.target.disabled=false; ev.target.textContent="测"; }
    toast(model+" → "+((r&&r.msg)||"没返回"), r&&r.ok?0:1);
    return jget("/api/experts");
  }).then(d=>{ if(d&&d.domains) EXPS=d; render(); })
    .catch(e=>{ if(ev&&ev.target){ ev.target.disabled=false; ev.target.textContent="测"; } toast("测速失败："+e,1); });
}
function exToggleSk(agent, name){
  const x=((EXPS&&EXPS.domains)||[]).find(v=>v.agent===agent);
  if(!x) return;
  const cur=new Set(x.skills||[]);
  if(cur.has(name)) cur.delete(name); else cur.add(name);
  exPatch(agent,{skills:Array.from(cur)}).then(()=>render());
}
function exCatalogRefresh(ev){
  if(ev&&ev.target){ ev.target.disabled=true; ev.target.textContent="拉取中…"; }
  toast("正在问每个调用方的 /models…");
  jpost("/api/experts/catalog",{}).then(r=>{
    if(ev&&ev.target){ ev.target.disabled=false; ev.target.textContent="刷新模型目录"; }
    if(!r||!r.ok){ toast((r&&r.msg)||"拉取失败",1); return; }
    const pv=r.providers||{}; const parts=Object.keys(pv).map(k=>k+" "+((pv[k]||{}).n||((pv[k]||{}).models||[]).length));
    let tot=0; for(const k in pv) tot+=(((pv[k]||{}).models)||[]).length;
    toast("目录已更新："+parts.join(" / ")+"，共 "+tot+" 个");
    return jget("/api/experts");
  }).then(d=>{ if(d&&d.domains){ EXPS=d; render(); } })
    .catch(e=>{ if(ev&&ev.target){ ev.target.disabled=false; ev.target.textContent="刷新模型目录"; } toast("拉取失败："+e,1); });
}
function exRelayAdd(name, ev){
  if(ev&&ev.target){ ev.target.disabled=true; ev.target.textContent="导入中…"; }
  jpost("/api/experts/relay_add",{name:name,live:true}).then(r=>{
    if(ev&&ev.target){ ev.target.disabled=false; ev.target.textContent="导入"; }
    toast(name+" → "+((r&&r.msg)||"没返回"), r&&r.ok?0:1);
    return jget("/api/experts");
  }).then(d=>{ if(d&&d.domains){ EXPS=d; render(); } })
    .catch(e=>{ if(ev&&ev.target){ ev.target.disabled=false; ev.target.textContent="导入"; } toast("导入失败："+e,1); });
}
function exRelayNew(ev){
  const base=(($("rlbase")||{}).value||"").trim();
  const key=(($("rlkey")||{}).value||"").trim();
  const name=(($("rlname")||{}).value||"").trim();
  if(!base){ toast("先填 baseURL",1); return; }
  if(!/^https?:\/\//i.test(base)){ toast("baseURL 要以 http:// 或 https:// 开头",1); return; }
  const btn=ev&&ev.target?ev.target:null;
  if(btn){ btn.disabled=true; btn.textContent="接入中…"; }
  toast(base+" → 正在问 /models…");
  jpost("/api/experts/relay_new",{name:name,baseURL:base,apiKey:key,live:true}).then(r=>{
    if(btn){ btn.disabled=false; btn.textContent="拉模型并接入"; }
    toast((r&&r.msg)||"没返回", r&&r.ok?0:1);
    if(r&&r.ok){ ["rlbase","rlkey","rlname"].forEach(id=>{ const el=$(id); if(el) el.value=""; }); }
    return jget("/api/experts");
  }).then(d=>{ if(d&&d.domains){ EXPS=d; render(); } })
    .catch(e=>{ if(btn){ btn.disabled=false; btn.textContent="拉模型并接入"; } toast("接入失败："+e,1); });
}
function exRelayHtml(){
  const rl=(EXPS&&EXPS.relays)||{};
  const mc=(EXPS&&EXPS.models)||{};
  const items=rl.items||[];
  const provs=mc.providers||{};
  const here=Object.keys(provs).map(p=>`<b class="sk on" title="${esc((provs[p]||[]).length+" 个模型")}">${esc(p)} ${(provs[p]||[]).length}</b>`).join("")||`<span class="note">还没有调用方</span>`;
  const rows=items.map(i=>{
    const badge=i.imported?`<span class="tag ok">已导入</span>`:`<span class="tag">未导入</span>`;
    const kb=i.has_key?`<span class="note">Key ${esc(i.key_hint)}</span>`:`<span class="note" style="color:var(--bad)">凭证缺 ${esc(i.apiKeyEnv)}</span>`;
    const btn=i.imported?`<button class="mini" onclick="go('settings')">去设置</button>`
      :`<button class="mini" ${i.has_key?"":"disabled"} onclick="exRelayAdd('${esc(i.name)}',event)">导入</button>`;
    return `<div class="rlrow"><b class="rlname mono">${esc(i.name)}</b>${badge}
      <span class="rlbase mono ellip" title="${esc(i.baseURL)}">${esc(i.baseURL)}</span>
      <span class="note">${i.n} 个模型</span>${kb}${btn}</div>`;
  }).join("")||`<div class="note">DSH 里没找到已配置的调用方</div>`;
  return `<div class="card"><div class="hd"><h2>调用方与模型目录</h2><span class="spacer"></span>
      <span class="note">${mc.catalog_ts?"目录更新于 "+esc(mc.catalog_ts):"还没拉过真实目录"}</span>
      <button class="mini" style="margin-left:8px" onclick="exCatalogRefresh(event)">刷新模型目录</button></div>
    <div class="bd" style="display:grid;gap:10px;padding-top:0">
      <div class="row" style="gap:6px;flex-wrap:wrap"><span class="note" style="width:64px">现场已配</span>${here}</div>
      <div class="note" style="line-height:1.6">下面这些是从 DSH 的 <span class="mono">cordis.patch.yml</span> / <span class="mono">settings.yaml.imported</span> 里读出来的调用方（含中转站）。
        点「导入」会把它写进现场 <span class="mono">opencode.json</span>（baseURL + Key + 全量模型），专家页的模型下拉立刻能选。</div>
      ${rows}
      <div class="rlnew">
        <div class="row" style="gap:8px;flex-wrap:wrap">
          <div style="flex:0 0 132px"><label>名字（可留空）</label>
            <input id="rlname" placeholder="自动取域名" spellcheck="false"></div>
          <div style="flex:1 1 260px"><label>baseURL / 中转站地址</label>
            <input id="rlbase" placeholder="https://api.example.com/v1" spellcheck="false"></div>
        </div>
        <div class="row" style="gap:8px;flex-wrap:wrap">
          <div style="flex:1 1 300px"><label>API Key</label>
            <input id="rlkey" type="password" placeholder="sk-…（粘这里，只写进本机 opencode.json）" autocomplete="off" spellcheck="false"></div>
          <button class="primary" style="flex:0 0 auto;align-self:flex-end" onclick="exRelayNew(event)">拉模型并接入</button>
        </div>
        <div class="note" style="font-size:11px">填完点一下，后端会先请求 <span class="mono">&lt;baseURL&gt;/models</span> 把真实模型列出来再接入；连不上就先把地址和 Key 记下，之后补一次「刷新模型目录」。也可以只填地址先接入。</div>
      </div>
    </div></div>`;
}
function viewExperts(){
  if(!EXPS) loadExperts();
  if(!EXPS) return `<div class="card"><div class="bd note">正在读专家…</div></div>`;
  const xs=EXPS.domains||[];
  const tot=EXPS.total_chal||0, fl=EXPS.total_flag||0;
  return `<div class="card"><div class="hd"><h2>五位领域专家</h2><span class="spacer"></span>
      <span class="note">题库 ${tot} 题 · 已有 flag ${fl} 题 · 模型 <span class="mono">${esc(EXPS.model||"")}</span></span></div>
    <div class="bd" style="padding-top:0"><span class="note">每个专家是现场 <span class="mono">.opencode/agents/</span> 下的一个 subagent，只能写自己领域的产物目录；投递的题按分类自动落到对应专家。<b>模型</b>下拉 = 这个专家独占的模型（「跟全局」则用上面的默认）；<b>技能</b>点一下就写回 agent md，派活时会在提示词最前面要求它先读完对应 SKILL.md。</span></div></div>
  ${exRelayHtml()}
  <div class="exgrid">${xs.map(exCard).join("")}</div>`;
}
function exFilter(cat){
  const map={misc:"MISC",web:"WEB",crypto:"CRYPTO",reverse:"REVERSE",pwn:"PWN"};
  CTFCAT=map[cat]||"";
  CTFQ="";
  location.hash="#/attach";
}

function viewUsage(){ if(!USAGE) loadUsage(); return usageHtml(); }

/* ===================== 流水线 ===================== */
let PIPE_S=null, PIPE_T=null, PIPEBUSY=false, PIPERENDER=false;
let LVKEY="",LVTEXT="",LVSTAY=true,LVT=null,LVITEM=null;
function lvShow(id){ LVKEY=String(id||""); if(location.hash!=="#/pipe") location.hash="#/pipe"; setTimeout(()=>lvTick(true),260); }
function lvClear(){ LVTEXT=""; const t=$("lvterm"); if(t) t.textContent=""; }
function lvCopy(){ cp(LVTEXT||($("lvterm")?$("lvterm").textContent:"")); }
function lvStay(){ LVSTAY=!LVSTAY; const b=$("lvstay"); if(b) b.textContent="自动滚动："+(LVSTAY?"开":"关"); }
function lvApply(){
  const t=$("lvterm"); if(!t) return;
  if(t.textContent!==LVTEXT) t.textContent=LVTEXT;
  if(LVSTAY) t.scrollTop=t.scrollHeight;
  const w=$("lvwho");
  if(w){ w.textContent=LVITEM? (LVITEM.name+" · "+(LVITEM.agent||"")+" · "+(LVITEM.alive?"运行中 · "+(LVITEM.line||0)+" 行":(String(LVITEM.code)==="0"?"已结束":"结束 "+LVITEM.code)+" · "+(LVITEM.line||0)+" 行")):"还没有运行过的任务"; }
}
function lvTick(force){
  clearTimeout(LVT);
  const q=LVKEY?("?key="+encodeURIComponent(LVKEY)):"";
  fetch("/api/pipe/live"+q).then(r=>r.json()).then(d=>{
    if(!d||!d.ok) throw new Error((d&&d.msg)||"读不到");
    const items=d.items||[];
    if(!LVKEY && items.length){ LVKEY=String(items[0].id); return lvTick(true); }
    LVTEXT=d.text||""; LVITEM=d.meta||null;
    if(LVITEM&&LVITEM.id!==undefined) LVKEY=String(LVITEM.id);
    lvApply();
    LVT=setTimeout(()=>{ if(CTPAGE==="pipe") lvTick(); }, 1200);
  }).catch(e=>{
    const t=$("lvterm"); if(t&&!LVTEXT) t.textContent="读过程失败："+e;
    LVT=setTimeout(()=>{ if(CTPAGE==="pipe") lvTick(); }, 3000);
  });
}
function pipeLoad(){
  if(PIPEBUSY) return; PIPEBUSY=true;
  fetch('/api/pipe/state').then(r=>r.json()).then(d=>{
    PIPE_S=d; PIPEBUSY=false;
    if(CTPAGE==='pipe'){
      if(document.getElementById('piperoot')) pipePaint();
      else { PIPERENDER=true; route(); }
    } else if(CTPAGE==='flow' && typeof flApply==="function"){ try{ flApply(); }catch(e){} }
  }).catch(()=>{ PIPEBUSY=false; });
}
let PIPE_SIG="";
function cssq(v){ return String(v).replace(/["\\]/g,"\\$&"); }
function pipeSig(){
  if(!PIPE_S) return "";
  return (PIPE_S.queue||[]).map(function(r){
    return [r.name,r.status,r.session,r.flag,r.has_wp,(r.files||[]).length,r.suspect,r.agent,r.origin].join("~");
  }).join(";");
}
function pipeProg(){
  if(!PIPE_S) return;
  (PIPE_S.queue||[]).forEach(function(r){
    const g=r.prog; if(!g) return;
    const box=document.querySelector('.pgw[data-k="'+cssq(r.name)+'"]'); if(!box) return;
    const bar=box.querySelector('.pg'), fill=box.querySelector('.pg i');
    const pc=Math.max(2,Math.min(100,g.pct||0));
    if(fill) fill.style.width=pc+'%';
    if(bar){ bar.classList.toggle('over',!!g.over); bar.classList.toggle('wait',!!g.wait); }
    const t=box.querySelector('.pgt');
    if(t){
      const stg=(g.pct<15?'起步':g.pct<60?'分析中':g.pct<95?'验证中':'收尾');
      t.innerHTML='<span class="pst">'+stg+'</span><span><b>'+(g.el||0)+'s</b> / \u9884\u7b97 '+(g.budget||0)+'s</span><span><b>'+(g.pct||0)+'%</b></span><span>'+(g.over?'\u8d85 '+(g.el-g.budget)+'s':'\u5269 '+(g.eta||0)+'s')+'</span>';
    }
  });
}
function pipePaint(){
  if(CTPAGE!=='pipe'||!PIPE_S) return;
  const el=document.getElementById('piperoot'); if(!el) return;
  const sig=pipeSig();
  if(sig===PIPE_SIG && el.children.length){
    pipeProg();
    if(typeof lvApply==="function"){ try{ lvApply(); }catch(e){} }
    return;
  }
  PIPE_SIG=sig;
  const y=snapY();
  el.innerHTML=pipeBody();
  if(y) keepY(y);
  if(typeof lvApply==="function"){ try{ lvApply(); }catch(e){} }
}
function pipePoll(){ clearTimeout(PIPE_T); PIPE_T=setTimeout(()=>{ if(CTPAGE==='pipe'){ pipeLoad(); pipePoll(); } }, 3000); }
function pipeStart(){ const n=+document.getElementById('pslots').value||3;
  fetch('/api/pipe/start',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({slots:n})})
    .then(r=>r.json()).then(()=>{pipeLoad();pipePoll()}); }
function pipeStop(){ fetch('/api/pipe/stop',{method:'POST'}).then(()=>pipeLoad()); }
function pipeScan(){ fetch('/api/pipe/scan',{method:'POST'}).then(r=>r.json()).then(d=>{pipeLoad();alert('新认领 '+(d.got||[]).length+' 个投递');}); }
async function pipeNew(){
  const n=(document.getElementById('pname')||{}).value||'';
  const u=(document.getElementById('purl')||{}).value||'';
  const h=(document.getElementById('phint')||{}).value||'';
  if(!n.trim()&&!u.trim()){ alert('至少填题名或目标地址'); return; }
  try{
    const d=await jpost('/api/pipe/new',{name:n.trim(),url:u.trim(),hint:h.trim()});
    if(d&&d.ok){ toast('已建题：'+d.name); pipeLoad(); }
    else toast((d&&d.msg)||'建题失败');
  }catch(e){ toast('建题失败：'+e); }
}
function pipePick(e){
  const t=e&&e.target;
  if(t && t.closest && t.closest('input,textarea,label,button,a,select')) return;
  const el=document.getElementById('pfiles');
  if(el) el.click();
}
function pipeUpload(list, name){
  if(!list||!list.length) return;
  const box=document.getElementById('pname');
  const given=(name||(box&&box.value)||'').trim();
  const fd=new FormData();
  if(given) fd.append('name', given);
  const sp=document.getElementById('psplit');
  fd.append('split', (sp&&sp.checked)?'1':'0');
  const hb=document.getElementById('phint'), ub=document.getElementById('purl');
  if(hb&&hb.value.trim()) fd.append('hint', hb.value.trim());
  if(ub&&ub.value.trim()) fd.append('url', ub.value.trim());
  for(const f of list) fd.append('file', f, f.name);
  const el=document.getElementById('pdrop');
  if(el){ el.classList.add('hot'); el.querySelector('b').textContent='上传中…'; }
  fetch('/api/pipe/upload',{method:'POST',body:fd}).then(r=>r.json()).then(d=>{
    if(el){ el.classList.remove('hot'); el.querySelector('b').textContent='把题目文件拖到这里'; }
    if(!d.ok){ alert(d.msg||'上传失败'); return; }
    pipeLoad();
    if(d.names&&d.names.length) toast('已投递 '+d.names.length+' 道：'+d.names.join('、'));
    else if(d.name) toast('已投递：'+d.name+'（原始附件 '+[...list].map(f=>f.name).join('、')+'）');
    if(box) box.value='';
    if(hb) hb.value='';
    if(ub) ub.value='';
  }).catch(e=>{ if(el){el.classList.remove('hot'); el.querySelector('b').textContent='把题目文件拖到这里';} alert('上传失败：'+e) });
}
function pipeDrop(e){
  e.preventDefault(); document.getElementById('pdrop').classList.remove('hot');
  pipeUpload(e.dataTransfer.files);
}
function pipePath(){ const p=prompt('投递一个已有目录或文件（会复制进 inbox）：',''); if(!p) return;
  fetch('/api/pipe/enqueue',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({path:p})})
    .then(r=>r.json()).then(d=>{ pipeLoad(); if(!d.ok) alert(d.msg||'失败'); }); }
function pipeMark(id,st){ fetch('/api/pipe/mark',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({id:id,status:st})}).then(()=>pipeLoad()); }
function pipeOpen(rel){ CTFEV='inbox/-'; CTFSEL=rel; CTFQ=''; if(location.hash==='#/attach'){ ctfLoad(true) } else { location.hash='#/attach'; } }

/* ===================== 可视化工作流 ===================== */

/* ===================== 删除 ===================== */
async function pipeDel(name, purge, silent){
  if(!silent && !confirm("从队列删掉「"+name+"」？\n题目录会移到 _trash（可恢复），flag 记录一起清掉。")) return;
  try{
    const r=await jpost("/api/pipe/delete",{name:name,purge:!!purge});
    if(r&&r.ok){ toast("已删除 "+name+(r.files?" · "+r.files:"")); }
    else toast((r&&r.msg)||"删除失败");
  }catch(e){ toast("删除失败："+(e.message||e)); }
  if(CTPAGE==="flow"){ await flowLoad(); } else { await pipeLoad(); }
}
async function pipeDelDone(){
  if(!confirm("清掉所有「已出旗」的记录？题目录会移到 _trash，可恢复。")) return;
  try{
    const r=await jpost("/api/pipe/delete_done",{});
    toast(r&&r.ok?("已清理 "+r.count+" 条"):"清理失败");
  }catch(e){ toast("清理失败："+(e.message||e)); }
  if(CTPAGE==="flow"){ await flowLoad(); } else { await pipeLoad(); }
}

/* ===================== 工作流（细化版） ===================== */
function flT(s){ if(!s) return ""; const d=new Date(s); if(isNaN(d.getTime())) return String(s).slice(11,16); return d.toTimeString().slice(0,5); }
function flDur(a,b){ if(!a) return "—"; const t1=new Date(a).getTime(), t2=b?new Date(b).getTime():Date.now(); const v=Math.round((t2-t1)/1000); if(!(v>=0)) return "—"; return v>=60?Math.floor(v/60)+"m"+(v%60)+"s":v+"s"; }
function flAvg(arr){ const v=arr.filter(r=>r.started&&r.finished).map(r=>(new Date(r.finished)-new Date(r.started))/1000); if(!v.length) return "—"; const s=v.reduce((a,b)=>a+b,0)/v.length; return s>=60?Math.floor(s/60)+"m"+Math.round(s%60)+"s":Math.round(s)+"s"; }
function flowBody(){
  if(!FLOW) return '<div class="card"><div class="bd"><span class="note">正在读取工作流状态…</span></div></div>';
  if(FLOW.err) return '<div class="card"><div class="bd"><span class="note">读取失败：'+esc(FLOW.err)+'</span></div></div>';
  const p=FLOW.p||{}, e=FLOW.e||{}, a=FLOW.s||{}, q=(p.queue||[]), c=p.counts||{};
  const doms=(e.domains||[]);
  const running=q.filter(r=>r.status==="running");
  const flagRows=q.filter(r=>r.status==="flag");
  const wp=flagRows.filter(r=>r.has_wp).length;
  const submitted=q.filter(r=>r.status==="submitted").length;

  const recent3=q.slice(0,3);
  const s1='<div class="fstage"><div class="fnode" onclick="go(\'pipe\')">'+
      '<div class="t"><span class="dot '+(c.queued?'q':'')+'"></span>收件箱</div>'+
      '<div class="m">待处理 <b>'+(c.queued||0)+'</b> · 已出旗 <b>'+(c.flag||0)+'</b> · 已提交 '+submitted+'</div>'+
      '<div class="n" title="'+esc(p.inbox||"")+'">'+esc(shortp(p.inbox))+'</div></div>'+
    '<div class="fnode" onclick="go(\'pipe\')"><div class="t"><span class="dot"></span>最近投递</div>'+
      '<div class="m">'+(recent3.length?recent3.map(function(r){
        var nm=String(r.name||"").replace(/'/g,"&#39;");
        return '<div class="frow"><span class="ft">'+esc(r.name)+' · '+esc(flT(r.created||r.started))+'</span>'+
               '<span class="fx" title="删除这道题" onclick="event.stopPropagation();pipeDel(\''+nm+'\')">✕</span></div>';
      }).join(''):'还没有投递')+'</div></div>'+
    '<div class="fnode" onclick="go(\'pipe\')"><div class="t"><span class="dot"></span>投递方式</div>'+
      '<div class="m">拖文件 / 选文件 / 丢整个文件夹 / 多选各建一题</div></div></div>';

  const cats={}; q.forEach(r=>{ const k=(r.agent||"?").replace("ctf-",""); cats[k]=(cats[k]||0)+1; });
  const catline=Object.keys(cats).sort().map(k=>'<span class="fbadge" style="margin-left:0;margin-right:6px">'+esc(k)+' '+cats[k]+'</span>').join("");
  const s2='<div class="fstage"><div class="fnode" onclick="go(\'pipe\')"><div class="t"><span class="dot '+(running.length?'on':'')+'"></span>分类</div>'+
      '<div class="m">关键词 + 文件头 magic 判领域，判错可改派</div>'+
      '<div class="n">队列 '+q.length+' · 失败 '+(c.failed||0)+' · 平均 '+flAvg(q)+'</div>'+
      (catline?'<div class="m" style="margin-top:7px">'+catline+'</div>':'')+'</div></div>';

  const s3='<div class="fstage"><div class="fgrid2">'+doms.map(x=>{
      const on=(x.running||0)>0;
      const mine=q.filter(r=>(r.agent||"")===x.agent);
      const last=mine[0];
      const f0=mine.filter(function(r){return r.status==="flag"})[0];
      return '<div class="fnode" onclick="exFilter('+"'"+esc(x.key)+"'"+')">'+
        '<div class="t"><span class="dot '+(on?'on':(x.queued?'q':''))+'"></span>'+esc(x.name)+
          '<span class="fbadge">'+esc(String(x.agent||"").replace("ctf-",""))+'</span></div>'+
        '<div class="m">执行 <b>'+(x.running||0)+'</b> · 排队 '+(x.queued||0)+' · 出旗 <b>'+(x.flagged||0)+'</b></div>'+
        '<div class="n">已解 '+(x.solved||0)+'/'+(x.total||0)+' 题 · 均 '+flAvg(mine)+'</div>'+
        (last?'<div class="n" title="'+esc(last.name)+'">最近：'+esc(last.name)+' '+esc(flT(last.started||last.created))+'</div>':'')+
        (f0?'<div class="n frow"><span class="ft">最近出旗：'+esc(f0.name)+'</span><span class="fx" title="删除「'+esc(f0.name)+'」" onclick="event.stopPropagation();pipeDel(\''+String(f0.name||"").replace(/'/g,"&#39;")+'\')">✕</span></div>':'')+
        '</div>';
    }).join("")+'</div></div>';

  const lastFlags=flagRows.slice(0,3);
  const s4='<div class="fstage"><div class="fnode" onclick="go(\'attach\')"><div class="t"><span class="dot '+(flagRows.length?'ok':'')+'"></span>flag 绑定</div>'+
      '<div class="m">写 flag.txt + flags 表，附件名与题名对照</div><div class="n">已绑定 '+flagRows.length+' 条</div></div>'+
    (lastFlags.length?'<div class="fnode" onclick="go(\'attach\')"><div class="t"><span class="dot ok"></span>最近出旗</div>'+
      '<div class="m">'+lastFlags.map(function(r){
        var nm=String(r.name||"").replace(/'/g,"&#39;");
        return '<div class="frow"><span class="ft">'+esc(r.name)+' <span class="mono" style="font-size:10.5px">'+esc((r.flag||"").slice(0,26))+'</span></span>'+
               '<span class="fx" title="删除这道题与 flag 记录" onclick="event.stopPropagation();pipeDel(\''+nm+'\')">✕</span></div>';
      }).join('')+'</div></div>':'')+
    '<div class="fnode" onclick="go(\'bb\')"><div class="t"><span class="dot"></span>黑板共享</div>'+
      '<div class="m">facts / attempts / solved 三表，agent 同库可见</div></div></div>';

  const s5='<div class="fstage"><div class="fnode" onclick="go(\'attach\')"><div class="t"><span class="dot '+(wp?'ok':'')+'"></span>writeup</div>'+
      '<div class="m">每题 work/ 脚本 + writeup.md</div><div class="n">已生成 '+wp+' / '+flagRows.length+'</div></div>'+
    '<div class="fnode" onclick="go(\'pipe\')"><div class="t"><span class="dot"></span>人工提交</div>'+
      '<div class="m">复制 flag → 平台提交 → 回队列点「已提交」</div><div class="n">已提交 '+submitted+'</div></div>'+
    '<div class="fnode" onclick="pipeDelDone()" style="border-style:dashed"><div class="t"><span class="dot"></span>清理</div>'+
      '<div class="m">清掉已出旗的记录：移到 _trash，可恢复</div></div></div>';

  const rows=q.filter(r=>r.started).sort((a,b)=>new Date(a.started)-new Date(b.started)).slice(-16);
  let lanes='<span class="note">还没有运行记录。</span>', axis='';
  if(rows.length){
    const ts=rows.map(r=>new Date(r.started).getTime()).filter(n=>n>0);
    const te=rows.map(r=>(r.finished?new Date(r.finished).getTime():Date.now()));
    const t0=Math.min.apply(null,ts), t1=Math.max.apply(null,te), span=Math.max(1000,t1-t0);
    lanes=rows.map(r=>{
      const a=new Date(r.started).getTime(), b=r.finished?new Date(r.finished).getTime():Date.now();
      const l=((a-t0)/span*100).toFixed(2), w=Math.max(0.6,(b-a)/span*100).toFixed(2);
      const cls=r.status==="running"?"run":(r.status==="failed"?"er":(r.status==="flag"?"flag":""));
      return '<div class="lane"><span class="nm" title="'+esc(r.name)+'">'+esc(r.name)+'</span>'+
        '<span class="lanebar" title="'+esc(r.started)+' → '+esc(r.finished||"运行中")+'">'+
          '<i class="grid" style="left:16.6%"></i><i class="grid" style="left:33.3%"></i><i class="grid" style="left:50%"></i><i class="grid" style="left:66.6%"></i><i class="grid" style="left:83.3%"></i>'+
          '<i class="'+cls+'" style="left:'+l+'%;width:'+w+'%"></i></span>'+
        '<span class="du">'+flDur(r.started,r.finished)+'</span></div>';
    }).join("");
    const f=x=>new Date(x).toTimeString().slice(0,5);
    axis='<div class="axis"><span></span><span>'+[0,.25,.5,.75,1].map(k=>'<b>'+f(t0+span*k)+'</b>').join("")+'</span><span></span></div>';
  }

  const stName={queued:'排队',running:'执行中',flag:'已出旗',failed:'失败',submitted:'已提交',skipped:'跳过'};
  const trows=q.slice(0,20).map(r=>{
    const nm=esc(r.name).replace(/'/g,"&#39;");
    return '<tr><td class="mono ellip" title="'+esc(r.name)+'">'+esc(r.name)+'</td>'+
      '<td>'+esc((r.agent||"").replace("ctf-",""))+'</td>'+
      '<td class="mono">'+esc(flT(r.started))+'</td>'+
      '<td class="mono">'+flDur(r.started,r.finished)+'</td>'+
      '<td>'+badge(stName[r.status]||r.status||"—")+'</td>'+
      '<td class="mono ellip" style="max-width:240px" title="'+esc(r.flag||"")+'">'+esc((r.flag||"—").slice(0,32))+'</td>'+
      '<td><button class="mini" onclick="pipeDel(\''+nm+'\')">删除</button></td></tr>';
  }).join("");

  const agentRows=(a.agents||[]).slice(0,12);
  const ac=a.agent_counts||{};
  const agentStatus={running:"执行中",succeeded:"已完成",failed:"失败",cancelled:"已取消",stale:"心跳超时"};
  const agentGroups={};
  (a.agents||[]).forEach(function(x){var k=String(x.task_id||"unknown");(agentGroups[k]||(agentGroups[k]=[])).push(x);});
  const dagTasks=Object.keys(agentGroups).slice(0,6);
  const roleOrder=["recon","solver","solver-alt","solver-tertiary","verifier","rescue","rescue-verifier"];
  const roleNames={recon:"侦察",solver:"主攻 A", "solver-alt":"并行 B","solver-tertiary":"并行 C",verifier:"独立验证",rescue:"救援", "rescue-verifier":"救援复核"};
  const roleStatus={running:"运行",succeeded:"完成",failed:"失败",cancelled:"取消",stale:"超时"};
  function dagNode(x){
    var raw=String(x.role||""), role=raw.split("/")[0], st=x.status||"unknown";
    return '<button class="flow-dag-node '+esc(st)+'" onclick="flowAgentDetail(\''+esc(x.agent_id||"")+'\')">'+
      '<span class="flow-dag-dot"></span><b>'+esc(roleNames[role]||role||"Agent")+'</b>'+
      '<small>'+esc(roleStatus[st]||st)+' · '+esc(raw.split("/")[1]||"")+'</small></button>';
  }
  const dagHtml=dagTasks.length?dagTasks.map(function(taskId){
    var rows=agentGroups[taskId], byRole={};
    rows.forEach(function(x){var k=String(x.role||"").split("/")[0];(byRole[k]||(byRole[k]=[])).push(x);});
    var recon=(byRole.recon||[]).map(dagNode).join("")||'<span class="flow-dag-missing">等待侦察</span>';
    var solvers=["solver","solver-alt","solver-tertiary"].map(function(k){return (byRole[k]||[]).map(dagNode).join("");}).join("");
    var verify=(byRole.verifier||[]).map(dagNode).join("")||'<span class="flow-dag-missing">等待候选验证</span>';
    var rescue=(byRole.rescue||[]).map(dagNode).join("")||'<span class="flow-dag-missing">按需触发</span>';
    var rescueVerify=(byRole["rescue-verifier"]||[]).map(dagNode).join("")||'<span class="flow-dag-missing">等待救援复核</span>';
    return '<div class="flow-dag-task"><div class="flow-dag-taskhead"><b>任务 '+esc(taskId.slice(0,26))+'</b><span>'+rows.length+' 个 Agent 记录</span></div>'+
      '<div class="flow-dag-lane"><div class="flow-dag-stage">'+recon+'</div><i>→</i><div class="flow-dag-stage flow-dag-parallel">'+(solvers||'<span class="flow-dag-missing">等待并行求解</span>')+'</div>'+
      '<i>→</i><div class="flow-dag-stage">'+verify+'</div><i>→</i><div class="flow-dag-stage">'+rescue+'</div><i>→</i><div class="flow-dag-stage">'+rescueVerify+'</div></div></div>';
  }).join(""):'<div class="flow-agent-empty">暂无任务级 Agent 记录。DAG 会在蜂群实际启动后按真实生命周期数据呈现。</div>';
  const detailAgent=(a.agents||[]).find(function(x){return x.agent_id===FLOW_AGENT_DETAIL;});
  const detailHtml=detailAgent?'<div class="flow-dag-detail"><b>节点详情：'+esc(detailAgent.role||"Agent")+'</b>'+
    '<span>模型：'+esc(detailAgent.model||"未记录")+'</span><span>状态：'+esc(roleStatus[detailAgent.status]||detailAgent.status)+'</span>'+
    '<span>启动：'+esc(flT(detailAgent.started_at))+'</span><span>心跳：'+esc(flT(detailAgent.heartbeat_at))+'</span>'+
    '<span class="flow-dag-error">异常：'+esc(detailAgent.last_error||"无")+'</span>'+
    '<button class="mini" onclick="FLOW_AGENT_DETAIL=\'\';flowLoad()">收起详情</button></div>':'';
  const dagPanel='<div class="card flow-dag-card"><div class="hd"><h2>蜂群任务 DAG</h2><span class="spacer"></span>'+
    '<span class="note">按真实 Agent 生命周期拼接 · 点击节点查看详情</span></div><div class="bd">'+dagHtml+detailHtml+
    '<div class="flow-dag-legend">流程依赖示意：侦察 → 多路并行求解 → 独立验证 → 按需救援 → 救援复核。未出现的节点表示尚无对应运行记录，不代表执行成功。</div></div></div>';
  const messages=(a.messages||[]).slice(0,30);
  const messageTimeline='<div class="card flow-message-card"><div class="hd"><h2>蜂群协作时间线</h2><span class="spacer"></span>'+
    '<span class="note">黑板持久化消息 · 最近 30 条</span></div><div class="bd">'+
    (messages.length?'<div class="flow-message-list">'+messages.map(function(m){
      var kind=String(m.kind||"update");
      return '<div class="flow-message-item"><span class="flow-message-time">'+esc(flT(m.created))+'</span>'+
        '<span class="flow-message-kind">'+esc(kind)+'</span><b>'+esc(m.sender||"unknown")+'</b>'+
        '<span class="flow-message-arrow">→ '+esc(m.recipient||"*")+'</span>'+
        '<p>'+esc(String(m.body||"").slice(0,900))+'</p><small>任务：'+esc(m.rel||"—")+'</small></div>';
    }).join("")+'</div>':'<div class="flow-agent-empty">尚无协作消息。启动真实蜂群任务后，这里会展示已持久化的交接与消息；空白不代表通信正常。</div>')+
    '</div></div>';
  const agentPanel='<div class="card flow-agent-card"><div class="hd"><h2>Agent 实时运行态</h2><span class="spacer"></span>'+
    '<span class="note">数据库心跳 · 30 秒未更新标记为超时</span></div>'+
    '<div class="bd"><div class="flow-agent-summary">'+
      '<span>执行中 <b class="live">'+(ac.running||0)+'</b></span>'+
      '<span>已完成 <b>'+(ac.succeeded||0)+'</b></span>'+
      '<span>失败 <b class="danger">'+(ac.failed||0)+'</b></span>'+
      '<span>超时 <b class="danger">'+(ac.stale||0)+'</b></span>'+
      '<span>取消 <b>'+(ac.cancelled||0)+'</b></span></div>'+
      (agentRows.length?'<div class="tablewrap"><table><thead><tr><th>专家 / Agent</th><th>模型</th><th>状态</th><th>启动时间</th><th>最近心跳</th><th>异常摘要</th></tr></thead><tbody>'+
        agentRows.map(function(x){var st=x.status||"unknown";return '<tr><td class="mono">'+esc(x.role||x.agent_id||"—")+'</td>'+
          '<td class="mono ellip" style="max-width:180px" title="'+esc(x.model||"")+'">'+esc(x.model||"未记录")+'</td>'+
          '<td>'+badge(agentStatus[st]||st)+'</td><td class="mono">'+esc(flT(x.started_at))+'</td>'+
          '<td class="mono">'+esc(flT(x.heartbeat_at))+'</td>'+
          '<td class="ellip" style="max-width:220px" title="'+esc(x.last_error||"")+'">'+esc(x.last_error||"—")+'</td></tr>';}).join("")+
        '</tbody></table></div>':'<div class="flow-agent-empty">尚无 Agent 生命周期记录。启动本地蜂群任务后，这里会显示真实心跳；没有数据不代表 Agent 在线。</div>')+
      (a.db_error?'<div class="note flow-agent-error">监控数据库读取异常：'+esc(a.db_error)+'</div>':'')+
    '</div></div>';

  return metrics+
    '<div class="flowbar"><span class="flow-live-dot"></span><span class="flow-refresh" onclick="flowLoad()">↻ 刷新状态</span>'+
      '<span class="note">每 3 秒自动刷新 · 更新于 '+esc(FLOW.at.toTimeString().slice(0,8))+'</span>'+
      '<span class="spacer"></span><span class="note">执行中 '+running.length+' · 排队 '+(c.queued||0)+' · 出旗 '+(c.flag||0)+' · 失败 '+(c.failed||0)+'</span>'+
      '<span class="chip" onclick="pipeDelDone()">清理已出旗</span></div>'+
    agentPanel+
    '<div class="flow"><div class="fcol"><div class="fcolhd">1 采集</div>'+s1+'</div>'+
      '<div class="fcol"><div class="fcolhd">2 分类</div>'+s2+'</div>'+
      '<div class="fcol"><div class="fcolhd">3 领域专家（并行）</div>'+s3+'</div>'+
      '<div class="fcol"><div class="fcolhd">4 产出</div>'+s4+'</div>'+
      '<div class="fcol"><div class="fcolhd">5 交付</div>'+s5+'</div></div>'+
    '<div class="card" style="margin-top:18px"><div class="hd"><h2>并发泳道</h2><span class="spacer"></span>'+
      '<span class="legend"><span><i class="l-run"></i>运行中</span><span><i class="l-flag"></i>已出旗</span><span><i class="l-er"></i>失败</span><span><i class="l-idle"></i>其他</span></span></div>'+
      '<div class="bd"><div class="lanes">'+lanes+'</div>'+axis+'</div></div>'+
    '<div class="card" style="margin-top:16px"><div class="hd"><h2>队列明细</h2><span class="spacer"></span><span class="note">最近 20 条 · 删除只清记录，题目录移到 _trash</span></div>'+
      '<div class="bd flush"><div class="tablewrap"><table><thead><tr><th>题</th><th>领域</th><th>开始</th><th>耗时</th><th>状态</th><th>flag</th><th>操作</th></tr></thead><tbody>'+
      (trows||'<tr><td colspan="7" class="note">队列是空的。</td></tr>')+'</tbody></table></div></div></div>';
}

let FLOW_AGENT_DETAIL="";\nfunction flowAgentDetail(id){FLOW_AGENT_DETAIL=id;flowLoad();}\nlet FLOW=null, FLOWT=0;
async function flowLoad(){
  try{
    const [p,e,s]=await Promise.all([jget("/api/pipe/state"),jget("/api/experts"),jget("/api/swarm/state")]);
    FLOW={p:(p&&p.ok)?p:null,e:(e&&e.ok)?e:null,s:(s&&s.ok)?s:null,at:new Date()};
  }catch(err){ FLOW={err:String(err&&err.message||err),at:new Date()}; }
  const r=$("flowroot");
  if(r){
    const y=snapY();
    r.innerHTML=flowBody();
    if(y) keepY(y);
    if(typeof flApply==="function"){ try{ flApply(); }catch(e){} }
  }
}
function flowTick(){ const id=++FLOWT; if(FLOWT>1) return; flowLoad().then(()=>{ setTimeout(function(){ if(CTPAGE!=="flow"){FLOWT=0;return} FLOWT=0; flowTick(); },3000); }); }
function shortp(p){ if(!p) return "—"; const a=String(p).split(/[\\/]/); return a.slice(-2).join("/"); }
function flowBody_v1(){
  if(!FLOW) return '<div class="card"><div class="bd"><span class="note">正在读取工作流状态…</span></div></div>';
  if(FLOW.err) return '<div class="card"><div class="bd"><span class="note">读取失败：'+esc(FLOW.err)+'</span></div></div>';
  const p=FLOW.p||{}, e=FLOW.e||{}, q=(p.queue||[]), c=p.counts||{};
  const doms=(e.domains||[]);
  const byRel={}; q.forEach(r=>{ byRel[r.name]=r; });
  const flagRows=q.filter(r=>r.status==="flag");
  const wp=flagRows.filter(r=>r.has_wp).length;
  const running=q.filter(r=>r.status==="running");
  // 阶段 1
  const s1='<div class="fstage"><div class="fnode" onclick="go(\'pipe\')">'+
      '<div class="t"><span class="dot '+(c.queued?'q':'')+'"></span>收件箱</div>'+
      '<div class="m">待处理 <b>'+esc(String(c.queued||0))+'</b> 个 · 已出旗 <b>'+esc(String(c.flag||0))+'</b></div>'+
      '<div class="n" title="'+esc(p.inbox||"")+'">'+esc(shortp(p.inbox))+'</div></div>'+
    '<div class="fnode" onclick="go(\'pipe\')"><div class="t"><span class="dot"></span>投递</div>'+
      '<div class="m">上传 / 拖拽 / 丢文件夹，或多选每个文件各建一题</div></div></div>';
  // 阶段 2
  const cats={}; q.forEach(r=>{ const k=r.agent||"?"; cats[k]=(cats[k]||0)+1; });
  const catline=Object.keys(cats).sort().map(k=>'<span class="fbadge" style="margin-left:0;margin-right:6px">'+esc(k.replace("ctf-",""))+' '+cats[k]+'</span>').join("");
  const s2='<div class="fstage"><div class="fnode" onclick="go(\'pipe\')"><div class="t"><span class="dot '+(running.length?'on':'')+'"></span>分类</div>'+
      '<div class="m">关键词 + 文件头 magic 判领域，判错就重新派单</div>'+
      '<div class="n">队列 '+q.length+' 条 · 失败 '+(c.failed||0)+'</div>'+
      (catline?'<div class="m" style="margin-top:7px">'+catline+'</div>':'')+'</div></div>';
  // 阶段 3：五个领域
  const COLORS={};
  const s3='<div class="fstage"><div class="fgrid2">'+doms.map(x=>{
      const on=(x.running||0)>0;
      return '<div class="fnode" onclick="exFilter('+"'"+esc(x.key)+"'"+')" title="跳到 '+esc(x.name)+'">'+
        '<div class="t"><span class="dot '+(on?'on':(x.queued?'q':''))+'"></span>'+esc(x.name)+'<span class="fbadge">'+esc(String(x.agent||"").replace("ctf-",""))+'</span></div>'+
        '<div class="m">执行 <b>'+esc(String(x.running||0))+'</b> · 排队 '+esc(String(x.queued||0))+' · 出旗 <b>'+esc(String(x.flagged||0))+'</b></div>'+
        '<div class="n">已解 '+esc(String(x.solved||0))+' / '+esc(String(x.total||0))+' 题</div></div>';
    }).join("")+'</div></div>';
  // 阶段 4
  const s4='<div class="fstage"><div class="fnode" onclick="go(\'attach\')"><div class="t"><span class="dot '+(flagRows.length?'ok':'')+'"></span>flag 绑定</div>'+
      '<div class="m">写回题目录 flag.txt + flags 表，附件名与题名对照</div><div class="n">已绑定 '+flagRows.length+' 条</div></div>'+
    '<div class="fnode" onclick="go(\'bb\')"><div class="t"><span class="dot"></span>黑板共享</div>'+
      '<div class="m">facts / attempts / solved 三表，所有 agent 同库可见</div></div></div>';
  // 阶段 5
  const s5='<div class="fstage"><div class="fnode" onclick="go(\'attach\')"><div class="t"><span class="dot '+(wp?'ok':'')+'"></span>writeup</div>'+
      '<div class="m">每题 work/ 脚本 + writeup.md 自动生成</div><div class="n">已生成 '+wp+' / '+flagRows.length+'</div></div>'+
    '<div class="fnode" onclick="go(\'pipe\')"><div class="t"><span class="dot"></span>人工提交</div>'+
      '<div class="m">复制 flag → 平台提交 → 回到队列点「已提交」</div></div></div>';

  // 泳道
  const rows=q.filter(r=>r.started).sort((a,b)=>new Date(a.started)-new Date(b.started)).slice(-14);
  let lanes='<span class="note">还没有运行记录。</span>', axis='';
  if(rows.length){
    const ts=rows.map(r=>new Date(r.started).getTime()).filter(n=>n>0);
    const te=rows.map(r=>(r.finished?new Date(r.finished).getTime():Date.now()));
    const t0=Math.min.apply(null,ts), t1=Math.max.apply(null,te), span=Math.max(1000,t1-t0);
    lanes=rows.map(r=>{
      const a=new Date(r.started).getTime(), b=r.finished?new Date(r.finished).getTime():Date.now();
      const l=((a-t0)/span*100).toFixed(2), w=Math.max(0.6,(b-a)/span*100).toFixed(2);
      const cls=r.status==="running"?"run":(r.status==="failed"?"er":(r.status==="flag"?"flag":""));
      const du=r.finished?Math.round((b-a)/1000):Math.round((Date.now()-a)/1000);
      return '<div class="lane"><span class="nm" title="'+esc(r.name)+'">'+esc(r.name)+'</span>'+
        '<span class="lanebar" title="'+esc(r.started)+' → '+esc(r.finished||"运行中")+'">'+
          '<i class="grid" style="left:16.6%"></i><i class="grid" style="left:33.3%"></i><i class="grid" style="left:50%"></i><i class="grid" style="left:66.6%"></i><i class="grid" style="left:83.3%"></i>'+
          '<i class="'+cls+'" style="left:'+l+'%;width:'+w+'%"></i></span>'+
        '<span class="du">'+(du>=60?Math.floor(du/60)+"m"+(du%60)+"s":du+"s")+'</span></div>';
    }).join("");
    const f=x=>new Date(x).toTimeString().slice(0,5);
    axis='<div class="axis"><span></span><span>'+
      [0,.25,.5,.75,1].map(k=>'<b>'+f(t0+span*k)+'</b>').join("")+
      '</span><span></span></div>';
  }

  const metrics='<div class="flow-metrics">'+
    '<div class="flow-metric"><span class="mk">正在执行</span><b class="mv live">'+running.length+'</b><small>活跃任务</small></div>'+
    '<div class="flow-metric"><span class="mk">等待调度</span><b class="mv">'+(c.queued||0)+'</b><small>待认领题目</small></div>'+
    '<div class="flow-metric"><span class="mk">已出旗</span><b class="mv success">'+flagRows.length+'</b><small>结果已登记</small></div>'+
    '<div class="flow-metric"><span class="mk">失败任务</span><b class="mv danger">'+(c.failed||0)+'</b><small>需要复查</small></div>'+
    '<div class="flow-metric"><span class="mk">WP 产出</span><b class="mv">'+wp+'</b><small>已生成 writeup</small></div></div>';

  return '<div class="flowbar"><span class="chip" onclick="flowLoad()">刷新</span>'+
      '<span class="note">每 3 秒自动刷新 · 更新于 '+esc(FLOW.at.toTimeString().slice(0,8))+'</span>'+
      '<span class="spacer"></span><span class="note">执行中 '+running.length+' · 排队 '+(c.queued||0)+' · 出旗 '+(c.flag||0)+' · 失败 '+(c.failed||0)+'</span></div>'+
    '<div class="flow"><div class="fcol"><div class="fcolhd">1 采集</div>'+s1+'</div>'+
      '<div class="fcol"><div class="fcolhd">2 分类</div>'+s2+'</div>'+
      '<div class="fcol"><div class="fcolhd">3 领域专家（并行）</div>'+s3+'</div>'+
      '<div class="fcol"><div class="fcolhd">4 产出</div>'+s4+'</div>'+
      '<div class="fcol"><div class="fcolhd">5 交付</div>'+s5+'</div></div>'+
    '<div class="card" style="margin-top:18px"><div class="hd"><h2>并发泳道</h2><span class="spacer"></span>'+
      '<span class="legend"><span><i class="l-run"></i>运行中</span><span><i class="l-flag"></i>已出旗</span><span><i class="l-er"></i>失败</span><span><i class="l-idle"></i>其他</span></span></div>'+
      '<div class="bd"><div class="lanes">'+lanes+'</div>'+axis+'</div></div>';
}

/* ============ 工作流 · 实时作战看板 ============ */
let FLV={text:"",key:"",meta:null,stay:true,on:false};
function flSt2(a,b){
  if(!a) return "\u2014";
  const t1=Date.parse(String(a).replace(/-/g,"/")), t2=b?Date.parse(String(b).replace(/-/g,"/")):Date.now();
  if(isNaN(t1)) return "\u2014";
  const s=Math.max(0,Math.round((t2-t1)/1000));
  return s<60?s+"s":(Math.floor(s/60)+"m"+String(s%60).padStart(2,"0")+"s");
}
function flTask(r,mode){
  const sus=(r.suspect===2?'<span class="tag warn">诱饵?</span>':r.suspect===3?'<span class="tag bad">已判假</span>':r.suspect===1?'<span class="tag">待确认</span>':'');
  let cls="";
  if(mode==="run") cls="on";
  else if(r.status==="failed") cls="bad";
  else if(r.suspect) cls="sus";
  else cls="ok";
  const origin=(r.origin&&r.origin!==r.name)?('<span title="原始附件：'+esc(r.origin)+'">附件 '+esc(String(r.origin).slice(0,16))+'</span>'):'';
  const flag=r.flag?('<div class="kflag" title="点击复制" onclick="cp(\''+esc(r.flag)+'\')">'+esc(r.flag)+'</div>'):'';
  const click=mode==="run"?(' onclick="flPick(\''+esc(r.name)+'\')"'):'';
  let pg='';
  if(mode==="run" && r.prog){
    const g=r.prog, w0=Math.max(2,Math.min(100,g.pct||0));
    const stg=(g.pct<15?'起步':g.pct<60?'分析中':g.pct<95?'验证中':'收尾');
    pg='<div class="pgw" data-k="'+cssq(r.name)+'"><div class="pg'+(g.over?' over':'')+(g.wait?' wait':'')+'"><i style="width:'+w0+'%"></i></div>'+
       '<div class="pgt"><span class="pst">'+stg+'</span><span><b>'+(g.el||0)+'s</b> / 预算 '+(g.budget||0)+'s</span>'+
       '<span><b>'+(g.pct||0)+'%</b></span>'+
       '<span>'+(g.over?'超 '+(g.el-g.budget)+'s':'剩 '+(g.eta||0)+'s')+'</span></div></div>';
  }
  return '<div class="ktask '+cls+'"'+click+' title="'+esc(r.note||"")+'">'+
    '<div class="kt">'+esc(r.name)+sus+'</div>'+
    pg+
    '<div class="ks"><span>'+esc(r.agent||"—")+'</span><span>'+flSt2(r.started||r.created,r.finished)+'</span>'+origin+'</div>'+flag+'</div>';
}
function flCol(t,n,body,act){
  return '<div class="kb'+(act?' act':'')+'"><div class="kbh"><span>'+t+'</span><em>'+n+'</em></div>'+body+'</div>';
}
function flowBodyLive(){
  if(!FLOW) return '<div class="card"><div class="bd"><span class="note">正在读取工作流状态…</span></div></div>';
  if(FLOW.err) return '<div class="card"><div class="bd"><span class="note">读取失败：'+esc(FLOW.err)+'</span></div></div>';
  const p=FLOW.p||{}, e=FLOW.e||{}, q=(p.queue||[]), c=p.counts||{};
  const queued=q.filter(r=>r.status==="queued");
  const running=q.filter(r=>r.status==="running");
  const flagged=q.filter(r=>r.status==="flag");
  const failed=q.filter(r=>r.status==="failed");
  const done=flagged.filter(r=>r.has_wp);
  const doms=(e.domains||[]);
  const bb=(p.bbcounts||{});
  const all=(queued.length+running.length+flagged.length+failed.length);

  let ops='<div class="ops">'+
    '<span class="opill'+(p.running?'':' wait')+'"><span class="lv"></span>'+(p.running?'流水线运行中':'流水线已停')+'</span>'+
    '<span class="opill">队列 <b>'+all+'</b></span>'+
    '<span class="opill">运行 <b>'+(running.length)+'</b></span>'+
    '<span class="opill">已出旗 <b>'+flagged.length+'</b></span>'+
    '<span class="opill">失败 <b>'+failed.length+'</b></span>'+
    '<span class="opill">专家 <b>'+doms.length+'</b></span>'+
    '<span class="opill">黑板 <b>'+((bb.facts||0)+"/"+(bb.attempts||0)+"/"+(bb.solved||0))+'</b></span>'+
    '<span class="opill" style="margin-left:auto">刷新 <b>'+(FLOW.at?FLOW.at.toLocaleTimeString():'—')+'</b></span>'+
  '</div>';

  let cols='<div class="kbwrap">';
  cols+=flCol("① 投递 / 排队",queued.length, queued.length?queued.map(r=>flTask(r,"q")).join(""):'<div class="fempty">没有待处理投递</div>', false);
  let exHtml=doms.map(function(d){
    return '<div class="exmini"><i style="background:'+esc(d.color||"#888")+'"></i>'+esc(d.name)+
      '<b>'+(d.queued||0)+'/'+(d.running||0)+'/'+(d.flagged||0)+'</b></div>';
  }).join("");
  cols+=flCol("② 分类派单",doms.length+' 专家', exHtml||'<div class="fempty">没有专家</div>', running.length>0);
  cols+=flCol("③ 解题中",running.length, running.length?running.map(r=>flTask(r,"run")).join(""):'<div class="fempty">空闲</div>', running.length>0);
  let gotHtml=flagged.length?flagged.map(r=>flTask(r,"f")).join(""):'<div class="fempty">还没有出旗</div>';
  if(failed.length) gotHtml+='<div class="fempty" style="margin-top:6px">失败 '+failed.length+' 条</div>'+failed.map(r=>flTask(r,"f")).join("");
  cols+=flCol("④ 出 flag",flagged.length, gotHtml, false);
  cols+=flCol("⑤ 交付 / WP",done.length+'/'+flagged.length, done.length?done.map(r=>flTask(r,"d")).join(""):'<div class="fempty">还没有 writeup</div>', false);
  cols+='</div>';

  const board='<div class="card"><div class="hd"><h2>作战看板</h2><span class="note">点「解题中」的卡片可切到它的实时输出</span></div><div class="bd">'+ops+cols+'</div></div>';

  const term='<div class="card"><div class="hd"><h2>实时过程</h2>'+
    '<span class="note" id="flwho">—</span></div><div class="bd">'+
    '<div style="display:flex;gap:8px;align-items:center;margin-bottom:8px;flex-wrap:wrap">'+
      '<button class="mini" onclick="flStay()" id="flstay">自动滚动：开</button>'+
      '<button class="mini" onclick="flClear()">清屏</button>'+
      '<button class="mini" onclick="flCopy()">复制</button>'+
      '<span class="note" style="margin-left:auto">每 1.2 秒拉一次</span>'+
    '</div><pre id="flterm"></pre></div></div>';

  const evs=[];
  q.forEach(function(r){
    if(r.started) evs.push({t:r.started,name:r.name,k:"run",txt:"开始解题"});
    if(r.finished) evs.push({t:r.finished,name:r.name,k:(r.status==="flag"?"ok":(r.status==="failed"?"bad":"ok")),txt:(r.status==="flag"?"出旗 "+(r.flag||""):"结束 "+r.status)});
  });
  evs.sort(function(a,b){ return String(b.t).localeCompare(String(a.t)); });
  const tl='<div class="card"><div class="hd"><h2>事件流</h2><span class="note">最近 14 条</span></div><div class="bd"><div class="tl2">'+
    (evs.length?evs.slice(0,14).map(function(x){
      return '<div class="row"><time>'+esc(String(x.t).slice(5))+'</time><i class="'+x.k+'"></i>'+
        '<div><b>'+esc(x.name)+'</b> '+esc(x.txt)+'</div></div>';
    }).join(""):'<div class="fempty">还没有事件</div>')+'</div></div></div>';

  return board+'<div class="fl2">'+term+tl+'</div>';
}
function flApply(){
  const t=document.getElementById("flterm"); if(!t) return;
  const atEnd=(t.scrollHeight-t.scrollTop-t.clientHeight)<48;
  const clean=String(FLV.text||"").replace(/\u001b\[[0-9;]*[A-Za-z]/g,"").replace(/\u001b/g,"");
  t.textContent=clean||"(还没有输出)";
  if(FLV.stay&&atEnd) t.scrollTop=t.scrollHeight;
  const w=document.getElementById("flwho");
  if(w&&FLV.meta){
    const n=(FLV.text?String(FLV.text).replace(/\u001b\[[0-9;]*[A-Za-z]/g,"").split("\n").length:0);
    w.textContent=(FLV.meta.name||"?")+" · "+(FLV.meta.agent||"?")+" · "+((FLV.meta.alive)?"运行中":"已结束")+" · "+n+" 行";
  }
}
function flPick(name){ FLV.key=name; FLV.text=""; flApply(); }
function flStay(){ FLV.stay=!FLV.stay; const b=document.getElementById("flstay"); if(b) b.textContent="自动滚动："+(FLV.stay?"开":"关"); flApply(); }
function flClear(){ FLV.text=""; flApply(); }
function flCopy(){ cp(FLV.text||""); }
function flLive(){
  if(CTPAGE!=="flow"){ FLV.on=false; return; }
  const q=FLV.key?("?key="+encodeURIComponent(FLV.key)):"";
  fetch("/api/pipe/live"+q).then(r=>r.json()).then(d=>{
    if(!d||!d.ok) throw new Error((d&&d.msg)||"读不到");
    if(!FLV.key&&d.meta&&d.meta.id!==undefined) FLV.key=String(d.meta.id);
    FLV.text=d.text||""; FLV.meta=d.meta||null;
    flApply();
    setTimeout(flLive,1200);
  }).catch(function(){ setTimeout(flLive,2500); });
}
flowBody=flowBodyLive;

function viewFlow(){
  setTimeout(flowLoad,0);
  if(!FLV.on){ FLV.on=true; setTimeout(flLive,400); }
  return '<div id="flowroot"><div class="card"><div class="bd"><span class="note">正在读取工作流状态…</span></div></div></div>';
}

function viewPipe(){
  if(!PIPE_S) return '<div class="card"><div class="bd"><div class="empty">正在读取流水线状态…</div></div></div>';
  return '<div id="piperoot">'+pipeBody()+'</div>';
}
function mapTable(rows){
  if(!rows.length) return '<div class="empty">还没有投递，投一道题后这里会列出「附件 → 题名 → flag」的对应关系。</div>';
  const rs=rows.slice().sort((a,b)=>String(b.created).localeCompare(String(a.created)));
  return '<div class="tw"><table><thead><tr><th>原始附件</th><th>题名（flag 记这里）</th><th>领域</th><th>状态</th><th>flag</th><th>时间</th></tr></thead><tbody>'+
    rs.map(r=>{
      const same=!r.origin||r.origin===r.name;
      return '<tr><td class="mono ellip" title="'+esc(r.origin||r.name)+'">'+esc(r.origin||'（按目录投递）'+'')+'</td>'+
      '<td><b>'+esc(r.name)+'</b>'+(same?'':'<div class="hintline">附件名不同，已绑定到本题</div>')+'</td>'+
      '<td class="mono">'+esc(r.agent||'')+'</td>'+
      '<td><span class="tag '+(r.status==='flag'?'ok':r.status==='failed'?'bad':r.status==='running'?'run':'')+'">'+esc(r.status)+'</span></td>'+
      '<td class="mono">'+(r.flag?'<a href="#" data-cp="'+esc(r.flag)+'" onclick="event.preventDefault();cp(this.dataset.cp)" title="点击复制">'+esc(r.flag)+'</a>':'—')+'</td>'+
      '<td class="mono">'+esc(r.finished||r.created||'')+'</td></tr>';
    }).join('')+'</tbody></table></div>';
}
function pipeBody(){
  const S=PIPE_S, c=S.counts||{};
  const card=(r)=>{
    const st=r.status, tone=st==='flag'?'ok':st==='failed'?'bad':st==='running'?'':'';
    const secs=(r.started&&r.finished)?((new Date(r.finished)-new Date(r.started))/1000).toFixed(0)+'s':'—';
    return `<div class="pitem">
      <div class="ptop"><b>${esc(r.name)}</b>
        <span class="tag ${tone}">${esc(st)}</span>
        <span class="spacer"></span>
        <span class="note mono">${esc(r.agent)}</span></div>
      <div class="pmeta">
        <span class="mono">${esc(r.session||'—')}</span>
        <span>${r.files} 文件</span><span>${secs}</span>
        <span>投递 ${esc(r.created||'')}</span>
      </div>
      ${(r.origin&&r.origin!==r.name)?`<div class="porigin">原始附件 <b class="mono">${esc(r.origin)}</b> → 题名 <b>${esc(r.name)}</b>（flag 记在题名下）</div>`:''}
      ${r.flag?`<div class="pflag mono" data-cp="${esc(r.flag)}" title="点击复制" onclick="cp(this.dataset.cp)">${esc(r.flag)}<span class="cph">点击复制</span></div>`:''}
      <div class="pact">
        ${r.flag?`<a href="#" data-cp="${esc(r.flag)}" onclick="event.preventDefault();cp(this.dataset.cp)">复制 flag</a>`:''}
        ${r.log?`<a href="#" data-log="${esc(r.log)}" onclick="event.preventDefault();pipeLog(this.dataset.log)">运行日志</a>`:''}
        ${r.has_wp?`<a href="#" onclick="event.preventDefault();pipePreview('${esc(r.rel)}')">看 writeup</a>`:''}
        <a href="#" onclick="event.preventDefault();pipeOpen('${esc(r.rel)}')">题目与附件</a>
        <a href="#" onclick="event.preventDefault();pipeMark(${r.id},'submitted')">标记已提交</a>
        <a href="#" onclick="event.preventDefault();pipeMark(${r.id},'queued')">重新排队</a>
      </div></div>`;
  };
  return `
  <div class="grid2">
    <div class="card">
      <div class="hd"><h2>投递与调度</h2><span class="spacer"></span>
        <span class="tag ${S.running?'ok run':'idle'}"><i></i>${S.running?'运行中':'已停止'}</span></div>
      <div class="bd">
        <div class="pipebox">
          <div class="note">监听的 INBOX</div>
          <div class="mono inboxpath" title="${esc(S.inbox)}">${esc(S.inbox)}</div>
          <div class="note" style="margin-top:6px">把题目目录、zip 或单个附件丢进这个文件夹，智能体自动认领。当前待处理 <b>${(S.pending||[]).length}</b> 项。</div>
          <div class="drop2" id="pdrop" ondragover="event.preventDefault();this.classList.add('hot')"
               ondragleave="this.classList.remove('hot')"
               ondrop="pipeDrop(event)" onclick="pipePick(event)">
            <b>把题目文件拖到这里</b>
            <span class="note">或点击选择文件（可多选：zip / exe / png / txt 都行，会自动建一道新题）</span>
            <div class="nameline" onclick="event.stopPropagation()"><span class="note">题名（可选）</span>
              <input id="pname" placeholder="留空 = 用附件名当题名；附件名和题目名不一样时，在这里填题目名" style="flex:1">
            </div>
            <div class="nameline" onclick="event.stopPropagation()"><span class="note">目标地址</span>
              <input id="purl" placeholder="WEB 题填 http://…；静态题留空" style="flex:1">
            </div>
            <div class="nameline" style="align-items:flex-start" onclick="event.stopPropagation()"><span class="note" style="padding-top:6px">提示</span>
              <textarea id="phint" rows="2" placeholder="出题人给的提示、你已知的线索、要它先试什么（会写进题目.md，prompt 里优先按它想）" style="flex:1;resize:vertical"></textarea>
            </div>
            <input id="pfiles" type="file" multiple style="display:none" onchange="pipeUpload(this.files)">
            <label class="note" onclick="event.stopPropagation()" style="display:inline-flex;align-items:center;gap:6px;margin-top:8px;cursor:pointer">
              <input type="checkbox" id="psplit" checked style="width:auto"> 多选时每个文件各建一道题</label>
          </div>
          <div class="rowbtns">
            <button class="primary" onclick="pipeStart()">启动流水线</button>
            <button onclick="pipeNew()">只建题（不用附件）</button>
            <button onclick="pipeStop()" ${S.running?'':'disabled'}>停止</button>
            <button class="sm ghost" onclick="pipeScan()">立即扫描</button>
            <button class="sm ghost" onclick="pipePath()">按路径投递</button>
            <span class="spacer"></span>
            <span class="note">并发</span>
            <select id="pslots" style="width:72px"><option>1</option><option>2</option><option selected>3</option><option>4</option><option>6</option><option>8</option></select>
          </div>
        </div>
        <div class="pipeflow">
          <span>丢附件</span><i>→</i><span>自动分类</span><i>→</i><span>领域 agent</span><i>→</i><span>独立会话</span><i>→</i><span>flag 绑定</span><i>→</i><span>写 WP</span><i>→</i><span>你提交</span>
        </div>
      </div>
    </div>
    <div class="card">
      <div class="hd"><h2>队列</h2><span class="spacer"></span>
        <span class="note">共 ${(S.queue||[]).length} 题在册</span></div>
      <div class="bd">
        <div class="pstats">
          ${['queued','running','flag','failed'].map(k=>`<div class="pstat"><div class="k">${{queued:'排队',running:'执行',flag:'出旗',failed:'失败'}[k]}</div><div class="v">${c[k]||0}</div></div>`).join('')}
        </div>
        <div class="note" style="margin-top:10px">每题一个独立会话（ses_pipe_*），对话可续；flag 落 flag.txt 并绑到该题，黑板同步记账。</div>
      </div>
    </div>
  </div>
  <div class="card">
    <div class="hd"><h2>附件 ↔ 题名 ↔ flag 对照</h2><span class="spacer"></span>
      <span class="note">附件名与题名不同时，flag 归属看「题名」列</span></div>
    <div class="bd">${mapTable(S.queue||[])}</div>
  </div>
  <div class="card">
    <div class="hd"><h2>题目流水</h2><span class="spacer"></span><span class="note">共 ${(S.queue||[]).length} 条 · 新投递在前</span></div>
    <div class="bd">${(S.queue&&S.queue.length)?S.queue.map(card).join(''):'<div class="empty">还没有投递。把题丢进 INBOX 再点「立即扫描」。</div>'}</div>
  </div>
  <div class="card">
    <div class="hd"><h2>实时过程</h2><span class="spacer"></span><span class="note" id="lvwho">—</span>
      <button class="sm ghost" onclick="lvClear()">清屏</button>
      <button class="sm ghost" onclick="lvCopy()">复制</button>
      <button class="sm ghost" onclick="lvStay()" id="lvstay">自动滚动：开</button>
    </div>
    <div class="bd"><pre class="term" id="lvterm">任务一开始，这里会逐行显示 agent 在干什么（读文件、跑命令、得出结论）。</pre></div>
  </div>
  <div class="card">
    <div class="hd"><h2>运行记录</h2><span class="spacer"></span><span class="note">按开始时间倒序 · 点「日志」看 agent 全过程</span></div>
    <div class="bd">${runTable(S.queue||[])}</div>
  </div>`;
}
function runTable(rows){
  const rs=rows.filter(r=>r.started).sort((a,b)=>String(b.started).localeCompare(String(a.started)));
  if(!rs.length) return '<div class="empty">还没跑过。投一道题，这里会出现开始/结束时间与日志。</div>';
  const dur=(r)=>{
    if(!r.started) return '—';
    const a=new Date(String(r.started).replace(' ','T')), b=r.finished?new Date(String(r.finished).replace(' ','T')):null;
    if(!b) return '进行中';
    const s=Math.max(0,Math.round((b-a)/1000));
    return s<60? s+'s' : Math.floor(s/60)+'m'+(s%60)+'s';
  };
  return '<div class="tw"><table><thead><tr><th>题</th><th>领域</th><th>开始</th><th>结束</th><th>耗时</th><th>状态</th><th>会话</th><th>日志</th><th>过程</th></tr></thead><tbody>'+
    rs.map(r=>'<tr><td>'+esc(r.name)+((r.status==='failed'&&r.note)?'<div class="fnote">'+esc(String(r.note).replace(/^exit=\S+ · \S+ · /,''))+'</div>':'')+'</td><td class="mono">'+esc(r.agent||'')+'</td>'+
      '<td class="mono">'+esc(r.started||'—')+'</td><td class="mono">'+esc(r.finished||'—')+'</td>'+
      '<td class="mono">'+dur(r)+'</td>'+
      '<td><span class="tag '+(r.status==='flag'?'ok':r.status==='failed'?'bad':r.status==='running'?'run':'')+'">'+esc(r.status)+'</span></td>'+
      '<td class="mono ellip" title="'+esc(r.session||'')+'">'+(r.session?'<a href="javascript:void(0)" onclick="showSess(\''+esc(r.session)+'\')" title="看这条会话里 agent 到底说了什么">'+esc(r.session.slice(-10))+'</a>':'—')+'</td>'+
      '<td>'+(r.log?'<a href="#" data-log="'+esc(r.log)+'" onclick="event.preventDefault();pipeLog(this.dataset.log)">日志</a>':'—')+'</td>'+
      '<td>'+(r.started?'<a href="#" onclick="event.preventDefault();lvShow('+r.id+')">实时</a>':'—')+'</td></tr>').join('')+
    '</tbody></table></div>';
}
function pipeLog(full){
  if(!full) return;
  const name=String(full).split(/[\\/]/).pop();
  location.hash='#/evidence';
  setTimeout(()=>{
    fetch('/api/ctf/file?path='+encodeURIComponent(full)).then(r=>r.text()).then(t=>{
      const el=document.getElementById('evpre'); if(el){ el.textContent=t; }
      const h=document.getElementById('evname'); if(h) h.textContent=name;
    }).catch(e=>toast('读日志失败：'+e));
  },320);
}
function pipePreview(rel){
  location.hash='#/evidence';
  setTimeout(()=>{ fetch('/api/ctf/file?path='+encodeURIComponent(rel+'/writeup.md')).then(r=>r.text()).then(t=>{
    const el=document.getElementById('evpre'); if(el){ el.textContent=t; const h=document.getElementById('evname'); if(h) h.textContent=rel+'/writeup.md'; }
  }); },300);
}


/* ===================== 会话回看 ===================== */
function sessHtml(d){
  const m=d.meta||{}, its=d.items||[];
  const shrink=(v)=>{ let t=String(v||''); if(typeof CTF!=='undefined'&&CTF&&CTF.root){ t=t.split(CTF.root).join('⌂'); } return t; };
  if(!its.length) return '<div class="empty">这条会话没有可读消息（可能已被清理）。</div>';
  const t=(x)=>{ const z=new Date(x||0); return isNaN(z)?'':z.toLocaleTimeString('zh-CN',{hour12:false}); };
  return '<div class="smeta">'+esc(m.title||'')+' · <span class="mono">'+esc(m.model_name||'')+'</span> · '+esc(m.agent||'')+' · '+its.length+' 条 · <span title="路径前缀已缩写成 ⌂">⌂ = 现场根</span></div>'+
    its.map(x=>{
      const who=x.role==='user'?'你':(m.agent||'agent');
      const tools=(x.tools||[]).map(k=>'<div class="stool"><span class="stb">'+esc(k.name)+'</span>'+esc(shrink(k.arg))+'</div>').join('');
      return '<div class="sitem '+(x.role==='user'?'me':'ai')+'"><div class="swho">'+esc(who)+' <span class="stime">'+esc(t(x.ts))+'</span></div>'+
        (x.text?'<div class="stext">'+esc(shrink(x.text))+'</div>':'')+tools+'</div>';
    }).join('');
}
async function showSess(sid){
  if(!sid) return;
  let d=null;
  try{ d=await jget('/api/ctf/session?session='+encodeURIComponent(sid)); }
  catch(e){ toast('读会话失败：'+e.message); return; }
  const ov=document.createElement('div');
  ov.className='ssov';
  ov.onclick=(e)=>{ if(e.target===ov) ov.remove(); };
  ov.innerHTML='<div class="ssbox"><div class="sshd"><b>会话 '+esc(sid)+'</b>'+
    '<span style="flex:1"></span><button class="mini" onclick="this.closest(\'.ssov\').remove()">关闭</button></div>'+
    '<div class="ssbody">'+sessHtml(d)+'</div></div>';
  document.body.appendChild(ov);
}

renderNav();
refresh().then(()=>{if(!location.hash)location.hash="#/dashboard"});
setInterval(()=>{if(!running)refresh()},5000);
</script>
__CTFUI__
</body></html>
"""


def boot_pipeline():
    try:
        root = CTF.find_root()
        if not root:
            return
        r = PIPE.ensure(root)
        print("[boot] pipeline: %s got=%s rescued=%s" % (r.get("msg"), r.get("got"), r.get("rescued", 0)), flush=True)
    except Exception as e:
        print("[boot] pipeline failed: %r" % (e,), flush=True)


def main():
    ap = argparse.ArgumentParser(description="智能体控制台 · 本地网页版")
    ap.add_argument("--port", type=int, default=8899)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--no-open", action="store_true")
    args = ap.parse_args()
    SYS["port"], SYS["host"] = args.port, args.host

    if not os.path.exists(DB):
        print("警告：找不到 .board.db，任务板会是空的")
    srv = ThreadingHTTPServer((args.host, args.port), Handler)
    url = "http://%s:%d/#/dashboard" % (args.host, args.port)
    print("工程根：%s" % ROOT)
    print("控制台：%s" % url)
    print("模型：%s" % current_model())
    print("按 Ctrl+C 停止")
    boot_pipeline()
    if not args.no_open:
        threading.Thread(target=lambda: (time.sleep(0.8), webbrowser.open(url)), daemon=True).start()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\n已停止")


if __name__ == "__main__":
    main()