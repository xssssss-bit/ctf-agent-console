#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""OpenAI 兼容 shim —— 把外部 AI 工作区的请求接到本项目的 opencode agent。

原理：外部平台的 provider 允许自定义 baseUrl（ai.rs 结构体字段 baseUrl/model/apiKey/
temperature/maxTokens/preset），所以不需要改它的 exe。只要在本机起一个
/v1/chat/completions 端点，内部调 `opencode run --agent <能力> --auto --format json`，
外部平台的「AI 解题工作区」就由本项目的 6 个 agent 接手。

上游客户端配置（设置 → AI 服务商 → 自定义）：
    Base URL : http://127.0.0.1:8790/v1
    API Key  : 随便填（shim 不校验）
    模型     : ctf-commander / ctf-web / ctf-pwn / ctf-reverse / ctf-crypto / ctf-misc
               （这里「模型」实际是 agent 名，选了哪个就是哪个 agent 接活）

启动：
    python tools/openai_shim.py                 # 默认 127.0.0.1:8790
    python tools/openai_shim.py --port 8790 --timeout 300

注意：
- 上游客户端会带 7 个工具的 schema 过来（run_python/wsl_exec/... ），本 shim 全部丢弃，
  因为 opencode agent 有自己的工具集，两套混用会让模型返回 shim 无法执行的 tool_calls。
- opencode 的输出必须落临时文件，不能用管道：它会 fork 一个后台 server 并继承
  stdout，管道永远等不到 EOF（这是 monitor.py 里踩过的坑）。
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)

# 能力 -> 说明。这里的 key 就是 上游客户端模型下拉里显示的名字。
AGENTS = {
    "ctf-commander": "总调度：拆题、分类、决定派给谁",
    "ctf-web": "Web 方向",
    "ctf-pwn": "Pwn 方向",
    "ctf-reverse": "Reverse 方向",
    "ctf-crypto": "Crypto 方向",
    "ctf-misc": "Misc / 杂项",
}

DEFAULT_AGENT = "ctf-commander"
# opencode 要 provider/model 的完整引用，只写 deepseek-v4.1-flash 会报
# Invalid model reference。provider 名取自本项目 opencode.json 的 "bailian"。
OC_DEFAULT_MODEL = os.environ.get("CF_OC_MODEL", "bailian/deepseek-v4.1-flash-1017")

# opencode 的后台 server 落在固定端口，并发 spawn 会撞
# "Managed service port 45278 ... already in use"，所以这里串行化。
_oc_lock = threading.Lock()

# 真实可执行文件。opencode.cmd 是包装脚本，subprocess 不解析 PATHEXT 时要拿 .exe。
OC_CANDIDATES = [
    r"C:\Users\shi\AppData\Local\Programs\@opencodedesktop\resources\opencode-cli.exe",
    os.path.expanduser(r"~\.local\bin\opencode.cmd"),
    "opencode",
]

LOG_PATH = os.path.join(HERE, "shim.log")
_log_lock = threading.Lock()
_max_turns = 8          # 历史最多带几轮，避免 prompt 无限膨胀
_system_cap = 600       # system 最多保留多少字符


def log(msg: str) -> None:
    line = "%s %s\n" % (time.strftime("%Y-%m-%d %H:%M:%S"), msg)
    with _log_lock:
        try:
            with open(LOG_PATH, "a", encoding="utf-8") as f:
                f.write(line)
        except OSError:
            pass
    sys.stderr.write(line)


# ---------------------------------------------------------------- opencode 调用


def _clean_env() -> dict:
    """Start-Process / subprocess 在 Windows 上会被 NO_PROXY / no_proxy 重复项噎住。"""
    env = dict(os.environ)
    seen = set()
    for k in list(env):
        low = k.lower()
        if low in seen:
            env.pop(k, None)
        else:
            seen.add(low)
    env.setdefault("PYTHONIOENCODING", "utf-8")
    return env


def _oc_bin() -> str:
    for c in OC_CANDIDATES:
        if os.path.isfile(c):
            return c
    return "opencode"


def _looks_like_placeholder(text: str) -> bool:
    """opencode 有时会把「收到」之类回成空；空结果要能识别。"""
    return not text or not text.strip()


def _extract_text(raw: str) -> tuple[str, str]:
    """从 --format json 的 NDJSON 里取助手文本，返回 (文本, 错误)。

    opencode 的事件格式迭代过几次，这里按优先级试几种结构，最后兜底用原文，
    宁可多吐一点也不要吞掉答案。错误事件要单独捞出来，否则会把
    {"type":"error",...} 当成模型正文喂给 上游客户端。
    """
    if not raw.strip():
        return "", ""

    texts: list[str] = []
    errors: list[str] = []
    for line in raw.splitlines():
        line = line.strip()
        if not line or not line.startswith("{"):
            continue
        try:
            ev = json.loads(line)
        except json.JSONDecodeError:
            continue

        if ev.get("type") == "error":
            e = ev.get("error")
            if isinstance(e, dict):
                errors.append(str(e.get("message") or e))
            elif e:
                errors.append(str(e))
            continue

        # 形态一：{"type":"text","part":{"type":"text","text":"..."}}
        part = ev.get("part") if isinstance(ev.get("part"), dict) else None
        # 工具调用：{"type":"tool_use","part":{"type":"tool","tool":"shell",
        #  "state":{"status":"completed","input":{...},"output":"..."}}}
        if part and part.get("type") == "reasoning":
            rtxt = part.get("text") or ((part.get("state") or {}).get("output") if isinstance(part.get("state"), dict) else "")
            if isinstance(rtxt, str) and rtxt.strip():
                texts.append("\n\n> 💭 %s\n" % " ".join(rtxt.split())[:600])
            continue

        if part and part.get("type") == "tool":
            tname = part.get("tool") or "tool"
            st = part.get("state") if isinstance(part.get("state"), dict) else {}
            if (st.get("status") or "") in ("running", "pending"):
                texts.append("\n\n▸ **%s** 执行中…\n" % tname)
                continue
            inp = st.get("input") if isinstance(st.get("input"), dict) else {}
            arg = ""
            for k in ("command", "filePath", "path", "pattern", "url"):
                if isinstance(inp.get(k), str):
                    arg = inp[k]
                    break
            if not arg and inp:
                arg = json.dumps(inp, ensure_ascii=False)
            arg = " ".join(str(arg).split())[:300]
            seg = "\n\n▸ **%s**%s\n" % (tname, (" `" + arg + "`") if arg else "")
            outp = st.get("output") or st.get("result") or ""
            if isinstance(outp, dict):
                outp = json.dumps(outp, ensure_ascii=False)
            if outp:
                s = str(outp).strip()
                lines = [ln for ln in s.splitlines() if ln.strip()]
                cut = False
                if len(lines) > 14:
                    lines, cut = lines[:14], True
                body = "\n".join(lines)
                if len(body) > 900:
                    body, cut = body[:900], True
                seg += "```\n%s%s\n```\n" % (body, "\n…（已截断）" if cut else "")
            texts.append(seg)
            continue

        if part and isinstance(part.get("text"), str):
            if ev.get("type") in ("text", "message.part", None):
                texts.append(part["text"])
                continue

        # 形态二：{"type":"message","role":"assistant","content":"..."}
        if ev.get("role") == "assistant" and isinstance(ev.get("content"), str):
            texts.append(ev["content"])
            continue

        # 形态三：{"text":"..."} 裸字段
        if isinstance(ev.get("text"), str) and ev.get("type") in ("text", None):
            texts.append(ev["text"])
            continue

    if texts:
        return "".join(texts).strip(), "; ".join(errors)

    if errors:
        return "", "; ".join(errors)

    # 兜底：整体当非 JSON 输出，掐掉明显的日志行
    keep = [
        ln for ln in raw.splitlines()
        if ln.strip() and not re.match(r"^\s*\[(stderr|info|debug)\]", ln)
    ]
    return "\n".join(keep).strip(), ""


def oc_run(agent: str, prompt: str, model: str, timeout: int) -> tuple[str, str]:
    """跑一次 opencode，返回 (文本, 错误)。"""
    out = tempfile.NamedTemporaryFile(delete=False, suffix=".json")
    out.close()
    err = tempfile.NamedTemporaryFile(delete=False, suffix=".err")
    err.close()

    cmd = [
        _oc_bin(), "run",
        "--agent", agent,
        "--auto",
        "--format", "json",
        "--model", model,
        prompt,
    ]
    t0 = time.time()
    try:
        with _oc_lock:
            with open(out.name, "wb") as fo, open(err.name, "wb") as fe:
                proc = subprocess.run(
                    cmd, stdout=fo, stderr=fe, env=_clean_env(),
                    timeout=timeout, cwd=ROOT,
                )
        raw = open(out.name, "rb").read().decode("utf-8", "replace")
        errtxt = open(err.name, "rb").read().decode("utf-8", "replace")
        try:
            with open(os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                   "raw_last.jsonl"), "w", encoding="utf-8") as _f:
                _f.write(raw)
        except OSError:
            pass
    except subprocess.TimeoutExpired:
        log("[shim] agent=%s 超时 %ds" % (agent, timeout))
        return "", "opencode 超时（%ds）" % timeout
    except Exception as e:  # noqa: BLE001
        log("[shim] agent=%s 启动失败: %r" % (agent, e))
        return "", "opencode 启动失败: %s" % e
    finally:
        for p in (out.name, err.name):
            try:
                os.unlink(p)
            except OSError:
                pass

    text, parse_err = _extract_text(raw)
    took = int((time.time() - t0) * 1000)
    log("[shim] agent=%s model=%s code=%s %dms out=%dB text=%dB"
        % (agent, model, getattr(proc, "returncode", "?"), took, len(raw), len(text)))

    if parse_err:
        return text, parse_err

    if _looks_like_placeholder(text):
        # 额度耗尽时 opencode 会回 "Free usage limit reached"，stdout 却是空的
        hint = ""
        if "usage limit" in errtxt.lower() or "rate limit" in errtxt.lower():
            hint = "（模型额度耗尽）"
        return "", "agent 没有产出内容%s%s" % (hint, ("：" + errtxt.strip()[:300]) if errtxt.strip() else "")
    return text, ""


def _seg_of(ev: dict) -> tuple[str, str]:
    """单个 NDJSON 事件 -> (渲染片段, 类型)。类型 ∈ text / tool / reasoning / error。"""
    if not isinstance(ev, dict):
        return "", ""
    if ev.get("type") == "error":
        e = ev.get("error")
        if isinstance(e, dict):
            return str(e.get("message") or e), "error"
        return (str(e), "error") if e else ("", "")

    part = ev.get("part") if isinstance(ev.get("part"), dict) else None
    if not part:
        return "", ""
    pt = part.get("type")

    if pt == "reasoning":
        st = part.get("state") if isinstance(part.get("state"), dict) else {}
        rtxt = part.get("text")
        if not isinstance(rtxt, str):
            rtxt = st.get("output") if isinstance(st.get("output"), str) else ""
        if rtxt and rtxt.strip():
            return "\n\n> 💭 %s\n" % " ".join(rtxt.split())[:600], "reasoning"
        return "", ""

    if pt == "tool":
        tname = part.get("tool") or "tool"
        st = part.get("state") if isinstance(part.get("state"), dict) else {}
        if (st.get("status") or "") in ("running", "pending"):
            return "\n\n▸ **%s** 执行中…\n" % tname, "tool"
        inp = st.get("input") if isinstance(st.get("input"), dict) else {}
        arg = ""
        for k in ("command", "filePath", "path", "pattern", "url"):
            if isinstance(inp.get(k), str):
                arg = inp[k]
                break
        if not arg and inp:
            arg = json.dumps(inp, ensure_ascii=False)
        arg = " ".join(str(arg).split())[:300]
        seg = "\n\n▸ **%s**%s\n" % (tname, (" `" + arg + "`") if arg else "")
        outp = st.get("output") or st.get("result") or ""
        if isinstance(outp, dict):
            outp = json.dumps(outp, ensure_ascii=False)
        if outp:
            s = str(outp).strip()
            lines = [ln for ln in s.splitlines() if ln.strip()]
            cut = False
            if len(lines) > 14:
                lines, cut = lines[:14], True
            body = "\n".join(lines)
            if len(body) > 900:
                body, cut = body[:900], True
            seg += "```\n%s%s\n```\n" % (body, "\n…（已截断）" if cut else "")
        return seg, "tool"

    if pt == "text" and isinstance(part.get("text"), str):
        return part["text"], "text"

    return "", ""


def oc_run_stream(agent: str, prompt: str, model: str, timeout: int, emit) -> tuple[str, str]:
    """跑一次 opencode，边跑边把事件吐给 emit；返回 (全文, 错误)。

    为什么用轮询文件而不是读管道：opencode 会 fork 一个后台 server 并继承 stdout，
    管道永远等不到 EOF（monitor.py 里同一个坑）；但重定向到文件后可以边写边读，
    只要按行切增量就能做到准实时。
    """
    out = tempfile.NamedTemporaryFile(delete=False, suffix=".json")
    out.close()
    err = tempfile.NamedTemporaryFile(delete=False, suffix=".err")
    err.close()

    cmd = [
        _oc_bin(), "run",
        "--agent", agent,
        "--auto",
        "--format", "json",
        "--model", model,
        prompt,
    ]
    t0 = time.time()
    texts: list[str] = []
    errors: list[str] = []
    buf = ""
    pos = 0
    timed_out = False
    proc = None

    def feed(line: str) -> None:
        line = line.strip()
        if not line or not line.startswith("{"):
            return
        try:
            ev = json.loads(line)
        except json.JSONDecodeError:
            return
        seg, kind = _seg_of(ev)
        if kind == "error":
            if seg:
                errors.append(seg)
            return
        if seg:
            texts.append(seg)
            try:
                emit(seg)
            except (BrokenPipeError, ConnectionResetError):
                raise

    try:
        with _oc_lock:
            with open(out.name, "wb") as fo, open(err.name, "wb") as fe:
                proc = subprocess.Popen(cmd, stdout=fo, stderr=fe,
                                        env=_clean_env(), cwd=ROOT)
            while True:
                try:
                    with open(out.name, "rb") as f:
                        f.seek(pos)
                        chunk = f.read()
                        pos = f.tell()
                except OSError:
                    chunk = b""
                if chunk:
                    buf += chunk.decode("utf-8", "replace")
                    while "\n" in buf:
                        line, buf = buf.split("\n", 1)
                        feed(line)
                if proc.poll() is not None:
                    break
                if time.time() - t0 > timeout:
                    timed_out = True
                    try:
                        proc.kill()
                    except OSError:
                        pass
                    break
                time.sleep(0.12)
            # 收尾：把缓冲里剩下的行和不带换行的事件也吃掉
            if buf.strip():
                feed(buf)
                buf = ""
            try:
                with open(out.name, "rb") as f:
                    f.seek(pos)
                    tail = f.read().decode("utf-8", "replace")
                for line in tail.splitlines():
                    feed(line)
            except OSError:
                pass
        raw = open(out.name, "rb").read().decode("utf-8", "replace")
        try:
            with open(os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                   "raw_last.jsonl"), "w", encoding="utf-8") as _f:
                _f.write(raw)
        except OSError:
            pass
    except (BrokenPipeError, ConnectionResetError):
        raise
    except Exception as e:  # noqa: BLE001
        log("[shim] agent=%s 流式启动失败: %r" % (agent, e))
        return "", "opencode 启动失败: %s" % e
    finally:
        for p in (out.name, err.name):
            try:
                os.unlink(p)
            except OSError:
                pass

    took = int((time.time() - t0) * 1000)
    log("[shim] agent=%s model=%s code=%s %dms stream text=%dB events=%d%s"
        % (agent, model, getattr(proc, "returncode", "?"), took,
           sum(len(t) for t in texts), len(texts), " TIMEOUT" if timed_out else ""))

    if timed_out:
        return "".join(texts), "opencode 超时（%ds）" % timeout
    if errors:
        return "".join(texts), "; ".join(errors)

    text = "".join(texts).strip()
    if _looks_like_placeholder(text):
        errtxt = ""
        try:
            errtxt = open(err.name, "rb").read().decode("utf-8", "replace")
        except OSError:
            pass
        hint = "（模型额度耗尽）" if "usage limit" in errtxt.lower() else ""
        return "", "agent 没有产出内容%s" % hint
    return text, ""


# ---------------------------------------------------------------- 请求转换


def _strip_tool_noise(system_text: str) -> str:
    """上游客户端传来的 system 里塞了工具 JSON schema，对 opencode 是噪音。"""
    if not system_text:
        return ""
    if '"parameters"' in system_text or '"function"' in system_text:
        # 砍掉第一个工具定义开始的部分
        cut = system_text.find('"parameters"')
        head = system_text[: max(0, cut - 400)]
        return head.strip()[: _system_cap]
    return system_text.strip()[: _system_cap]


def build_prompt(messages: list[dict]) -> str:
    """把 OpenAI 的 messages 拍平成一段给 opencode 的文字。"""
    system = ""
    turns: list[tuple[str, str]] = []

    for m in messages:
        role = (m.get("role") or "").lower()
        content = m.get("content")
        if isinstance(content, list):  # 多段内容（文本 + 图片）
            parts = []
            for c in content:
                if isinstance(c, dict) and isinstance(c.get("text"), str):
                    parts.append(c["text"])
            content = "\n".join(parts)
        if not isinstance(content, str) or not content.strip():
            continue

        if role == "system":
            system = _strip_tool_noise(content)
        elif role in ("user", "assistant"):
            turns.append((role, content.strip()))

    turns = turns[-_max_turns:]
    blocks: list[str] = []

    # 这台机器实测只有 PowerShell 5.1（无 pwsh 7，WSL 只有 docker-desktop 且已停止），
    # opencode 抓 stdout 时按 utf-8 解码，而 PS 默认按 gb2312 输出 —— 中文路径会变乱码。
    # 实测唯一有效修法：每条命令前统一设 Console 输出编码。
    blocks.append(
        "[执行环境]\n"
        "Windows + PowerShell 5.1。没有 bash，也没有可用的 WSL 发行版。\n"
        "所有 shell 命令必须以下面这一句开头，否则中文路径会变成乱码：\n"
        "[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false); <你的命令>\n"
        "不要用 pwd / ls / cat / grep / which 这类 Unix 命令，"
        "改用 Get-Location / Get-ChildItem / Get-Content / Select-String / Get-Command。\n"
        "需要 readelf、checksec、pwntools 时直接用 python（本机已装 pwntools / capstone / z3 等）。"
    )
    if system:
        blocks.append("[环境说明]\n" + system)
    if len(turns) > 1:
        hist = "\n\n".join(
            ("我：" if r == "user" else "你：") + c for r, c in turns[:-1]
        )
        blocks.append("[之前的对话]\n" + hist)
    if turns:
        blocks.append("[当前问题]\n" + turns[-1][1])
    return "\n\n".join(blocks).strip()


def pick_agent(model: str) -> str:
    """上游客户端传来的 model 就是 agent 名；认不出来就交总调度。"""
    m = (model or "").strip()
    if m in AGENTS:
        return m
    low = m.lower()
    for key in AGENTS:
        if key in low:
            return key
    # 常见模型名映射：按擅长方向兜底
    table = {
        "deepseek": "ctf-commander",
        "qwen": "ctf-web",
        "kimi": "ctf-pwn",
        "glm": "ctf-crypto",
    }
    for frag, agent in table.items():
        if frag in low:
            return agent
    return DEFAULT_AGENT


# ---------------------------------------------------------------- HTTP


class Handler(BaseHTTPRequestHandler):
    server_version = "cf-shim/1.0"
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):  # 静音默认访问日志
        pass

    def _cors(self):
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Headers", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")

    def _json(self, obj, code=200):
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self._cors()
        self.end_headers()
        self.wfile.write(body)

    # -- GET ------------------------------------------------------------
    def do_GET(self):
        path = self.path.split("?")[0].rstrip("/")
        if path.endswith("/models"):
            now = int(time.time())
            return self._json({
                "object": "list",
                "data": [
                    {"id": k, "object": "model", "created": now,
                     "owned_by": "cf-orchestrator", "description": v}
                    for k, v in AGENTS.items()
                ],
            })
        if path in ("/health", "/"):
            return self._json({"ok": True, "agents": list(AGENTS), "log": LOG_PATH})
        self._json({"error": {"message": "not found: " + self.path}}, 404)

    def do_OPTIONS(self):
        self.send_response(204)
        self._cors()
        self.send_header("Content-Length", "0")
        self.end_headers()

    # -- POST -----------------------------------------------------------
    def do_POST(self):
        path = self.path.split("?")[0].rstrip("/")
        if not path.endswith("/chat/completions"):
            return self._json({"error": {"message": "not found: " + self.path}}, 404)

        try:
            n = int(self.headers.get("Content-Length") or 0)
            body = json.loads(self.rfile.read(n).decode("utf-8", "replace") or "{}")
        except Exception as e:  # noqa: BLE001
            return self._json({"error": {"message": "bad json: %s" % e}}, 400)

        messages = body.get("messages") or []
        model = body.get("model") or ""
        agent = pick_agent(model)
        want_stream = bool(body.get("stream"))
        timeout = int(getattr(self.server, "oc_timeout", 300))
        # model 决定派哪个 agent，底层模型统一走 OC_DEFAULT_MODEL。
        # 想给某个 agent 指定别的大模型，就在 model 里写成
        #   ctf-web@bailian/qwen3.8-max
        oc_model = getattr(self.server, "oc_model", OC_DEFAULT_MODEL)
        if "@" in model:
            tail = model.split("@", 1)[1].strip()
            if tail:
                oc_model = tail

        prompt = build_prompt(messages)
        if not prompt:
            return self._json({"error": {"message": "empty prompt"}}, 400)

        log("[shim] <- model=%s agent=%s stream=%s prompt=%dB"
            % (model or "-", agent, want_stream, len(prompt)))

        if not want_stream:
            text, err = oc_run(agent, prompt, oc_model, timeout)
            if err:
                return self._json({"error": {"message": err, "type": "agent_error"}}, 502)
            return self._json({
                "id": "chatcmpl-shim-%d" % int(time.time() * 1000),
                "object": "chat.completion",
                "created": int(time.time()),
                "model": model or agent,
                "choices": [{
                    "index": 0,
                    "message": {"role": "assistant", "content": text},
                    "finish_reason": "stop",
                }],
                "usage": {"prompt_tokens": len(prompt) // 3,
                          "completion_tokens": len(text) // 3,
                          "total_tokens": (len(prompt) + len(text)) // 3},
            })

        # 流式：opencode 是阻塞的，先发 role，跑完再切片推，上游客户端的 UI 不会干等
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "close")
        self._cors()
        self.end_headers()

        cid = "chatcmpl-shim-%d" % int(time.time() * 1000)
        created = int(time.time())

        def chunk(delta: dict, finish=None):
            payload = {
                "id": cid, "object": "chat.completion.chunk",
                "created": created, "model": model or agent,
                "choices": [{"index": 0, "delta": delta, "finish_reason": finish}],
            }
            self.wfile.write(b"data: " + json.dumps(payload, ensure_ascii=False).encode() + b"\n\n")
            self.wfile.flush()

        try:
            chunk({"role": "assistant", "content": ""})

            def emit(seg: str) -> None:
                # 每个事件（一段模型文本、一次工具调用及其输出）都立刻推出去，
                # 上游客户端就能实时看到「▸ shell …」这样的派发步骤。
                chunk({"content": seg})

            text, err = oc_run_stream(agent, prompt, oc_model, timeout, emit)
            if err:
                chunk({"content": ("\n\n[shim] " + err) if text else ("[shim] " + err)})
            chunk({}, "stop")
        except (BrokenPipeError, ConnectionResetError):
            log("[shim] 客户端提前断开")
            return
        finally:
            try:
                self.wfile.write(b"data: [DONE]\n\n")
                self.wfile.flush()
            except Exception:  # noqa: BLE001
                pass


def main() -> int:
    ap = argparse.ArgumentParser(description="外部 AI 工作区 → opencode agent 桥")
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=8790)
    ap.add_argument("--timeout", type=int, default=300, help="单次 opencode 超时秒数")
    ap.add_argument("--model", default=OC_DEFAULT_MODEL,
                    help="底层大模型（provider/model 形式），默认 " + OC_DEFAULT_MODEL)
    args = ap.parse_args()

    srv = ThreadingHTTPServer((args.host, args.port), Handler)
    srv.daemon_threads = True
    srv.oc_timeout = args.timeout
    srv.oc_model = args.model

    log("[shim] 监听 http://%s:%d/v1   agents=%s   底层模型=%s"
        % (args.host, args.port, ",".join(AGENTS), args.model))
    log("[shim] 上游客户端里填 Base URL = http://%s:%d/v1" % (args.host, args.port))
    print("Base URL : http://%s:%d/v1" % (args.host, args.port))
    print("API Key  : any")
    print("模型     : " + " / ".join(AGENTS))
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
