#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""monitor.py — 常驻 supervisor：快筛 → 分诊 → 长驻 worker 解题 → 提交 → 复盘

它不是一个"派工脚本"，是一个带队的 supervisor。五件事：

  1. scan       轮询平台题单，发现新题与状态变化
  2. pretest    纯脚本机械快筛（0 token）：直接命中 flag 的不派 agent
  3. triage     开局调一次 ctf-commander，产出派发顺序与方向（不是每题一次）
  4. swarm      每题独立 Recon + 自适应双/三路 Solver + 独立 Verifier + 有界 Rescue
  4. dispatch   按分类投给**长驻 worker 会话**（--session 固定 id），
                不是每题开一个一次性进程 —— 这是"团队"与"散工"的分界
  5. learn      每个 worker 的结论写回黑板，同类题共享，重派不重复死路

用法（零人工）：
  python tools/monitor.py --once --all-unsolved --dry-run   # 先看计划
  python tools/monitor.py --deadline 22:00                  # 挂机到 22:00

常用参数：
  --events <id>          指定赛项（默认读 .cf_config.json）
  --all-unsolved         启动时把已存在但未解的题也纳入（默认只处理启动后新增的题）
  --interval 60          轮询间隔秒
  --max-parallel 9       同时处理的题目数
  --max-agent-parallel 9 全局同时运行的 Agent 进程上限（含单题并行 solver）
  --max-attempts 3       单题最多尝试次数
  --deadline HH:MM       到点自动收工退出（零人工挂机的退出条件）
  --no-triage            跳过开局分诊，纯按 pretest 优先级派发
  --model provider/model 解题用的模型（默认 env CF_MODEL 或 bailian/deepseek-v4.1-flash-1017）
  --timeout 2700         单次解题超时秒
  --no-submit            只解题不提交（演练）
  --dry-run              不真正启动 agent / 不提交，只打印计划
  --visualize            提交成功后自动生成可视化
"""
from __future__ import annotations

import argparse
import atexit
import concurrent.futures as futures
import datetime as _dt
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
import cf  # noqa: E402
import pretest  # noqa: E402
import blackboard as bb_mod  # noqa: E402
import swarm as swarm_mod  # noqa: E402
import process_control  # noqa: E402

STATE_FILE = os.path.join(ROOT, ".cf_monitor_state.json")
PID_FILE = os.path.join(ROOT, ".cf_monitor.pid")
LOG_FILE = os.path.join(ROOT, "monitor.log")
LOCK = threading.Lock()
SUBMIT_LOCK = threading.Lock()
# 总调用预算仍为 9：预留 2 个验证槽，避免 solver 长时间占满全部 permit。
AGENT_CALL_SEMAPHORE = threading.BoundedSemaphore(7)
VERIFIER_CALL_SEMAPHORE = threading.BoundedSemaphore(2)

AGENT_OF = {
    "misc": "ctf-misc",
    "crypto": "ctf-crypto",
    "reverse": "ctf-reverse",
    "web": "ctf-web",
    "pwn": "ctf-pwn",
}

# 长驻 worker 会话。
#
# 传给 `opencode run --session <id>`：会话不存在就创建，存在就续。
# 同一个分类反复投任务，worker 的上下文里就积累了这一类题的解法习惯、
# 踩过的坑、平台的格式约定 —— 这是"团队专家"和"一次性散工"的唯一区别。
# 会话 id 故意带前缀，避免和 manual 会话撞。
WORKER_SESSION = {cat: f"ses_cfworker_{cat}" for cat in AGENT_OF}
COMMANDER_SESSION = "ses_cfworker_commander"

BLACKBOARD = None          # 由 main() 初始化，solve_one 里用
PRETEST_CACHE: dict[str, dict] = {}   # rel -> pretest 结果，scan 时填
SEEN_SIGNATURES: dict[str, str] = {}  # rel -> 上一次的 status 签名，用于去重日志
TRIAGE_PLAN: dict[str, dict] = {}     # rel -> {order, why, first_move}，commander 产出
MAX_SHARES_PER_RUN = 6                # 单次解题最多收几条团队事实，防止简报膨胀


def log(msg: str) -> None:
    line = f"{time.strftime('%Y-%m-%d %H:%M:%S')}  {msg}"
    print(line, flush=True)
    try:
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except Exception:
        pass


def pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        if os.name == "nt":
            out = subprocess.run(["tasklist", "/FI", f"PID eq {pid}", "/NH"],
                                 capture_output=True, text=True, timeout=10)
            return str(pid) in (out.stdout or "")
        os.kill(pid, 0)
        return True
    except Exception:
        return False


def read_pid() -> int | None:
    try:
        with open(PID_FILE, encoding="utf-8") as fh:
            return int(fh.read().strip())
    except Exception:
        return None


def stop_monitor() -> int:
    pid = read_pid()
    if not pid or not pid_alive(pid):
        print("NOT_RUNNING")
        try:
            os.remove(PID_FILE)
        except Exception:
            pass
        return 1
    try:
        if os.name == "nt":
            subprocess.run(["taskkill", "/PID", str(pid), "/T", "/F"], capture_output=True)
        else:
            os.kill(pid, 15)
        print(f"STOPPED pid={pid}")
    except Exception as e:
        print(f"STOP_FAILED {e}")
        return 1
    try:
        os.remove(PID_FILE)
    except Exception:
        pass
    return 0


def load_state() -> dict:
    if os.path.exists(STATE_FILE):
        try:
            with open(STATE_FILE, encoding="utf-8") as fh:
                return json.load(fh)
        except Exception:
            pass
    return {"eventsId": None, "baseline": False, "tasks": {}}


def save_state(st: dict) -> None:
    # 注意：所有线程共享同一个 st 对象，主循环**不要**重新 load_state 否则会把
    # 子线程的进度写回旧值。序列化时若恰好有线程在改 entry，重试几次即可。
    with LOCK:
        for attempt in range(3):
            tmp = STATE_FILE + ".tmp"
            try:
                with open(tmp, "w", encoding="utf-8") as f:
                    json.dump(st, f, ensure_ascii=False, indent=2)
                os.replace(tmp, STATE_FILE)
                return
            except RuntimeError:
                if attempt == 2:
                    raise
                time.sleep(0.05)


def login_if_needed(user: str, password: str, force: bool = False) -> str:
    if not force:
        tok, _ = cf.load_token()
        if tok:
            return tok
    if not user or not password:
        raise SystemExit("未登录且没有账号：设置 CF_USER / CF_PASS，或先运行 cf.py login")
    return cf.login(user, password)


def task_dir(events_id: str, task: dict) -> str:
    seq = int(task.get("sequence", 0))
    return os.path.join(cf.CHALLENGES, f"ai-events-{events_id}",
                        f"{seq:02d}-{cf._slug(str(task.get('containerName', '')))}")


def ensure_pulled(events_id: str) -> None:
    subprocess.run([sys.executable, os.path.join(HERE, "cf.py"), "pull", "--events", str(events_id)],
                   cwd=ROOT, timeout=1800)


_PULL_LOCK = threading.Lock()
_PULL_DONE: dict[str, bool] = {}


def _pull_once(events_id: str) -> None:
    """整场只同步一次附件。

    多路 worker 同时开跑时，每个都调一次 cf.py pull 会让 N 个进程同时
    遍历题单抢同一批文件 —— 除了浪费时间，还可能读到别人写到一半的 zip。
    用锁 + 标记做成「谁先到谁干，其他人等它干完」。
    """
    with _PULL_LOCK:
        if _PULL_DONE.get(events_id):
            return
        try:
            ensure_pulled(events_id)
        except Exception as e:
            log(f"附件同步失败（继续）：{e}")
        _PULL_DONE[events_id] = True


def pod_address(events_id: str, task: dict, tok: str) -> str | None:
    # 平台差异封装在 cf.pod_address：容器题返回 host:port，非容器题返回 None
    return cf.pod_address(events_id, task, tok)


def build_prompt(events_id: str, task: dict, detail: dict, pod: str | None,
                 feedback: str | None, brief: str | None = None,
                 hints: list[str] | None = None) -> str:
    cat = str(task.get("classifyName", "")).strip()
    d = task_dir(events_id, task)
    lines = [
        f"你是 {cat} 解题子 agent。目标：解出下面这道 CTF 题，输出一行 FLAG。",
        "如果你判断这道题在本次时间内解不出来，按第 3 步交一份 HANDOFF —— 那同样算交付，不算失败。",
        "",
        f"题目：{task.get('containerName')}",
        f"类别：{cat}    难度：{task.get('containerDifficulty')}",
        f"relevancyId：{task.get('relevancyId')}    containerId：{task.get('containerId')}",
        f"题目目录（已建好）：{d}",
        "附件在 files/，解压到 work/，解题脚本写在 work/。",
        f"**【路径铁律】上面说的 files/ 和 work/ 都是 {d} 下面的子目录。**",
        f"你的当前工作目录不是题目目录，所以相对路径会写错地方。一律写绝对路径：",
        f"  解压目标 {d}/work/，脚本 {d}/work/exp.py，笔记 {d}/work/plan.md，产物 {d}/work/flag.txt",
        "禁止在当前工作目录（项目根）里创建、修改、删除任何文件——",
        "那里是编排器自己的代码目录，不属于你；写进去会污染工具链。",
    ]
    if brief:
        lines += ["", "== 团队简报（来自黑板，别的成员留下的）==", brief]
    if hints:
        lines += ["", "== 机械快筛线索（只作方向提示；候选 flag 必须由独立验证官复现）=="]
        lines += [f"  · {h}" for h in hints[:12]]
    if pod:
        lines.append(f"容器靶机：{pod}（只打这个地址）")
    elif str(task.get("containerType")) == "2":
        lines.append("注意：平台暂未返回靶机地址，若无法连接请在结论里说明。")
    content = (detail.get("containerContent") or "").strip()
    if content:
        lines += ["", "题面：", content]
    lines += [
        "",
        "== 第 0 步：分诊（先做完再动手，不许跳过）==",
        "读完题面、file、checksec、strings 之后，先输出一行分诊结论：",
        "  分诊: gradient=<有|无> 理由=<一句话>",
        "判据：",
        "  gradient=有 —— 有中间反馈：报错信息、可打印的中间值、本地可复现的崩溃地址、能逐步逼近的数值。",
        "  gradient=无 —— 错一个字节就静默失败：自定义 VM/字节码、状态机、GC/内存管理、",
        "                 需要精确布局的 pwn、只能靠整体跑通来验证的协议实现，",
        "                 以及任何「试错拿不到方向」的结构。",
        "",
        "== 第 1 步：gradient=无 的题，强制先纸上推演 ==",
        "写第一行 exp 之前，先把 work/plan.md 写出来，四块内容：",
        "  1) 结构：这道题有哪几层（协议 / 指令集 / 内存布局 / 校验逻辑），每层的状态存在哪。",
        "  2) 边界清单：把所有「读入 → 检查 → 写入」的位置列成表，逐条写它的检查条件。",
        "  3) 可疑点：哪条检查与它保护的数据结构不匹配（检查的是 A，实际用的是 B）。",
        "  4) 验证方式：每个可疑点用哪条命令能证伪；证伪不了的标 [未验证假设]。",
        "写完 plan.md 再动手。禁止「先跑起来看看」——在无梯度题里那等于随机游走。",
        "",
        "== 第 2 步：时间盒 ==",
        "单题 20 分钟。到点无论进展如何，停下来写 HANDOFF。",
        "连续两轮没有产生任何新事实（没有新报错、没有新偏移、没有新分支），强制换方向并记录。",
        "",
        "== 第 3 步：交接契约（解不出时必须交，这算交付）==",
        "回答里必须包含这一段，且必须写具体，不许写「已尝试多种方法」这种空话：",
        "  HANDOFF:",
        "    走到哪：<已确认的事实，每条带可复现的命令或地址>",
        "    被证伪：<试过并排除的方向，写清为什么排除>",
        "    下一步：<接手的人第一件该做的事，具体到函数名/文件偏移/命令>",
        "    卡在哪：<缺什么才能继续：调试器？符号？设备？还是一个没想通的语义？>",
        "    产物：<work/ 下哪些文件有用，plan.md 在哪>",
        "这五行齐全且事实准确，这道题就算交付完成——比硬凑一个错 flag 有价值得多。",
        "",
        "== 硬规则 ==",
        "0. 禁止查看任何本地历史答案：不要打开 docs/、challenges/ 下的旧 flag.txt、writeup.md、RUN-LOG、备份文件；只依据本次题面/附件/靶机重新求解。",
        "1. flag 必须来自实际推导/利用，写出可复现的命令或脚本。",
        "2. 不要向平台提交 flag（提交由监控脚本统一做）。",
        "3. 只打题目容器/本平台，不扫内网、不用平台自身漏洞。",
        "4. 拿到 flag 时，最后一行必须是：FLAG: flag{...}",
        "5. 先核对已解出的字节序列/中间结果，再扩展思路；无证据时不要枚举大量编码或爆破。",
        "6. 不要为了产出而编造 flag。拿不到就交 HANDOFF，编造的 flag 会被平台判错并浪费提交配额。",
        "",
        "== 给团队留话（重要，别跳过）==",
        "你是长驻的 %s 专家，后面还会有同类题投给你，别的类别也可能踩到你这条经验。"
        % (cat or "CTF"),
        "凡是这次学到的、对**同类别下一道题**仍然成立的东西，单独写一行：",
        "    SHARE: <一句话，写清楚「什么条件下成立」和「怎么做」>",
        "好例子：`SHARE: 附件是 .pyc 且 magic 为 0x0d0d0a0d 时是 Python 2.7，用 uncompyle6 而不是 decompyle3`",
        "好例子：`SHARE: 64 位指针在用户态高两字节恒为 0，逐字节泄露时可以从第 6 字节往回爆`",
        "坏例子：`SHARE: 这道题很难`／`SHARE: 用了 z3`（没有条件也没有做法，别人用不上）",
        "最多写 3 条。解出来了也写——你走通的那条路，正是下一道同类题最该先试的。",
        "这些行会被收进团队黑板，注入到后续同类题的 prompt 里。",
    ]
    if feedback:
        lines += [
            "",
            "上一次尝试被平台判错，信息如下：",
            feedback,
            "",
            "排查顺序（必须按顺序做完再换思路）：",
            "1. 把上次提交的 flag 与本次解出的字节序列**逐字符**比对：多/少字符、大小写、0/O、1/l、3/e、下划线位置。",
            "2. 核对格式：必须是 flag{...}，无空格、无换行、无多余引号。",
            "3. 容器题确认 flag 来源：页面展示值 ≠ 真实值，真实 flag 通常在容器内 /flag.txt 或需要利用才能读到。",
            "4. 以上都排除后，再换攻击思路，并在 writeup 里说明换了什么、为什么。",
        ]
    return "\n".join(lines)


def _opencode_bin() -> str:
    """定位 opencode 可执行文件。

    Windows 上 `opencode` 只是 .cmd 包装，而 subprocess 直接 CreateProcess
    不会解析 PATHEXT，于是报 WinError 2「系统找不到指定的文件」——六路派发
    全部秒退且不报错到状态机。这里显式解析到真正的 .exe。
    """
    env = os.environ.get("CF_OPENCODE")
    if env and os.path.exists(env):
        return env
    p = shutil.which("opencode")
    if p and p.lower().endswith(".exe"):
        return p
    cand = os.path.join(os.environ.get("LOCALAPPDATA", ""), "Programs",
                        "@opencodedesktop", "resources", "opencode-cli.exe")
    if os.path.exists(cand):
        return cand
    return p or "opencode"


def run_solver(agent: str, prompt: str, model: str, timeout: int,
               session: str | None = None) -> tuple[str | None, str, str | None]:
    """跑一次 agent。

    session 非空时用 `--session <id>`：会话不存在则创建，存在则**续跑**。
    这是 worker 从"一次性散工"变成"长驻专家"的关键 —— 同一分类的题
    投进同一个会话，上下文里就累积了这一类题的解法习惯和已排除的死路。
    """
    cmd = [_opencode_bin(), "run", "--agent", agent, "--auto",
           "--format", "json", "--model", model]
    if session:
        cmd += ["--session", session]
    cmd.append(prompt)
    # 输出必须落文件，不能用管道：opencode 会 fork 后台 server 继承 stdout，
    # subprocess.run 的管道永远等不到 EOF，agent 早就跑完了线程还挂着，
    # 占着并发 slot 直到 30 分钟 timeout。
    out_f = tempfile.NamedTemporaryFile(mode="w+", suffix=".json", delete=False, encoding="utf-8")
    out_f.close()
    if process_control.is_cancelled(session):
        try:
            os.unlink(out_f.name)
        except OSError:
            pass
        return None, "[CANCELLED] before process start", None
    process = None
    cancelled = False
    timed_out = False
    try:
        with open(out_f.name, "w", encoding="utf-8") as fh:
            kwargs = {
                "cwd": ROOT, "stdout": fh, "stderr": subprocess.STDOUT,
                "creationflags": getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
                    if os.name == "nt" else 0,
                "start_new_session": os.name != "nt",
            }
            process = subprocess.Popen(cmd, **kwargs)
            process_key = session or f"pid:{process.pid}"
            process_control.register(process_key, process)
            deadline = time.monotonic() + max(1, timeout)
            while True:
                if process_control.is_cancelled(process_key):
                    cancelled = True
                    break
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    timed_out = process.poll() is None
                    break
                try:
                    process.wait(timeout=min(0.5, remaining))
                    break
                except subprocess.TimeoutExpired:
                    continue
            if process_control.is_cancelled(process_key):
                cancelled = True
            if cancelled or timed_out:
                process_control.cancel_session(process_key)
                try:
                    process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=3)
        with open(out_f.name, encoding="utf-8", errors="replace") as fh:
            out = fh.read()
        if cancelled:
            return None, "[CANCELLED] verifier approved another solver branch", None
        if timed_out:
            return None, (out[-4000:] or "[TIMEOUT]"), None
    finally:
        process_control.unregister(process_key if process is not None else session, process)
        try:
            os.unlink(out_f.name)
        except Exception:
            pass
    texts = []
    session = None
    for line in out.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            ev = json.loads(line)
        except Exception:
            continue
        session = ev.get("sessionID") or session
        if ev.get("type") == "text":
            texts.append((ev.get("part") or {}).get("text", ""))
        elif ev.get("type") == "error":
            err = ev.get("error") or {}
            texts.append(f"[ERROR] {err.get('type')}: {err.get('message')}")
    final = "\n".join(texts) if texts else out
    flag = extract_flag(final)
    return flag, final[-4000:], session


def run_swarm_solver(agent: str, prompt: str, model: str, timeout: int,
                     session: str | None = None) -> tuple[str | None, str, str | None]:
    """Run solver/recon/rescue roles under the shared solver-call budget."""
    with AGENT_CALL_SEMAPHORE:
        if process_control.is_cancelled(session):
            return None, "[CANCELLED] before semaphore release", session
        return run_solver(agent, prompt, model, timeout, session=session)


def run_swarm_verifier(agent: str, prompt: str, model: str, timeout: int,
                       session: str | None = None) -> tuple[str | None, str, str | None]:
    """Use reserved permits so solver fan-out cannot starve independent verification."""
    with VERIFIER_CALL_SEMAPHORE:
        if process_control.is_cancelled(session):
            return None, "[CANCELLED] before verifier permit", session
        return run_solver(agent, prompt, model, timeout, session=session)


# run_swarm dispatches verifier calls to the reserved pool when this hook exists.
run_swarm_solver.verifier_runner = run_swarm_verifier
run_swarm_solver.cancel_session = process_control.cancel_session
run_swarm_solver.reset_session = process_control.reset_session


def _looks_like_placeholder(inner: str) -> bool:
    """判断 flag{...} 里面那段是不是占位符而不是真答案。

    这条很重要：`build_prompt` 会把题面原文丢给 agent，而题面里几乎必然
    写着「flag 格式：flag{...}」。兜底正则如果照单全收，就会把 `flag{...}`
    四个字符当成答案提交上去 —— 平台判错、扣提交配额、还把 wrong 计数
    打上去，最后表现为「这题的 flag 怎么都不对」。
    """
    s = inner.strip()
    if len(s) < 3:
        return True
    if not any(ch.isalnum() for ch in s):          # 全是点号/横线/下划线
        return True
    if len(set(s)) == 1:                            # 全是同一个字符
        return True
    if set(s) <= set("-_. "):                       # 全是分隔符组合
        return True
    compact = s.replace("-", "").replace("_", "")
    if compact and len(set(compact)) == 1 and not compact.isalnum():
        return True
    if "0000-0000" in s or s.lower() in ("uuid", "your_flag", "redacted"):  # 常见模板
        return True
    return False


def extract_flag(text: str) -> str | None:
    """从 agent 输出里取 flag。

    优先认显式的 `FLAG:` 行 —— 那是 prompt 里硬性要求的格式。只有找不到
    时才退到全文本扫描。

    **两条路径都必须过占位符过滤**。最早只给兜底路径加了过滤，结果 agent
    老老实实按格式输出 `FLAG: flag{...}`（照抄题面里的格式说明）就直接
    透过去提交了 —— 比不过滤更糟，因为它长得像正确答案。
    """
    for cand in reversed(re.findall(r"FLAG:\s*(flag\{[^}\n]{1,128}\})", text)):
        if _looks_like_placeholder(cand[5:-1]):
            continue
        return cand
    for cand in reversed(re.findall(r"flag\{[^}\n]{1,128}\}", text)):
        if _looks_like_placeholder(cand[5:-1]):
            continue
        return cand
    return None


def submit(events_id: str, rel: str, flag: str, tok: str) -> tuple[bool, str]:
    """提交的唯一入口。真正的请求在 cf.submit_flag —— 这里只负责加锁。

    别再往这个函数里抄一份请求体：那是上一版的问题。两份副本换平台时
    会静默不同步，表现为「一直在提交，一次都没成功」，而且不报错。
    """
    with SUBMIT_LOCK:
        return cf.submit_flag(events_id, str(rel), flag, tok)


SHARE_RE = re.compile(r"^\s*SHARE\s*[:：]\s*(.+?)\s*$", re.IGNORECASE | re.MULTILINE)

# agent 会把这些文件当交付物写。SHARE 往往只出现在这里，stdout 里没有。
NOTE_FILES = ("HANDOFF.md", "writeup.md", "plan.md", "notes.md")
NOTE_MAX_BYTES = 256 * 1024


def _read_note_files(cdir: str) -> str:
    """把 agent 写出的交付文档拼起来，供 harvest_shares 扫。

    除了题目根目录，还要看 `work*/` —— 实测 agent 习惯把 HANDOFF.md 和
    writeup.md 写进自己的 work 目录（本轮 08 的 SHARE 就在
    `08-PWN-UserManager/work/HANDOFF.md:113`），根目录是空的。

    只读已知文件名 + 一级子目录，不递归：`work/` 下常有几十个中间脚本，
    全读既慢，又容易把调试输出里的噪音当成团队事实。
    """
    dirs = [cdir]
    try:
        for name in sorted(os.listdir(cdir)):
            p = os.path.join(cdir, name)
            if os.path.isdir(p) and name.startswith("work"):
                dirs.append(p)
    except Exception:
        pass

    chunks = []
    for d in dirs:
        for name in NOTE_FILES:
            p = os.path.join(d, name)
            if not os.path.isfile(p):
                continue
            try:
                if os.path.getsize(p) > NOTE_MAX_BYTES:
                    continue
                with open(p, encoding="utf-8", errors="replace") as fh:
                    chunks.append(fh.read())
            except Exception:
                continue
    return "\n".join(chunks)


def harvest_shares(text: str | None, category: str, worker: str, rel: str) -> int:
    """把 worker 输出里的 `SHARE:` 行收进黑板。

    这是团队唯一的「知识上行通道」。worker 在自己的会话里学到的东西，
    如果不主动写出来，下一个接手同类题的人（哪怕是同一个长驻会话）
    在上下文被压缩之后也拿不到。所以这条通道必须是显式的、一行的、
    不依赖模型自觉总结的。

    格式约定只认一行：
        SHARE: <一句可复用的结论>
    一张题解里可以有多条。收满 MAX_SHARES_PER_RUN 条就停，防止某个
    worker 刷几百行把同类题的简报撑爆。
    """
    if not BLACKBOARD or not text:
        return 0
    n = 0
    seen: set[str] = set()
    for m in SHARE_RE.finditer(text):
        fact = m.group(1).strip()
        # 上限放到 1200：400 太紧了。实测一条有价值的堆利用笔记（条件 +
        # 现象 + 做法）很容易写到 400 以上，卡在 400 会把最好的那几条
        # 静默丢掉 —— 而短的那几条通常本来就是废话。
        if not fact or len(fact) < 8 or len(fact) > 1200:
            continue
        if fact in seen:
            continue
        seen.add(fact)
        try:
            if BLACKBOARD.add_fact(category or "general", fact, f"{worker}@{rel}"):
                n += 1
        except Exception:
            pass
        if n >= MAX_SHARES_PER_RUN:
            break
    if n:
        log(f"[{rel}] 黑板新增 {n} 条团队事实（来自 {worker}）")
    return n


# 解完要清掉的产物：中间脚本、推导笔记、历史 flag。
# 保留 files/ task.json 题目.md —— 那是资产，删了就得重新下载附件。
CLEAN_DIRS = ("work", "work_r2", "work_r3", "work_r4")
CLEAN_FILES_PREFIX = ("writeup", "flag")
CLEAN_FILES_EXACT = ("submit.log", "plan.md", "HANDOFF.md", "notes.md")
CLEAN_KEEP = {"files", "task.json", "题目.md"}


def clean_task_products(cdir: str) -> tuple[int, int]:
    """删掉一道题的解题产物，保留资产。返回 (删文件数, 释放字节)。"""
    if not os.path.isdir(cdir):
        return 0, 0
    n = 0
    freed = 0
    for entry in list(os.listdir(cdir)):
        if entry in CLEAN_KEEP:
            continue
        p = os.path.join(cdir, entry)
        if os.path.isdir(p):
            if entry in CLEAN_DIRS or entry.startswith("work"):
                for r, _ds, fs in os.walk(p):
                    for f in fs:
                        try:
                            freed += os.path.getsize(os.path.join(r, f))
                        except OSError:
                            pass
                        n += 1
                shutil.rmtree(p, ignore_errors=True)
        elif os.path.isfile(p):
            if entry in CLEAN_FILES_EXACT or entry.startswith(CLEAN_FILES_PREFIX):
                try:
                    freed += os.path.getsize(p)
                except OSError:
                    pass
                try:
                    os.remove(p)
                    n += 1
                except OSError:
                    pass
    return n, freed


def solve_one(events_id: str, task: dict, tok: str, st: dict, opts) -> dict:
    rel = str(task.get("relevancyId"))
    bb_rel = f"{events_id}:{rel}"  # blackboard keys are competition-scoped
    entry = st["tasks"].setdefault(rel, {})
    cat = str(task.get("classifyName", "")).strip().lower()
    agent = AGENT_OF.get(cat)
    if not agent:
        entry.update(status="skipped", error=f"unknown category {cat}")
        save_state(st)
        return entry
    entry.update(seq=task.get("sequence"), name=task.get("containerName"), category=cat,
                 status="running", updated=time.strftime("%F %T"))
    save_state(st)

    # 快筛只提供候选线索，绝不绕过蜂群独立验证或直接提交。
    pre = PRETEST_CACHE.get(rel) or {}
    pretest_candidate = pre.get("flag")
    hints = list(pre.get("hints") or [])
    if pretest_candidate:
        candidate_hint = swarm_mod.pretest_candidate_hint(pretest_candidate)
        if candidate_hint:
            hints.append(candidate_hint)
        # 消费本轮快筛命中，防止后续轮次继续走捷径。
        pre["flag"] = None

    # 演练不许向平台要资源。pod_address 不是只读：它先 GET instanceEntry，
# 拿不到就 POST /container 真起一个靶机容器 —— 演练一遍会在服务器上留下
# 一堆孤立容器，还把端口池吃掉。dry-run 直接给个假地址。
    if opts.dry_run:
        pod = "<dry-run>" if str(task.get("containerType")) == "2" else None
    else:
        pod = pod_address(events_id, task, tok)
    if str(task.get("containerType")) == "2" and not pod and not opts.dry_run:
        entry.update(status="waiting-pod", error="no pod yet", updated=time.strftime("%F %T"))
        save_state(st)
        log(f"[{rel}] 等待靶机：{task.get('containerName')}")
        return entry

    detail = cf.fetch_detail(events_id, rel, tok, pod)

    # 附件同步只在本次运行里做一次。原来是每题都跑 ensure_pulled，
    # 9 路并发就是 9 个 `cf.py pull` 同时遍历整份题单、抢同一批目标文件，
    # 既浪费又可能互相踩。改成全局一次 + 锁。
    if not opts.dry_run:
        _pull_once(events_id)

    feedback = None
    if entry.get("attempts"):
        feedback = (f"- 上次提交的 flag：{entry.get('flag') or '(未记录)'}\n"
                    f"- 平台返回：{(entry.get('error') or '未知')[:600]}")

    # 长驻 worker：同一分类反复投进同一个会话，上下文里累积这一类题的
    # 解法习惯与已排除的死路。换 session id 就等于换一个新人重新开始。
    worker = "DACTF/per-challenge-role-sessions"
    brief = None
    if BLACKBOARD:
        try:
            brief = BLACKBOARD.brief_for(bb_rel, cat)
        except Exception as e:
            log(f"[{rel}] 黑板读取失败（忽略）：{e}")
    # 主控开局给的初判方向，接在黑板简报后面
    tp = TRIAGE_PLAN.get(rel) or {}
    if tp.get("first_move"):
        brief = (brief or "") + f"\n\n== 主控初判 ==\n{tp.get('first_move')}"
    prompt = build_prompt(events_id, task, detail, pod, feedback, brief=brief, hints=hints)
    log(f"[{rel}] 派发 {agent} → worker={worker}：{str(task.get('containerName')).strip()}"
        + (f" -> {pod}" if pod else "")
        + (f"  [简报 {len(brief)}B / 快筛 {len(hints)} 条]" if brief or hints else ""))
    if opts.dry_run:
        log(f"[{rel}] DRY-RUN，跳过实际解题。prompt 前 300 字：{prompt[:300]!r}")
        return entry

    # DACTF：每题独立 Recon → Solver → Verifier；必要时最多一次 Rescue。
    # 每个角色拥有独立且按题目隔离的会话，绝不复用跨题的类别会话。
    solver_models = tuple(
        value.strip() for value in (opts.solver_models or "").split(",") if value.strip()
    )
    swarm_config = swarm_mod.SwarmConfig(
        timeout_seconds=opts.timeout,
        solver_models=solver_models,
        verifier_model=opts.verifier_model or "",
        rescue_model=opts.rescue_model or "",
    )
    swarm_result = swarm_mod.run_swarm(
        f"{events_id}:{rel}", agent, prompt, opts.model, opts.timeout,
        run_swarm_solver, config=swarm_config, blackboard=BLACKBOARD
    )
    flag = swarm_mod.verified_submission_candidate(swarm_result)
    tail, session = swarm_result.transcript, swarm_result.session
    log(f"[{rel}] 蜂群路由：{' -> '.join(swarm_result.routed_agents) or agent}；角色：{', '.join(swarm_result.roles_run)}；证据：{len(swarm_result.evidence)} 条")
    entry["attempts"] = int(entry.get("attempts", 0)) + 1
    entry["session"] = session
    entry["swarm_roles"] = list(swarm_result.roles_run)
    entry["verified"] = bool(swarm_result.verified)
    entry["routed_agents"] = list(swarm_result.routed_agents)
    entry["evidence_count"] = len(swarm_result.evidence)
    entry["failed_agents"] = list(swarm_result.failed_agents)
    entry["task_graph"] = list(swarm_result.task_graph)
    if BLACKBOARD and swarm_result.failed_agents:
        for failed_agent in swarm_result.failed_agents:
            try:
                BLACKBOARD.record_attempt(
                    bb_rel, f"FAILED_ROUTE: {failed_agent}",
                    "本轮未产出独立验证通过的候选；后续重试会优先避开该专家路线",
                    failed_agent
                )
            except Exception as e:
                log(f"[{rel}] 失败路线记录失败（忽略）：{e}")
    if BLACKBOARD and swarm_result.evidence:
        for evidence in swarm_result.evidence:
            try:
                BLACKBOARD.add_evidence(
                    bb_rel, evidence.get("kind", ""), evidence.get("source", ""),
                    evidence.get("summary", ""), evidence.get("confidence", 0.5), agent
                )
            except Exception as e:
                log(f"[{rel}] 证据账本写入失败（忽略）：{e}")
    if not flag:
        entry.update(status="failed", error=(tail or "no flag")[-600:], updated=time.strftime("%F %T"))
        save_state(st)
        # 失败也要进黑板：重派时 worker 能看到「这条路走过、结果是这个」，
        # 而不是从零再撞一次同一堵墙。
        if BLACKBOARD:
            try:
                BLACKBOARD.record_attempt(
                    bb_rel,
                    f"第 {entry['attempts']} 轮：按 {cat} 常规路径求解，未产出 flag",
                    (tail or "no flag")[-500:],
                    agent)
            except Exception:
                pass
        log(f"[{rel}] 未拿到 flag（attempt {entry['attempts']}）")
        return entry

    entry["flag"] = flag
    log(f"[{rel}] 得到 flag：{flag}")
    if BLACKBOARD:
        try:
            BLACKBOARD.record_attempt(bb_rel, "蜂群产出候选并通过独立验证", "VERIFIED；等待平台接受", agent)
            # SHARE 行不只在 stdout 里。实测 agent 会把结论写进它自己产出的
            # writeup.md / HANDOFF.md —— 那是它的「交付物」，stdout 只是一段
            # 摘要。只扫 stdout 的 tail 会漏掉全部 SHARE（本轮 08 就是这样：
            # SHARE 安静躺在 HANDOFF.md:113，黑板一条没收到）。
            harvest_shares(tail, cat, agent, rel)
            harvest_shares(_read_note_files(task_dir(events_id, task)),
                           cat, agent, rel)
        except Exception:
            pass
    if opts.no_submit:
        entry.update(status="solved-local", updated=time.strftime("%F %T"))
        save_state(st)
        return entry

    ok, msg = submit(events_id, rel, flag, tok)
    if ok:
        entry.update(status="solved", submitted=True, submit_msg=msg, updated=time.strftime("%F %T"))
        if BLACKBOARD:
            BLACKBOARD.mark_solved(bb_rel, flag, agent)
        log(f"[{rel}] 提交成功 ✅ {msg}")
        if opts.visualize:
            try:
                subprocess.Popen([sys.executable, os.path.join(HERE, "visualize.py"),
                                  "--task", str(task.get("containerName")),
                                  "--flag", flag], cwd=ROOT,
                                 env={**os.environ, "CF_USER": opts.user, "CF_PASS": opts.password})
            except Exception as e:
                log(f"[{rel}] 可视化失败：{e}")
    else:
        wrong = int(entry.get("wrong", 0)) + 1
        entry.update(status="failed", wrong=wrong, error=msg, updated=time.strftime("%F %T"))
        log(f"[{rel}] 提交失败 ❌ {msg}")
        if wrong > opts.max_wrong:
            entry.update(status="wrong-answer")
            log(f"[{rel}] 已判错 {wrong} 次，停止自动重试（放宽用 --max-wrong，或人工接手）")
    save_state(st)
    return entry


def scan(events_id: str, tok: str, st: dict, opts) -> list[dict]:
    tasks = cf.fetch_tasks(events_id, tok)

    # 快筛：机械事实 + 优先级。每道题只算一次，结果留在 PRETEST_CACHE 里
    # 供 solve_one 复用，避免扫描每轮重复解压。
    if not opts.no_pretest:
        for t in tasks:
            rel = str(t.get("relevancyId"))
            if rel in PRETEST_CACHE:
                continue
            try:
                PRETEST_CACHE[rel] = pretest.analyze(task_dir(events_id, t), t)
            except Exception as e:
                PRETEST_CACHE[rel] = {"flag": None, "priority": 50,
                                      "hints": [f"pretest 失败：{e}"], "files": []}

    new = []
    for t in tasks:
        rel = str(t.get("relevancyId"))
        solved = t.get("isCorrect") == "0"
        e = st["tasks"].get(rel)
        if solved:
            if e:
                e["status"] = "solved"
            else:
                st["tasks"][rel] = {"seq": t.get("sequence"), "name": t.get("containerName"),
                                    "category": str(t.get("classifyName")).lower(),
                                    "status": "solved", "attempts": 0,
                                    "updated": time.strftime("%F %T")}
            continue
        if e is None:
            st["tasks"][rel] = {"seq": t.get("sequence"), "name": t.get("containerName"),
                                "category": str(t.get("classifyName")).lower(),
                                "status": "todo" if (st.get("baseline") or opts.all_unsolved) else "seen",
                                "attempts": 0, "updated": time.strftime("%F %T")}
            if st["tasks"][rel]["status"] == "todo":
                new.append(t)
                log(f"发现新题：{t.get('sequence')} {t.get('classifyName')} {str(t.get('containerName')).strip()}")
        elif e.get("status") in ("todo", "failed", "waiting-pod", "dry-run") \
                and e.get("attempts", 0) < opts.max_attempts:
            # dry-run 是演练留下的痕迹（老版本会写进 state），它不是终态，
            # 也不该靠 status 猜「这题做过了没有」——那是 attempts 的事。
            # 注意不能把 seen 放进来：seen 是 baseline 闸门的产物，首次启动
            # 只登记不派发，放进来等于把那个闸门拆了。
            if e.get("status") == "dry-run":
                e["status"] = "todo"
            new.append(t)

    # 清理平台侧已不存在的题（删题重建、题被停用）。不清的话旧 id 会永久
    # 留在 state 里：seq 和新题撞号，日志看起来正常，实际派给一个不存在的题。
    # 已解出的记录保留，否则题库一改历史成绩就消失。
    live = {str(t.get("relevancyId")) for t in tasks}
    for rid, e in list(st["tasks"].items()):
        if rid not in live and e.get("status") not in ("solved", "solved-local"):
            st["tasks"].pop(rid, None)
            log(f"清理已不在题库的条目：id={rid} {e.get('name')}")

    # 派发顺序由快筛优先级决定，不是平台返回顺序。
    # 首杀窗口里「先做哪道」比「同时做几道」重要得多。
    new.sort(key=lambda t: -(PRETEST_CACHE.get(str(t.get("relevancyId")), {})
                             .get("priority") or 0))
    if new:
        log("派发队列（按优先级）：" + " | ".join(
            f"{PRETEST_CACHE.get(str(t.get('relevancyId')), {}).get('priority', 50)}:"
            f"{str(t.get('containerName')).strip()[:16]}" for t in new[:13]))

    st["baseline"] = True
    save_state(st)
    return new


def triage(events_id: str, tasks: list[dict], opts) -> dict[str, dict]:
    """开局分诊：让 ctf-commander 看一遍题单，产出派发顺序 + 每题初判。

    只调用一次，不是每题一次。成本固定（一个会话），收益是：
      · 把「看着简单其实要等靶机」的题往后排，避免占着并发槽空等
      · 把「看着复杂其实有套路」的题提前，抢首杀
      · 给每题一句 first_move，worker 不用从零想入手点

    解析失败时返回空字典，调度退化为纯快筛优先级 —— 不阻塞主流程。
    """
    if not tasks or opts.no_triage or opts.dry_run:
        return {}

    lines = [
        "你是本次比赛的主控（commander）。下面是题单和机械快筛事实。",
        "任务：给出派发顺序，并给每题一句初判方向。",
        "",
        "输出格式：每题一行，四个字段用竖线 | 分隔，不要 JSON、不要表头、不要额外说明。",
        "  序号|<relevancyId>|<一句话判断>|<接手第一步>",
        "示例：",
        "  1|6|纯图片，尾部有 64 字节多余数据，先看结构|按 4 字节分组打印尾随数据，找 magic 和长度字段",
        "  2|21|经典栈溢出，无 PIE 无 canary|直接算偏移打 ret2text，不必先泄地址",
        "",
        "字段里**绝对不能出现竖线 |**（它只在分隔处出现）。判断和第一步各写一句话，不要换行。",
        "",
        "排序原则：",
        "  1. 30 秒内能出结果的排最前（明文、单层编码、结构明显的微题）",
        "  2. 有靶机的题不要排最前 —— 容器分配要时间，排前面等于占着槽位空等",
        "  3. 需要大量爆破 / 手写数学库的排最后",
        "",
        "== 题单 ==",
    ]
    for t in tasks:
        rel = str(t.get("relevancyId"))
        pre = PRETEST_CACHE.get(rel) or {}
        lines.append(
            f"\n[{rel}] {str(t.get('containerName')).strip()}"
            f"  类别={t.get('classifyName')}  难度={t.get('containerDifficulty')}"
            f"  快筛优先级={pre.get('priority', 50)}  容器类型={t.get('containerType')}")
        for h in (pre.get("hints") or [])[:6]:
            lines.append(f"    · {h}")

    prompt = "\n".join(lines)
    log(f"开局分诊：{len(tasks)} 道题交给 ctf-commander（一次会话，非每题一次）")
    _, tail, _ = run_solver("ctf-commander", prompt, opts.model,
                            min(900, opts.timeout), session=COMMANDER_SESSION)
    out: dict[str, dict] = {}
    # 行式解析，不用 JSON。JSON 的坑是模型会在字符串里塞裸双引号或裸换行，
    # 一次分诊就白烧一个会话（实测 `Expecting ',' delimiter: line 1 column 936`）。
    # 竖线分隔 + maxsplit 对任何脏输出都免疫。
    for line in (tail or "").splitlines():
        line = line.strip().lstrip("-*• \t")
        if "|" not in line:
            continue
        parts = line.split("|", 3)
        if len(parts) < 4:
            continue
        try:
            order = int(re.sub(r"[^0-9]", "", parts[0]) or 99)
        except Exception:
            continue
        rel = re.sub(r"[^0-9A-Za-z_-]", "", parts[1])
        if not rel:
            continue
        out[rel] = {
            "order": order,
            "why": parts[2].strip()[:200],
            "first_move": parts[3].strip()[:400],
        }
    if out:
        log(f"分诊完成：{len(out)} 道题有排序")
        for rel, v in sorted(out.items(), key=lambda kv: kv[1]["order"])[:13]:
            log(f"  #{v['order']:>2} [{rel}] {v['why']}")
    else:
        log("分诊：输出里没解析出任何行，退化为快筛优先级")
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description="题库监控 + 蜂群解题（默认仅本地验证，不自动提交）")
    ap.add_argument("--events", default="")
    ap.add_argument("--interval", type=int, default=60)
    ap.add_argument("--all-unsolved", action="store_true")
    ap.add_argument("--max-parallel", type=int, default=9,
                    help="同时处理的题目数")
    ap.add_argument("--max-agent-parallel", type=int, default=9,
                    help="全局同时运行的 Agent 进程上限（含单题并行 solver）")
    ap.add_argument("--max-attempts", type=int, default=3)
    ap.add_argument("--max-wrong", type=int, default=2,
                    help="同一题被平台判错几次后停止自动重试（默认 2，与 AGENTS.md 的「判错 2 次转人工」一致）")
    ap.add_argument("--model", default=os.environ.get("CF_MODEL", "bailian/deepseek-v4.1-flash-1017"))
    ap.add_argument("--solver-models", default=os.environ.get("CF_SOLVER_MODELS", ""),
                    help="可选的逗号分隔 Solver 模型列表；需先在 OpenCode 中配置对应 provider")
    ap.add_argument("--verifier-model", default=os.environ.get("CF_VERIFIER_MODEL", ""),
                    help="可选独立验证模型；留空则沿用 --model")
    ap.add_argument("--rescue-model", default=os.environ.get("CF_RESCUE_MODEL", ""),
                    help="可选救援模型；留空则沿用 --model")
    ap.add_argument("--timeout", type=int, default=2700)
    ap.add_argument("--user", default=os.environ.get("CF_USER", ""))
    ap.add_argument("--password", default=os.environ.get("CF_PASS", ""))
    ap.add_argument("--no-submit", dest="no_submit", action="store_true",
                    help="只解题不提交（默认安全模式）")
    ap.add_argument("--auto-submit", dest="no_submit", action="store_false",
                    help="仅在比赛规则明确允许且目标范围已确认时启用自动提交")
    ap.set_defaults(no_submit=True)
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--visualize", action="store_true")
    ap.add_argument("--once", action="store_true")
    ap.add_argument("--deadline", default="",
                    help="HH:MM，到点自动收工退出（零人工挂机的退出条件）")
    ap.add_argument("--no-pretest", action="store_true", help="关闭机械快筛")
    ap.add_argument("--no-triage", action="store_true", help="跳过开局分诊，纯按快筛优先级派发")
    ap.add_argument("--status", action="store_true", help="查看监控是否在运行")
    ap.add_argument("--stop", action="store_true", help="停止正在运行的监控")
    ap.add_argument("--force", action="store_true", help="忽略已有实例，强制启动")
    opts = ap.parse_args()

    if opts.max_parallel < 1 or opts.max_agent_parallel < 1:
        ap.error("--max-parallel 和 --max-agent-parallel 必须大于 0")
    if opts.timeout < 1 or opts.timeout > 3300:
        ap.error("--timeout 必须在 1 到 3300 秒之间，以保证 SQLite 任务租约有安全余量")
    global AGENT_CALL_SEMAPHORE
    AGENT_CALL_SEMAPHORE = threading.BoundedSemaphore(opts.max_agent_parallel)

    if opts.stop:
        return stop_monitor()
    old_pid = read_pid()
    if opts.status:
        if old_pid and pid_alive(old_pid):
            print(f"RUNNING pid={old_pid}")
        else:
            print("NOT_RUNNING")
        return 0
    if old_pid and pid_alive(old_pid) and not opts.force:
        print(f"ALREADY_RUNNING pid={old_pid} (use --stop or --force)")
        return 1
    with open(PID_FILE, "w", encoding="utf-8") as f:
        f.write(str(os.getpid()))

    def _cleanup_pid() -> None:
        try:
            if read_pid() == os.getpid():
                os.remove(PID_FILE)
        except Exception:
            pass

    atexit.register(_cleanup_pid)

    tok = login_if_needed(opts.user, opts.password)
    events_id = opts.events or cf.load_conf().get("eventsId")
    if not events_id:
        import types
        events_id = cf.resolve_events(types.SimpleNamespace(events=opts.events))
    st = load_state()
    if str(st.get("eventsId")) != str(events_id):
        st = {"eventsId": str(events_id), "baseline": False, "tasks": {}}
        save_state(st)

    # 回收上次进程留下的 running 僵尸。进程被 Ctrl+C / kill / 崩溃时，
    # 正在跑的 entry 会停在 running，而 scan 只在 todo/failed/waiting-pod
    # 里派发 —— 这些题会永久占着并发槽，后面的题永远轮不上。
    orphans = [r for r, e in st["tasks"].items() if e.get("status") == "running"]
    if orphans:
        for r in orphans:
            st["tasks"][r].update(status="failed",
                                  error="orphaned: 上次进程退出时未收尾",
                                  updated=time.strftime("%F %T"))
        save_state(st)
        log(f"回收孤儿 running 记录 {len(orphans)} 条：{', '.join(sorted(orphans))}")

    log(f"监控启动 eventsId={events_id} interval={opts.interval}s model={opts.model} "
        f"all_unsolved={opts.all_unsolved} dry_run={opts.dry_run}")

    # 黑板：跨 worker 共享事实。落文件而不是放内存，进程重启后团队记忆还在。
    global BLACKBOARD
    try:
        BLACKBOARD = bb_mod.Blackboard()
        log(f"黑板已挂载：{BLACKBOARD.path}")
    except Exception as e:
        BLACKBOARD = None
        log(f"黑板初始化失败（退化为无共享，不影响解题）：{e}")

    deadline = None
    if opts.deadline:
        try:
            hh, mm = opts.deadline.split(":")
            now = _dt.datetime.now()
            deadline = now.replace(hour=int(hh), minute=int(mm), second=0, microsecond=0)
            if deadline <= now:
                deadline += _dt.timedelta(days=1)
            log(f"收工时间：{deadline:%Y-%m-%d %H:%M}（到点自动退出）")
        except Exception as e:
            log(f"--deadline 格式错（应为 HH:MM），忽略：{e}")

    pool = futures.ThreadPoolExecutor(max_workers=max(1, opts.max_parallel))
    running: dict[str, futures.Future] = {}
    # DACTF 已改为赛事+题目+角色独立 session；同分类题目不再共享上下文。
    # 因此允许同类别并行，实际并发由 max_parallel 与全局 Agent semaphore 双重限流。

    def reap() -> None:
        for rel in [r for r, f in running.items() if f.done()]:
            fut = running.pop(rel)
            try:
                fut.result()
            except Exception as e:
                log(f"[{rel}] 任务异常：{e}")
                # 关键：solve_one 中途抛异常时 entry 会永远停在 running，
                # scan 只在 todo/failed/waiting-pod 里派发 → 这题就此失联，
                # 还永久占着一个并发槽。
                ent = st["tasks"].get(rel)
                if ent is not None and ent.get("status") == "running":
                    ent.update(status="failed",
                               error=f"exception: {e}"[:600],
                               attempts=int(ent.get("attempts", 0)) + 1,
                               updated=time.strftime("%F %T"))
                    save_state(st)

    def eligible(t: dict) -> bool:
        rel = str(t.get("relevancyId"))
        e = st["tasks"].get(rel, {})
        if rel in running:
            return False
        if e.get("status") in ("solved", "solved-local", "skipped", "wrong-answer"):
            return False
        if e.get("status") == "failed" and e.get("attempts", 0) >= opts.max_attempts:
            return False
        return True

    def run_claimed_task(t: dict):
        """Use the durable SQLite queue as the cross-process dispatch gate."""
        rel = str(t.get("relevancyId"))
        if opts.dry_run or BLACKBOARD is None:
            return solve_one(events_id, t, tok, st, opts)
        task_id = f"{events_id}:{rel}"
        owner = f"{os.getpid()}:{rel}:{time.time_ns()}"
        BLACKBOARD.enqueue_task(task_id, task_id, t, max_attempts=opts.max_attempts)
        claim = BLACKBOARD.claim_task(
            owner, lease_seconds=min(3600, max(120, opts.timeout + 300)),
            scope=task_id
        )
        if claim is None:
            queue_state = BLACKBOARD.task_status(task_id) or {}
            ent = st["tasks"].setdefault(rel, {})
            if queue_state.get("status") == "running":
                ent.update(status="queue-wait",
                           error="another monitor currently owns the durable lease",
                           updated=time.strftime("%F %T"))
            elif queue_state.get("status") == "done":
                ent.update(status="solved-local",
                           error="completed by another monitor instance",
                           updated=time.strftime("%F %T"))
            elif queue_state.get("status") == "dead":
                ent.update(status="failed", attempts=max(int(ent.get("attempts", 0)), opts.max_attempts),
                           error=queue_state.get("last_error", "durable queue retry limit reached"),
                           updated=time.strftime("%F %T"))
            else:
                ent.update(status="failed", error="durable queue claim unavailable",
                           updated=time.strftime("%F %T"))
            save_state(st)
            log(f"[{rel}] durable queue 未取得租约，状态={queue_state.get('status', 'missing')}")
            return ent
        try:
            result = solve_one(events_id, t, tok, st, opts)
            status = (result or {}).get("status")
            if status in ("failed", "waiting-pod"):
                BLACKBOARD.fail_task(task_id, owner, str((result or {}).get("error", status)),
                                     retry_delay=max(0, min(300, opts.interval)))
            else:
                BLACKBOARD.complete_task(task_id, owner)
            return result
        except Exception as exc:
            BLACKBOARD.fail_task(task_id, owner, f"{type(exc).__name__}: {exc}")
            raise

    def refresh_queue_waiters() -> None:
        """Reconcile local entries waiting on another monitor's durable lease."""
        if BLACKBOARD is None:
            return
        for rel, ent in list(st.get("tasks", {}).items()):
            if ent.get("status") != "queue-wait":
                continue
            q = BLACKBOARD.task_status(f"{events_id}:{rel}") or {}
            status = q.get("status")
            if status == "queued":
                ent.update(status="failed", error="durable task lease released; ready to retry",
                           updated=time.strftime("%F %T"))
            elif status == "done":
                ent.update(status="solved-local", error="completed by another monitor instance",
                           updated=time.strftime("%F %T"))
            elif status == "dead":
                ent.update(status="failed",
                           attempts=max(int(ent.get("attempts", 0)), opts.max_attempts),
                           error=q.get("last_error", "durable queue retry limit reached"),
                           updated=time.strftime("%F %T"))
        save_state(st)

    def dispatch(t: dict) -> bool:
        """派发一道题；题目与角色会话隔离，同类别可并行。"""
        rel = str(t.get("relevancyId"))
        # 演练不能留痕。dry-run 也走这条路径，早先无条件写 running 导致
        # 演练一遍之后 state 里 13 条全是 running，下次启动报「回收孤儿」，
        # 而回收会把它们改成 failed、白吃一次 attempts 配额。
        if not opts.dry_run:
            st["tasks"].setdefault(rel, {})["status"] = "running"
            save_state(st)
        running[rel] = pool.submit(run_claimed_task, t)
        return True

    def all_settled() -> bool:
        """所有题都到了终态？用于零人工挂机时自己收工。

        注意要排除「state 还是空的」这一种情况 —— 刚启动时 tasks 为空，
        天真的 all() 会立刻返回 True 让进程一启动就退出。
        """
        tasks = st.get("tasks") or {}
        if not tasks:
            return False
        for rel, e in tasks.items():
            s = e.get("status")
            if s in ("solved", "solved-local", "skipped", "wrong-answer"):
                continue
            if s == "failed" and e.get("attempts", 0) >= opts.max_attempts:
                continue
            return False
        return True

    def apply_triage(seq: list[dict]) -> list[dict]:
        """用 commander 的顺序重排；没有分诊结果就保持快筛顺序。"""
        plan = triage(events_id, seq, opts)
        if not plan:
            return seq
        TRIAGE_PLAN.clear()
        TRIAGE_PLAN.update(plan)
        return sorted(seq, key=lambda t: plan.get(str(t.get("relevancyId")),
                                                  {}).get("order", 99))

    try:
        if opts.once:
            st = load_state()
            refresh_queue_waiters()
            try:
                new = scan(events_id, tok, st, opts)
            except Exception as e:
                log(f"扫描失败：{e}")
                new = []
            queue = apply_triage([t for t in new if eligible(t)])
            while queue or running:
                blocked = []
                while queue and len(running) < max(1, opts.max_parallel):
                    t = queue.pop(0)
                    if not dispatch(t):
                        blocked.append(t)      # 分类忙，这题先让开，别丢
                queue = blocked + queue
                if running:
                    futures.wait(list(running.values()), return_when=futures.FIRST_COMPLETED)
                    reap()
                elif queue:
                    # 派发不再受分类锁限制；若没有运行任务却仍有队列，说明状态异常。
                    if not dispatch(queue.pop(0)):
                        log(f"派发异常，退出（队列剩 {len(queue)} 题）")
                        break
            log("单次扫描完成")
        else:
            triaged = False
            while True:
                if deadline and _dt.datetime.now() >= deadline:
                    log(f"到达收工时间 {deadline:%H:%M}，退出（在跑的任务会继续到结束）")
                    break
                reap()
                try:
                    _, chk = cf.request("GET", cf.EP["info"], token=tok)
                    if cf.is_login_error(chk):
                        tok = login_if_needed(opts.user, opts.password, force=True)
                        log("token 已过期，重新登录")
                    refresh_queue_waiters()
                    # 关键：整个进程只持有一个 st 对象。这里不能 st = load_state()，
                    # 否则子线程会继续写旧字典，把刚更新的进度覆盖掉。
                    new = scan(events_id, tok, st, opts)
                except Exception as e:
                    log(f"扫描失败：{e}")
                    new = []
                # 分诊只在第一轮做一次。后续新增的题按快筛优先级插队，
                # 不为几道新题再烧一次 commander 会话。
                if not triaged and new:
                    new = apply_triage(new)
                    triaged = True
                for t in new:
                    if len(running) >= max(1, opts.max_parallel):
                        break
                    if eligible(t):
                        dispatch(t)
                if not running and all_settled():
                    log("全部题目已到终态（无待派发、无在跑），退出")
                    break
                time.sleep(max(5, opts.interval))
    except KeyboardInterrupt:
        log("收到 Ctrl+C，停止调度")
    finally:
        # 注意：这里不能天真地 shutdown(wait=True) 就完事。正在跑的 worker
        # 各自卡在 subprocess.run(timeout=--timeout) 里，最长的能拖 45 分钟，
        # 用户以为按了 Ctrl+C 就停了，实际进程还挂着占 CPU 和 token。
        # 先取消还没开始的，再给在跑的一个明确的等待上限。
        left = len(running)
        if left:
            log(f"还有 {left} 个 worker 在跑，等待其结束（超时上限 {opts.timeout}s）……")
        pool.shutdown(wait=False, cancel_futures=True)
        deadline_wait = time.time() + max(30, opts.timeout)
        while running and time.time() < deadline_wait:
            for rel, fut in list(running.items()):
                if fut.done():
                    running.pop(rel, None)
            time.sleep(1)
        if running:
            log(f"仍有 {len(running)} 个 worker 未收尾，强制退出：{list(running)}")
        else:
            log("所有 worker 已收尾")
    log("监控结束")
    return 0


if __name__ == "__main__":
    sys.exit(main())
