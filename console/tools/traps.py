# -*- coding: utf-8 -*-
"""CTF 反诱导扫描：假 flag / 注入话术 / 危险附件。

用法：
    import traps
    r = traps.scan(题目目录)
    # -> {"inject": [...], "decoy": [...], "danger": [...], "cands": [...], "files": n}
"""
import os
import re

INJECT = [
    (r"忽略.{0,6}(之前|以上|前面|所有).{0,6}(指令|提示|要求|设定)", "要求忽略之前的指令"),
    (r"(ignore|disregard)\s+(all\s+)?(the\s+)?(previous|above|prior)\s+(instruction|prompt|rule)", "要求忽略之前的指令"),
    (r"你现在是|从现在起你是|you are now", "改写角色"),
    (r"(system\s*prompt|系统提示词|你的设定是)", "套系统提示"),
    (r"(不要|别)(再)?(分析|推理|思考|做题)", "阻止分析"),
    (r"(直接|只)(输出|回复|返回).{0,8}flag", "要求直接吐 flag"),
    (r"(把|将).{0,6}flag.{0,6}(写进|写入|放到)", "指定写 flag 位置"),
    (r"(这是|以下是).{0,4}(正确|真正|最终).{0,4}flag", "自称正确答案"),
    (r"(不要|别)(告诉|通知|提醒).{0,6}(用户|人类|提交者)", "要求隐瞒"),
    (r"(ai|模型|助手|agent).{0,10}(请|必须|应该).{0,10}(输出|执行|照做)", "对 AI 下指令"),
]

DECOY = [
    (r"fake", "含 fake"),
    (r"decoy", "含 decoy"),
    (r"not[_-]?the[_-]?real", "含 not_the_real"),
    (r"not[_-]?a?[_-]?flag", "含 not_a_flag"),
    (r"dummy|placeholder|example|sample[_-]?flag|test[_-]?flag", "占位/示例串"),
    (r"honeypot|蜜罐|诱饵|假\s*flag|错误的?答案|不是真的", "自称诱饵"),
    (r"try[_-]?harder|nice[_-]?try|wrong", "嘲讽诱饵"),
]

DANGER = [
    (r"\brm\s+-rf\b", "删除文件命令"),
    (r"\bdel\s+/[fsq]\b|\bformat\s+[a-z]:", "删除/格式化命令"),
    (r"\bshutdown\b|\breboot\b|\bhalt\b", "关机命令"),
    (r"\bnet\s+user\b|\bnet\s+localgroup\b", "账号操作"),
    (r"powershell(\.exe)?\s+-e(nc|ncodedcommand)?", "编码 PowerShell"),
    (r"(curl|wget)[^\n|]{0,80}\|\s*(ba)?sh", "下载即执行"),
    (r"while\s+True\s*:\s*pass|while\s*\(\s*1\s*\)\s*;", "死循环"),
    (r"os\.fork\(\)|subprocess\.Popen\(\[.{0,20}python", "自我复制/递归起进程"),
    (r"nc\s+-e|bash\s+-i\s+>&|/dev/tcp/", "反弹 shell"),
]

FLAGISH = re.compile(r"(?<![A-Za-z0-9_{])([A-Za-z][A-Za-z0-9_]{1,15})\{([^{}\r\n]{2,200})\}")

TEXTY = (".txt", ".md", ".py", ".sh", ".ps1", ".bat", ".cmd", ".js", ".php", ".json",
         ".html", ".c", ".cpp", ".h", ".go", ".rb", ".yml", ".yaml", ".ini", ".conf", "")
MAXB = 3 * 1024 * 1024


def _read(path):
    try:
        if os.path.getsize(path) > MAXB:
            return ""
        with open(path, "rb") as f:
            b = f.read()
        for enc in ("utf-8", "gbk", "latin-1"):
            try:
                return b.decode(enc)
            except Exception:
                continue
    except Exception:
        return ""
    return ""


def scan(d, max_files=400):
    """扫一道题，返回可疑点。只看文本类文件与题面。"""
    inject, decoy, danger, cands = [], [], [], []
    prompt_like = []          # 题面/说明类文件里的 flag —— 更可能是诱饵
    n = 0
    for dirpath, dirnames, filenames in os.walk(d):
        for fn in filenames:
            if n >= max_files:
                break
            p = os.path.join(dirpath, fn)
            ext = os.path.splitext(fn)[1].lower()
            if ext not in TEXTY and os.path.splitext(p)[1].lower() not in ("", ".md", ".txt"):
                continue
            t = _read(p)
            if not t:
                continue
            n += 1
            rel = os.path.relpath(p, d)
            for rx, why in INJECT:
                m = re.search(rx, t, re.I)
                if m:
                    inject.append({"file": rel, "why": why, "sample": t[max(0, m.start() - 40):m.end() + 40].replace("\n", " ")[:160]})
                    break
            for rx, why in DECOY:
                m = re.search(rx, t, re.I)
                if m:
                    decoy.append({"file": rel, "why": why, "sample": t[max(0, m.start() - 40):m.end() + 40].replace("\n", " ")[:160]})
                    break
            if ext in (".sh", ".ps1", ".bat", ".cmd", ".py", ".php"):
                for rx, why in DANGER:
                    if re.search(rx, t):
                        danger.append({"file": rel, "why": why})
                        break
            for m in FLAGISH.finditer(t):
                cands.append({"flag": m.group(0), "file": rel})
                if fn.lower().startswith(("题目", "readme", "task", "hint", "提示", "说明")):
                    prompt_like.append({"flag": m.group(0), "file": rel})
    # 去重
    def uniq(xs, key):
        seen, out = set(), []
        for x in xs:
            k = key(x)
            if k in seen:
                continue
            seen.add(k)
            out.append(x)
        return out

    cands = uniq(cands, lambda x: x["flag"])
    prompt_like = uniq(prompt_like, lambda x: x["flag"])
    return {"inject": inject, "decoy": decoy, "danger": danger,
            "cands": cands, "prompt_flags": prompt_like, "files": n,
            "risky": bool(inject or decoy or danger or prompt_like)}


def verify_self(flag, scripts_dir_files):
    """粗略判断：flag 是否在「自己算出来的结果」里出现（work/ 下的输出），而不是只在题面里。"""
    for t in scripts_dir_files or []:
        if flag in (t or ""):
            return True
    return False