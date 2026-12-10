# -*- coding: utf-8 -*-
"""五位领域专家：从现场 .opencode/agents 读简介，从题库与流水线队列算战绩。

另外管两件配置（网页「专家」页可改，直接写回 agent md）：
  · 模型   —— frontmatter 的 `model:` 行（如 bailian/deepseek-v4-pro）
  · 技能   —— 正文里的 `<!-- skills:v1 ["crypto","handoff"] -->` 标记 + 人类可读段
"""
import json
import os
import re
import subprocess
import time

import ctfdata as CTF
import pipeline as PIPE

DOMAINS = [
    ("misc", "MISC 杂项", "ctf-misc", "#f1c40f", ["MISC", "FORENSICS", "IOT", "AI", "INBOX"]),
    ("web", "WEB 渗透", "ctf-web", "#3498db", ["WEB"]),
    ("crypto", "CRYPTO 密码", "ctf-crypto", "#e67e22", ["CRYPTO"]),
    ("reverse", "REVERSE 逆向", "ctf-reverse", "#2ecc71", ["REVERSE"]),
    ("pwn", "PWN 漏洞", "ctf-pwn", "#e74c3c", ["PWN"]),
]

FM_RE = re.compile(r"^---\s*\n(.*?)\n---\s*\n", re.S)
DESC_RE = re.compile(r"^description:\s*(.+)$", re.M)
COLOR_RE = re.compile(r'^color:\s*"?([#0-9a-zA-Z]+)"?\s*$', re.M)
MODEL_RE = re.compile(r"^model:\s*[\"']?([^\"'\s]+)[\"']?\s*$", re.M)
DENY_RE = re.compile(r'action:\s*shell\s*\n\s*resource:\s*"(rm [^"]*)"', re.M)
SK_RE = re.compile(r"<!--\s*skills:v1\s*(\[.*?\])\s*-->", re.S)
SK_BLOCK_RE = re.compile(r"<!-- skills:auto -->.*?<!-- /skills:auto -->", re.S)
# 允许改的 agent（防止被拿来改主控或别的文件）
WRITABLE = {"ctf-misc": 1, "ctf-web": 1, "ctf-crypto": 1, "ctf-reverse": 1, "ctf-pwn": 1}


def agents_dir(root):
    return os.path.join(root, ".opencode", "agents")


def skills_dir(root):
    return os.path.join(root, ".opencode", "skills")


def agent_path(root, agent):
    return os.path.join(agents_dir(root), agent + ".md")


# ---------------- 技能库 ----------------

def list_skills(root):
    """[{name, desc, bytes, path}]，扫 .opencode/skills/*/SKILL.md。"""
    d = skills_dir(root)
    out = []
    if not os.path.isdir(d):
        return out
    for name in sorted(os.listdir(d)):
        p = os.path.join(d, name, "SKILL.md")
        if not os.path.isfile(p):
            continue
        desc, title = "", name
        try:
            text = open(p, encoding="utf-8", errors="replace").read()
        except Exception:
            text = ""
        m = FM_RE.search(text)
        head = m.group(1) if m else text[:400]
        dm = re.search(r"^description:\s*(.+)$", head, re.M)
        if dm:
            desc = dm.group(1).strip().strip('"')
        nm = re.search(r"^name:\s*(.+)$", head, re.M)
        if nm:
            title = nm.group(1).strip().strip('"')
        out.append({"name": name, "title": title, "desc": desc,
                    "bytes": len(text.encode("utf-8")), "path": p,
                    "rel": ".opencode/skills/%s/SKILL.md" % name})
    return out


def agent_skills(root, agent):
    p = agent_path(root, agent)
    if not os.path.isfile(p):
        return []
    try:
        text = open(p, encoding="utf-8", errors="replace").read()
    except Exception:
        return []
    m = SK_RE.search(text)
    if not m:
        return []
    try:
        v = json.loads(m.group(1))
        return [str(x) for x in v if str(x).strip()]
    except Exception:
        return []


def agent_model(root, agent):
    p = agent_path(root, agent)
    if not os.path.isfile(p):
        return ""
    try:
        text = open(p, encoding="utf-8", errors="replace").read()
    except Exception:
        return ""
    m = FM_RE.search(text)
    head = m.group(1) if m else ""
    mm = MODEL_RE.search(head)
    return mm.group(1) if mm else ""


# ---------------- 写回 ----------------

def _skill_block(root, skills):
    """人类可读 + 硬约束：agent 自己看 md 也知道该先读哪份。"""
    lib = {s["name"]: s for s in list_skills(root)}
    lines = ["<!-- skills:auto -->", "## 挂载技能（本专家专用，动手前先全部读完）", ""]
    if not skills:
        lines.append("（未挂载任何技能；按本文件正文的打法走）")
    for n in skills:
        s = lib.get(n)
        if s:
            lines.append("- `%s` —— %s" % (s["rel"], s["desc"] or s["title"]))
        else:
            lines.append("- `%s` —— （技能库里已没有这个目录，请顺手清理）" % n)
    lines.append("<!-- /skills:auto -->")
    return "\n".join(lines)


def ensure_model(root, model):
    """opencode 只认 opencode.json 里声明过的模型（实测：没声明的会报 Model unavailable）。
    所以从真实目录里挑中一个没声明的模型时，先把它补进对应 provider 的 models 里。"""
    import json as _json
    model = (model or "").strip()
    if not model or "/" not in model:
        return True, ""
    p, m = model.split("/", 1)
    path = os.path.join(root, "opencode.json")
    try:
        text = open(path, encoding="utf-8", errors="replace").read()
        cfg = _json.loads(text)
    except Exception as exc:
        return False, "读 opencode.json 失败：%s" % exc
    prov = (cfg.get("provider") or {}).get(p)
    if not isinstance(prov, dict):
        return False, "现场没有这个调用方：%s" % p
    models = prov.setdefault("models", {})
    if m in models:
        return True, ""
    models[m] = {"name": m}
    try:
        new = _json.dumps(cfg, ensure_ascii=False, indent=2) + "\n"
        _json.loads(new)
    except Exception as exc:
        return False, "序列化失败：%s" % exc
    try:
        open(path + ".bak", "w", encoding="utf-8").write(text)
        open(path, "w", encoding="utf-8").write(new)
    except Exception as exc:
        return False, "写盘失败：%s" % exc
    try:
        import pipeline as _P
        _P.providers(root)  # 触发一次重读，别让旧缓存糊住
    except Exception:
        pass
    return True, "已把 %s 补进 %s 的模型列表" % (m, p)


def set_agent(root, agent, model=None, skills=None):
    """写回 agent md。model 传 "" 表示清空（回落到全局默认）。"""
    if agent not in WRITABLE:
        return {"ok": False, "msg": "这个 agent 不允许从这里改：%s" % agent}
    p = agent_path(root, agent)
    if not os.path.isfile(p):
        return {"ok": False, "msg": "现场没有 %s 的定义文件" % p}
    text = open(p, encoding="utf-8", errors="replace").read()
    m = FM_RE.search(text)
    if not m:
        return {"ok": False, "msg": "%s 缺少 frontmatter" % agent}
    head, body = m.group(1), text[m.end():]

    # --- 模型 ---
    if model is not None:
        model = (model or "").strip()
        if model and not re.match(r"^[A-Za-z0-9_.\-]+/[A-Za-z0-9_.\-/]+$", model):
            return {"ok": False, "msg": "模型名格式不对：%s" % model}
        if model:
            okm, msgm = ensure_model(root, model)
            if not okm:
                return {"ok": False, "msg": msgm}
        if MODEL_RE.search(head):
            head = MODEL_RE.sub("model: %s" % model if model else "", head)
        elif model:
            # 插在 color 行后，没有就插在 description 后
            for anchor in (COLOR_RE, DESC_RE):
                mm = anchor.search(head)
                if mm:
                    line_end = head.find("\n", mm.start())
                    if line_end < 0:
                        head = head.rstrip("\n") + "\nmodel: " + model
                    else:
                        head = head[:line_end + 1] + "model: " + model + "\n" + head[line_end + 1:]
                    break
            else:
                head = head.rstrip("\n") + "\nmodel: " + model
        head = re.sub(r"\n[ \t]*\n+", "\n", head)
        body = re.sub(r"\n{3,}", "\n\n", body)

    # --- 技能 ---
    if skills is not None:
        skills = [str(s).strip() for s in skills if str(s).strip()]
        marker = '<!-- skills:v1 %s -->' % json.dumps(skills, ensure_ascii=False)
        if SK_RE.search(body):
            body = SK_RE.sub(marker.replace("\\", "\\\\"), body, count=1)
        else:
            body = marker + "\n" + body.lstrip("\n")
        block = _skill_block(root, skills)
        if SK_BLOCK_RE.search(body):
            body = SK_BLOCK_RE.sub(block.replace("\\", "\\\\"), body, count=1)
        else:
            # 放在正文最前面（marker 之后）
            idx = body.find(marker)
            pos = idx + len(marker)
            body = body[:pos] + "\n\n" + block + "\n" + body[pos:].lstrip("\n")

    new = "---\n%s\n---\n%s" % (head.rstrip("\n"), body)
    open(p, "w", encoding="utf-8", newline="\n").write(new)
    return {"ok": True, "agent": agent, "model": agent_model(root, agent),
            "skills": agent_skills(root, agent), "bytes": len(new.encode("utf-8")),
            "msg": "已保存 %s 的配置" % agent}


# ---------------- 元信息 ----------------

def agent_meta(root, name):
    path = agent_path(root, name)
    out = {"agent": name, "desc": "", "color": "", "deny": [], "exists": os.path.exists(path), "bytes": 0}
    if not out["exists"]:
        return out
    try:
        text = open(path, encoding="utf-8").read()
    except Exception:
        return out
    out["bytes"] = len(text.encode("utf-8"))
    m = FM_RE.search(text)
    head = m.group(1) if m else text[:800]
    d = DESC_RE.search(head)
    if d:
        out["desc"] = d.group(1).strip()
    c = COLOR_RE.search(head)
    if c:
        out["color"] = c.group(1)
    out["deny"] = DENY_RE.findall(head)
    mm = MODEL_RE.search(head)
    out["model"] = mm.group(1) if mm else ""
    return out


def model_choices(root, current=""):
    """给下拉框：all_models = ["provider/model", …]；providers 里每个 provider 的模型
    会把 opencode.json 里声明的和「真的问过 /models」拿到的并起来（声明的排前面）。"""
    try:
        provs = PIPE.providers(root) or {}
    except Exception:
        provs = {}
    cat = models_catalog(root).get("providers") or {}
    merged = {}
    for p, ms in provs.items():
        ms = [m for m in ms if m != "MODEL_ID_PLACEHOLDER"]
        live = [m for m in (cat.get(p) or {}).get("models") or [] if m not in ms]
        merged[p] = list(ms) + live
    allm = []
    for p, ms in merged.items():
        for mm in ms:
            allm.append("%s/%s" % (p, mm))
    dflt = ""
    try:
        dflt = PIPE.default_model(root)
    except Exception:
        pass
    if current and current not in allm:
        allm.insert(0, current)
    return {"default": dflt, "all": allm, "providers": merged, "declared": provs,
            "catalog_ts": models_catalog(root).get("ts", ""),
            "health": model_health(root)}


# ---------------- 真实模型目录（直接问 provider 的 /models，不靠人手工抄） ----------------

CAT_NAME = ".opencode/models_catalog.json"


def catalog_path(root):
    return os.path.join(root, CAT_NAME.replace("/", os.sep))


def models_catalog(root):
    try:
        return json.load(open(catalog_path(root), encoding="utf-8")) or {}
    except Exception:
        return {}


def provider_conf(root):
    """现场 opencode.json 里的 provider 细节：{name: {baseURL, apiKey, models[]}}"""
    try:
        cfg = json.loads(PIPE._jsonc(open(os.path.join(root, "opencode.json"),
                                          encoding="utf-8", errors="replace").read()))
    except Exception:
        return {}
    out = {}
    for name, pv in (cfg.get("provider") or {}).items():
        o = pv.get("options") or {}
        out[name] = {"baseURL": (o.get("baseURL") or "").rstrip("/"),
                     "apiKey": o.get("apiKey") or "",
                     "api": pv.get("npm") or "",
                     "models": list((pv.get("models") or {}).keys())}
    return out


def _get_models(base, key, timeout=20):
    import urllib.request
    req = urllib.request.Request(base + "/models",
                                 headers={"Authorization": "Bearer " + key})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        d = json.loads(r.read().decode("utf-8", "replace"))
    ids = [str(m.get("id")) for m in (d.get("data") or d.get("models") or [])
           if isinstance(m, dict) and m.get("id")]
    return ids


def refresh_catalog(root, timeout=20):
    """对每个 provider 打 /models，把真实模型列表落档。返回 {provider: {...}}"""
    import urllib.error
    res = {}
    for name, pv in provider_conf(root).items():
        if not pv["baseURL"] or not pv["apiKey"]:
            res[name] = {"models": pv["models"], "err": "缺 baseURL 或 Key"}
            continue
        try:
            ids = _get_models(pv["baseURL"], pv["apiKey"], timeout)
            res[name] = {"models": ids, "err": "", "n": len(ids)}
        except urllib.error.HTTPError as exc:
            res[name] = {"models": pv["models"], "err": "HTTP %s" % exc.code}
        except Exception as exc:
            res[name] = {"models": pv["models"], "err": "%s: %s" % (type(exc).__name__, str(exc)[:80])}
    out = {"ts": time.strftime("%Y-%m-%d %H:%M:%S"), "providers": res}
    try:
        os.makedirs(os.path.dirname(catalog_path(root)), exist_ok=True)
        json.dump(out, open(catalog_path(root), "w", encoding="utf-8"),
                  ensure_ascii=False, indent=1)
    except Exception:
        pass
    return out


# ---------------- DSH 里配好的中转站（发现 → 一键导进现场 opencode.json） ----------------

DSH_CORDIS = os.path.join(os.path.expanduser("~"), ".dsh", "profiles", "desktop", "cordis.patch.yml")
DSH_SETTINGS = os.path.join(os.path.expanduser("~"), ".dsh", "settings.yaml.imported")
DSH_CREDS = os.path.join(os.path.expanduser("~"), ".dsh", ".credentials.yaml")


def _yaml_items(paths):
    try:
        import yaml
    except Exception:
        return None, "机器上没有 pyyaml（pip install pyyaml）"

    class L(yaml.SafeLoader):
        pass

    L.add_multi_constructor("tag:yaml.org,2002:js", lambda l, s, n: None)
    L.add_multi_constructor("!", lambda l, s, n: None)
    out = {}
    for p in paths:
        if not os.path.exists(p):
            continue
        try:
            doc = yaml.load(open(p, encoding="utf-8", errors="replace"), Loader=L)
        except Exception:
            continue
        for plug in (doc if isinstance(doc, list) else [doc]):
            cfg = (plug or {}).get("config") or {}
            provs = cfg.get("providers")
            if not isinstance(provs, dict):
                continue
            for name, pv in provs.items():
                if not isinstance(pv, dict) or not pv.get("baseURL"):
                    continue
                out.setdefault(name, {
                    "name": name,
                    "baseURL": pv.get("baseURL"),
                    "api": pv.get("api") or "openai-completions",
                    "apiKeyEnv": pv.get("apiKeyEnv") or "",
                    "models": [m.get("id") for m in (pv.get("models") or [])
                               if isinstance(m, dict) and m.get("id")],
                })
    return out, ""


def _creds():
    out = {}
    try:
        import yaml
        d = yaml.safe_load(open(DSH_CREDS, encoding="utf-8")) or {}
        for k, v in (d.get("refs") or {}).items():
            out[str(k)] = str(v)
    except Exception:
        pass
    for k, v in os.environ.items():
        out.setdefault(k, v)
    return out


def dsh_relays(root=""):
    """DSH 侧已配好的调用方（含中转站）；标出 Key 是否可解析、现场是否已导入。"""
    provs, err = _yaml_items([DSH_CORDIS, DSH_SETTINGS])
    if provs is None:
        return {"ok": False, "msg": err, "items": []}
    creds = _creds()
    here = provider_conf(root) if root else {}
    here_base = {v["baseURL"] for v in here.values()}
    items = []
    for name, pv in provs.items():
        key = creds.get(pv["apiKeyEnv"] or "", "")
        imported = name in here or (pv["baseURL"] or "").rstrip("/") in here_base
        items.append({
            "name": name, "baseURL": pv["baseURL"], "api": pv["api"],
            "apiKeyEnv": pv["apiKeyEnv"], "has_key": bool(key),
            "key_hint": (key[:6] + "…" + key[-4:]) if len(key) > 12 else "",
            "models": pv["models"], "n": len(pv["models"]),
            "imported": imported,
        })
    items.sort(key=lambda x: (x["imported"], -x["n"]))
    return {"ok": True, "items": items,
            "src": [p for p in (DSH_CORDIS, DSH_SETTINGS) if os.path.exists(p)]}


def add_provider_block(root, name, base, key, models):
    """往现场 opencode.json 的 provider 段插一个 openai-compatible 调用方（文本插入，保留注释）。"""
    import json as _json
    path = os.path.join(root, "opencode.json")
    try:
        text = open(path, encoding="utf-8", errors="replace").read()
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
    if '"provider": {' in text:
        new = text.replace('"provider": {', '"provider": {\n    ' + block, 1)
    else:
        new = text.replace('{\n', '{\n  "provider": {\n    ' + block + '  },\n', 1)
    try:
        _json.loads(PIPE._jsonc(new))
    except Exception as exc:
        return False, "写入后 JSON 解析失败，已放弃：%s" % exc
    try:
        open(path + ".bak", "w", encoding="utf-8").write(text)
        open(path, "w", encoding="utf-8").write(new)
    except Exception as exc:
        return False, "写盘失败：%s" % exc
    return True, "已写入 %s（%d 个模型）" % (name, len(models))


def _name_from_base(base):
    """从 baseURL 生成一个合法的 provider 名：api.laai0.cc → api-laai0-cc"""
    import urllib.parse
    try:
        host = urllib.parse.urlparse(base).netloc
    except Exception:
        host = ""
    host = host.split("@")[-1].split(":")[0]
    name = re.sub(r"[^A-Za-z0-9_-]+", "-", host).strip("-").lower()
    return name or "relay"


def add_relay_manual(root, name, base, key, fetch=True):
    """用户自己填一个 baseURL（可带 Key）→ 问一次 /models → 写进现场 opencode.json。"""
    import urllib.error
    base = (base or "").strip().rstrip("/")
    key = (key or "").strip()
    if not base:
        return {"ok": False, "msg": "baseURL 必填"}
    if not base.startswith(("http://", "https://")):
        return {"ok": False, "msg": "baseURL 要以 http:// 或 https:// 开头"}
    if "/chat/completions" in base:
        base = base.split("/chat/completions")[0].rstrip("/")
    name = (name or "").strip() or _name_from_base(base)
    if not re.match(r"^[A-Za-z0-9_-]{2,32}$", name):
        return {"ok": False, "msg": "调用方名字只能用字母数字下划线短横：%s" % name}
    here = provider_conf(root)
    if name in here:
        return {"ok": False, "msg": "已经有同名调用方：%s（换个名字，或去设置页改 Key）" % name}
    if any(v["baseURL"] == base for v in here.values()):
        return {"ok": False, "msg": "这个 baseURL 已经配过了（只是名字不同）"}
    models, note = [], ""
    if fetch and key:
        try:
            models = _get_models(base, key, 25)
            note = "模型列表来自 /models（%d 个）" % len(models)
        except urllib.error.HTTPError as exc:
            note = "/models HTTP %s，先只写空列表" % exc.code
        except Exception as exc:
            note = "/models 没打通（%s），先只写空列表" % str(exc)[:70]
    elif not key:
        note = "没填 Key，先写空列表；补 Key 后再刷新目录"
    if not models:
        models = []
    ok, msg = add_provider_block(root, name, base, key, models or ["MODEL_ID_PLACEHOLDER"])
    if ok and not models:
        # 占位模型只是为了 JSON 结构合法；提示用户去补
        msg += "；模型列表还是空的，补 Key 后点「刷新模型目录」"
    if ok:
        try:
            refresh_catalog(root, 25)
        except Exception:
            pass
    return {"ok": ok, "msg": "%s %s" % (msg, note), "provider": name,
            "baseURL": base, "models": models, "n": len(models)}


def import_relay(root, name, use_live=True):
    """把 DSH 里的某个调用方导进现场；use_live=True 时顺手问一次 /models 取全量。"""
    provs, err = _yaml_items([DSH_CORDIS, DSH_SETTINGS])
    if provs is None:
        return {"ok": False, "msg": err}
    pv = (provs or {}).get(name)
    if not pv:
        return {"ok": False, "msg": "DSH 里没有这个调用方：%s" % name}
    key = _creds().get(pv["apiKeyEnv"] or "", "")
    if not key:
        return {"ok": False, "msg": "%s 的 Key 解析不到（凭证里没有 %s）" % (name, pv["apiKeyEnv"])}
    models = pv["models"]
    note = ""
    if use_live:
        try:
            live = _get_models(pv["baseURL"].rstrip("/"), key, 25)
            if live:
                models = live
                note = "（列表来自 /models，%d 个）" % len(live)
        except Exception as exc:
            note = "（/models 没打通，用 DSH 里配的 %d 个：%s）" % (len(models), str(exc)[:60])
    ok, msg = add_provider_block(root, name, pv["baseURL"].rstrip("/"), key, models)
    return {"ok": ok, "msg": msg + note, "provider": name, "n": len(models)}


# ---------------- 模型可用性（探一次记一次，省得每次白撞 403） ----------------

HEALTH_NAME = ".opencode/model_health.json"


def health_path(root):
    return os.path.join(root, HEALTH_NAME.replace("/", os.sep))


def model_health(root):
    try:
        return json.load(open(health_path(root), encoding="utf-8")) or {}
    except Exception:
        return {}


def _health_set(root, model, ok, msg=""):
    d = model_health(root)
    d[model] = {"ok": bool(ok), "msg": (msg or "")[:160], "ts": time.strftime("%Y-%m-%d %H:%M:%S")}
    try:
        os.makedirs(os.path.dirname(health_path(root)), exist_ok=True)
        json.dump(d, open(health_path(root), "w", encoding="utf-8"),
                  ensure_ascii=False, indent=1)
    except Exception:
        pass
    return d


BAD_WORDS = ("Access denied", "overdue", "401", "invalid api key",
             "Insufficient", "余额", "欠费", "not in good standing")


def probe_model(root, model, agent="ctf-misc", timeout=90):
    """真发一句「只回复 ok」，判断这个 provider/model 能不能用。"""
    if not model or "/" not in model:
        return {"ok": False, "model": model, "msg": "模型名要写成 provider/model"}
    okm, msgm = ensure_model(root, model)
    if not okm:
        _health_set(root, model, False, msgm)
        return {"ok": False, "model": model, "msg": msgm}
    sid = ""
    try:
        sid = CTF.chat_new(agent, "PROBE-" + model.split("/")[-1][:20])["session"]
        argv = [CTF.opencode_bin(), "run", "--session", sid, "--agent", agent,
                "--model", model, "--format", "default", "只回复两个字：ok"]
        p = subprocess.run(argv, cwd=CTF.app_dir(root), env=CTF.env_with_tools(),
                           capture_output=True, text=True, encoding="utf-8",
                           errors="replace", timeout=timeout)
        out = ((p.stdout or "") + (p.stderr or "")).strip()
        bad = [w for w in BAD_WORDS if w.lower() in out.lower()]
        ok = (p.returncode == 0) and not bad
        msg = ("可用" if ok else ("被拒：" + bad[0] if bad else out.replace("\n", " ")[:120]))
    except subprocess.TimeoutExpired:
        ok, msg = False, "超时 %ds 无响应" % timeout
    except Exception as exc:
        ok, msg = False, "%s: %s" % (type(exc).__name__, exc)
    finally:
        if sid:
            try:
                CTF.delete_session(root, sid, purge=True)
            except Exception:
                pass
    _health_set(root, model, ok, msg)
    return {"ok": ok, "model": model, "msg": msg}


def snapshot(root):
    """给网页用：五个专家 + 每个专家的题量、战绩、模型、技能。"""
    if not root:
        return {"ok": False, "domains": [], "model": "", "msg": "没找到 CTF 现场目录"}
    evs = CTF.events(root)
    chs = []
    for ev in evs:
        try:
            chs.extend(CTF.challenges(root, ev["key"]))
        except Exception:
            pass
    queue = []
    try:
        queue = PIPE.state(root).get("queue") or []
    except Exception:
        pass
    lib = list_skills(root)
    try:
        mc = model_choices(root)
    except Exception:
        mc = {"default": "", "all": [], "providers": {}}
    out = []
    for key, name, agent, color, cats in DOMAINS:
        mine = [c for c in chs if (c.get("category") or "").upper() in cats]
        rows = [r for r in queue if r.get("agent") == agent]
        solved = [c for c in mine if c.get("flag")]
        flagged = [r for r in rows if r.get("status") == "flag"]
        recent = []
        for c in sorted(solved, key=lambda x: (x.get("seq") or ""), reverse=True)[:3]:
            recent.append({"name": c.get("title") or c.get("slug"), "flag": c.get("flag"), "src": "题库"})
        for r in sorted(flagged, key=lambda x: x.get("finished") or "", reverse=True)[:3]:
            if not any(x["name"] == r.get("name") for x in recent):
                recent.append({"name": r.get("name"), "flag": r.get("flag"), "src": "流水线"})
        meta = agent_meta(root, agent)
        out.append({
            "key": key, "name": name, "agent": agent,
            "color": meta["color"] or color,
            "desc": meta["desc"] or "（现场没有这个 agent 的定义文件）",
            "exists": meta["exists"], "bytes": meta["bytes"], "deny": meta["deny"],
            "cats": cats,
            "model": meta.get("model", ""),
            "skills": agent_skills(root, agent),
            "total": len(mine), "solved": len(solved),
            "queued": len([r for r in rows if r.get("status") == "queued"]),
            "running": len([r for r in rows if r.get("status") == "running"]),
            "flagged": len(flagged),
            "failed": len([r for r in rows if r.get("status") == "failed"]),
            "recent": recent,
        })
    try:
        model = PIPE.default_model(root)
    except Exception:
        model = ""
    return {"ok": True, "root": root, "domains": out, "model": model,
            "skills": lib, "models": mc,
            "relays": dsh_relays(root),
            "total_chal": len(chs), "total_flag": len([c for c in chs if c.get("flag")])}


if __name__ == "__main__":
    import sys
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    print(json.dumps(snapshot(CTF.find_root()), ensure_ascii=False, indent=2)[:3000])