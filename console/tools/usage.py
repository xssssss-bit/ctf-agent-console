# -*- coding: utf-8 -*-
"""token 用量 + 人民币估算：只读打开 opencode.db 的 session_v2。

两种口径：
  console —— 只算本控制台自己起的会话（ses_pipe* / ses_web* / ses_ctf*）
  all     —— opencode 里的全部历史（含课堂 CTF、Blender 那些）

计费：opencode 记的 cost 字段在百炼内部额度下多为 0，所以这里按价目表自己算。
价目表在 tools/usage.py 的 DEFAULT_PRICES，可在工程根放 prices.json 覆盖（¥ / 百万 token）：
  {"*": {"in": 2.0, "cache": 0.2, "out": 3.0},
   "deepseek-v4.1-flash-1017": {"in": 0.8, "cache": 0.16, "out": 2.0}}
"""
import json
import os
import sqlite3
import time

DB = os.path.expanduser(r"~\.local\share\opencode\opencode.db")
CONSOLE_WHERE = "(id like 'ses_pipe%' or id like 'ses_web%' or id like 'ses_ctf%' or id like 'ses_dactf%')"
CACHE = {"t": 0, "data": None}

COLS = ("tokens_input", "tokens_output", "tokens_reasoning", "tokens_cache_read", "tokens_cache_write", "cost")
SUM6 = ", ".join("COALESCE(SUM(%s),0)" % c for c in COLS)

# ¥ / 1M token。键是模型 id 的子串，取最长匹配；"*" 是兜底。
DEFAULT_PRICES = {
    "*": {"in": 2.0, "cache": 0.2, "out": 3.0},
    "deepseek-v4.1-flash-1017": {"in": 0.8, "cache": 0.16, "out": 2.0},
    "deepseek-v4.1-flash": {"in": 0.8, "cache": 0.16, "out": 2.0},
    "deepseek-v4-flash": {"in": 1.0, "cache": 0.2, "out": 4.0},
    "deepseek-v4-pro": {"in": 4.0, "cache": 0.8, "out": 12.0},
    "deepseek-flash": {"in": 2.0, "cache": 0.2, "out": 3.0},
    "deepseek-chat": {"in": 2.0, "cache": 0.2, "out": 3.0},
    "glm-5.3": {"in": 4.0, "cache": 0.8, "out": 16.0},
    "glm-4.6": {"in": 4.0, "cache": 0.8, "out": 16.0},
    "qwen": {"in": 1.2, "cache": 0.24, "out": 6.0},
    "kimi": {"in": 4.0, "cache": 0.8, "out": 16.0},
    "deepseek-v4.1-flash-free": {"in": 0.0, "cache": 0.0, "out": 0.0},
}

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)
PRICE_FILE = os.path.join(_ROOT, "prices.json")


def prices():
    """合并后的价目表（prices.json 覆盖默认值）。"""
    p = {k: dict(v) for k, v in DEFAULT_PRICES.items()}
    try:
        if os.path.exists(PRICE_FILE):
            with open(PRICE_FILE, encoding="utf-8") as f:
                user = json.load(f)
            for k, v in (user or {}).items():
                if isinstance(v, dict):
                    cur = p.setdefault(k, {})
                    for kk in ("in", "cache", "out"):
                        if kk in v:
                            cur[kk] = float(v[kk])
    except Exception:
        pass
    return p


def _price_for(name, table=None):
    """按模型名找单价：最长子串优先，找不到用 '*'。"""
    t = table or prices()
    best, hit = "*", None
    for k in t:
        if k == "*":
            continue
        if k in (name or "") and (hit is None or len(k) > len(best)):
            best, hit = k, k
    row = t.get(best) or t.get("*") or {"in": 0.0, "cache": 0.0, "out": 0.0}
    return best, row


def _cost(name, in_, out, reason, cache_r, cache_w=0, table=None):
    key, p = _price_for(name, table)
    n = (in_ or 0) + (cache_w or 0)
    c = (n * p.get("in", 0.0) + (cache_r or 0) * p.get("cache", 0.0) + ((out or 0) + (reason or 0)) * p.get("out", 0.0)) / 1e6
    return c, key


def _con():
    return sqlite3.connect("file:%s?mode=ro" % DB.replace("\\", "/"), uri=True, timeout=5)


def _mname(blob):
    try:
        d = json.loads(blob or "{}")
        return "%s/%s" % (d.get("providerID", "?"), d.get("id", "?"))
    except Exception:
        return (blob or "?")[:40]


def _row(r, span=(0, 0)):
    total = (r[1] or 0) + (r[2] or 0) + (r[3] or 0) + (r[4] or 0) + (r[5] or 0)
    return {"sessions": r[0], "in": r[1] or 0, "out": r[2] or 0, "reason": r[3] or 0,
            "cache_r": r[4] or 0, "cache_w": r[5] or 0, "cost": round(r[6] or 0, 4),
            "total": total, "est": 0.0, "from": span[0], "to": span[1]}


def _agg(con, where, args=(), table=None):
    """按模型分组再汇总，这样每段 token 都能用对应模型的单价算钱。"""
    w = (" where " + where) if where else ""
    rows = list(con.execute("select model, count(*), %s from session_v2%s group by model" % (SUM6, w), args))
    tot = [0] * 7
    est = 0.0
    for r in rows:
        name = _mname(r[0])
        c, _ = _cost(name, r[2], r[3], r[4], r[5], r[6], table)
        est += c
        for i in range(7):
            tot[i] += r[i + 1] or 0
    span = con.execute("select COALESCE(MIN(time_created),0), COALESCE(MAX(time_updated),0) from session_v2%s" % w, args).fetchone()
    out = _row((tot[0], tot[1], tot[2], tot[3], tot[4], tot[5], tot[6]), (span[0] or 0, span[1] or 0))
    out["sessions"] = tot[0]
    out["est"] = round(est, 4)
    out["from"] = time.strftime("%m-%d %H:%M", time.localtime((span[0] or 0) / 1000)) if span[0] else "—"
    out["to"] = time.strftime("%m-%d %H:%M", time.localtime((span[1] or 0) / 1000)) if span[1] else "—"
    return out


def snapshot(force=False, scope="console"):
    """整份快照；60 秒内复用，避免频繁读 410MB 库。"""
    if not force and CACHE["data"] and time.time() - CACHE["t"] < 60:
        d = CACHE["data"]
        return d if d.get("scope") == scope else dict(d, scope=scope, view=_view(d, scope))
    if not os.path.exists(DB):
        return {"ok": False, "msg": "找不到 opencode.db"}
    table = prices()
    con = _con()
    try:
        now = int(time.time() * 1000)
        day0 = now - (now % 86400000) - 8 * 3600000
        scopes = {"console": CONSOLE_WHERE, "all": ""}
        blocks = {k: _agg(con, v, (), table) for k, v in scopes.items()}
        blocks["console"]["today"] = _agg(con, CONSOLE_WHERE + " and time_updated>=?", (day0,), table)
        blocks["all"]["today"] = _agg(con, "time_updated>=?", (day0,), table)
        blocks["console"]["week"] = _agg(con, CONSOLE_WHERE + " and time_updated>=?", (now - 7 * 86400000,), table)
        blocks["all"]["week"] = _agg(con, "time_updated>=?", (now - 7 * 86400000,), table)

        views = {}
        for k, w in scopes.items():
            ww = (" where " + w) if w else ""
            raw = list(con.execute("select model, count(*), %s from session_v2%s group by model order by 2 desc limit 40" % (SUM6, ww)))
            agg = {}
            for r in raw:
                name = _mname(r[0])
                a = agg.setdefault(name, {"model": name, "sessions": 0, "in": 0, "out": 0, "reason": 0,
                                          "cache_r": 0, "cache_w": 0, "cost": 0.0, "est": 0.0, "total": 0,
                                          "p_in": 0.0, "p_cache": 0.0, "p_out": 0.0})
                a["sessions"] += r[1]
                a["in"] += r[2] or 0
                a["out"] += r[3] or 0
                a["reason"] += r[4] or 0
                a["cache_r"] += r[5] or 0
                a["cache_w"] += r[6] or 0
                a["total"] += (r[2] or 0) + (r[3] or 0) + (r[4] or 0) + (r[5] or 0) + (r[6] or 0)
                a["cost"] = round(a["cost"] + (r[7] or 0), 4)
            for a in agg.values():
                c, key = _cost(a["model"], a["in"], a["out"], a["reason"], a["cache_r"], a["cache_w"], table)
                a["est"] = round(c, 4)
                p = table.get(key) or table.get("*") or {}
                a["p_in"] = p.get("in", 0.0)
                a["p_cache"] = p.get("cache", 0.0)
                a["p_out"] = p.get("out", 0.0)
                a["price_key"] = key
            by_model = sorted(agg.values(), key=lambda x: -x["total"])[:12]
            days = []
            for i in range(13, -1, -1):
                lo = day0 - i * 86400000
                wa = (ww + " and " if ww else " where ") + "time_updated>=? and time_updated<?"
                d = _agg(con, wa.strip()[6:] if wa.strip().startswith("where ") else wa, (lo, lo + 86400000), table)
                days.append({"day": time.strftime("%m-%d", time.localtime(lo / 1000)), "total": d["total"],
                             "cost": d["cost"], "est": d["est"]})
            recent = [
                {"session": r[0], "title": (r[1] or "")[:60], "agent": r[2] or "", "model": _mname(r[3]),
                 "total": (r[4] or 0) + (r[5] or 0) + (r[6] or 0) + (r[7] or 0) + (r[8] or 0),
                 "in": r[4] or 0, "out": r[5] or 0, "cost": round(r[9] or 0, 4),
                 "est": round(_cost(_mname(r[3]), r[4], r[5], r[6], r[7], r[8], table)[0], 4),
                 "at": time.strftime("%m-%d %H:%M", time.localtime((r[10] or 0) / 1000))}
                for r in con.execute("""
                    select id, title, agent, model, tokens_input, tokens_output, tokens_reasoning,
                           tokens_cache_read, tokens_cache_write, cost, time_updated
                    from session_v2%s order by time_updated desc limit 15""" % ww)
            ]
            views[k] = {"by_model": by_model, "days": days, "recent": recent}

        data = {"ok": True, "db": DB, "db_mb": round(os.path.getsize(DB) / 1048576, 1),
                "blocks": blocks, "views": views, "scope": scope,
                "prices": table, "price_file": PRICE_FILE,
                "at": time.strftime("%H:%M:%S"), "ts": int(time.time())}
        data["view"] = _view(data, scope)
        CACHE["data"] = data
        CACHE["t"] = time.time()
        return data
    finally:
        con.close()


def _view(d, scope):
    v = dict(d["views"].get(scope) or {})
    v["scope"] = scope
    v["block"] = (d["blocks"] or {}).get(scope) or {}
    v["other"] = (d["blocks"] or {}).get("all" if scope == "console" else "console") or {}
    return v


if __name__ == "__main__":
    for sc in ("console", "all"):
        d = snapshot(True, sc)
        v = d["view"]
        b = v["block"]
        print(sc, "会话", b["sessions"], "合计", b["total"], "估算 ¥%.4f" % b["est"],
              "今日 ¥%.4f" % (b["today"]["est"]), "近7天 ¥%.4f" % (b["week"]["est"]))
        for m in v["by_model"][:5]:
            print("   %-44s %6.2f %6.2f %6.2f  ¥%.4f" % (m["model"], m["p_in"], m["p_cache"], m["p_out"], m["est"]))