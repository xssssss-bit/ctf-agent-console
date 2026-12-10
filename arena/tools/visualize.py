#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""visualize.py — 把解题/提交流程做成可视化时间线（截图 + HTML + GIF）

用法：
  set CF_USER=bk002
  set CF_PASS=******
  python tools/visualize.py --task "工单系统的登录态" --flag "flag{...}"

产物：
  visual-output/stepNN.png   带步骤编号与说明的截图
  visual-output/flow.html    可直接打开的时间线
  visual-output/flow.gif     流程动图
"""
from __future__ import annotations

import argparse
import io
import os
import re
import sys

from playwright.sync_api import sync_playwright
from PIL import Image, ImageDraw, ImageFont

for _s in (sys.stdout, sys.stderr):
    try:
        _s.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

SITE = os.environ.get("CF_SITE", "")
ARGS = [
    "--disable-blink-features=AutomationControlled",
    "--disable-web-security",
    "--disable-features=BlockInsecurePrivateNetworkRequests,PrivateNetworkAccessChecks",
]


def patch_index(route):
    r = route.fetch()
    b = r.text()
    b = b.replace('<script src="console-ban.min.js"></script>', "")
    b = re.sub(r"<script>if \(`production`[\s\S]*?</script>", "", b)
    h = {k: v for k, v in r.headers.items()
         if k.lower() not in ("content-length", "content-encoding", "transfer-encoding")}
    route.fulfill(status=r.status, headers=h, body=b)


def patch_vendor(route):
    r = route.fetch()
    b = r.text()
    needle = "'onDevToolO'+'pen','value':function(){"
    b = b.replace(needle, needle + "return;")
    h = {k: v for k, v in r.headers.items()
         if k.lower() not in ("content-length", "content-encoding", "transfer-encoding")}
    route.fulfill(status=r.status, headers=h, body=b)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--user", default=os.environ.get("CF_USER", ""))
    ap.add_argument("--password", default=os.environ.get("CF_PASS", ""))
    ap.add_argument("--task", default="", help="题目名（模糊匹配），留空则只拍到题单")
    ap.add_argument("--flag", default="", help="可选：填入并提交的 flag")
    ap.add_argument("--out", default="visual-output")
    ap.add_argument("--headless", action="store_true")
    a = ap.parse_args()

    if not a.user or not a.password:
        print("需要 --user/--password 或环境变量 CF_USER/CF_PASS", file=sys.stderr)
        return 2
    os.makedirs(a.out, exist_ok=True)
    shots = []

    def shot(pg, name, title, note=""):
        path = os.path.join(a.out, name)
        pg.screenshot(path=path)
        shots.append((path, title, note))
        print("shot", name, pg.url)

    with sync_playwright() as p:
        br = p.chromium.launch(channel="msedge", headless=a.headless, args=ARGS)
        ctx = br.new_context(viewport={"width": 1440, "height": 900}, locale="zh-CN")
        ctx.route("**/console-ban.min.js", lambda r: r.fulfill(
            status=200, content_type="application/javascript",
            body="window.ConsoleBan={init:function(){}};"))
        ctx.route(SITE + "/", patch_index)
        ctx.route("**/chunk-vendors.*.js", patch_vendor)
        pg = ctx.new_page()
        posts = []
        pg.on("response", lambda r: posts.append((r.url, r.text()[:300]))
              if r.request.method == "POST" and "/client/safetyCompetition" in r.url else None)
        try:
            pg.goto(SITE + "/#/login", wait_until="networkidle", timeout=45000)
            pg.wait_for_selector("input[type=password]", timeout=20000)
            pg.wait_for_timeout(700)
            shot(pg, "s01_login.png", "1. 打开平台登录页")

            pg.fill("input[type=text]", a.user)
            pg.fill("input[type=password]", a.password)
            pg.wait_for_timeout(300)
            shot(pg, "s02_filled.png", "2. 填写账号密码", f"{a.user} / ******")

            pg.locator("div.butbox").first.click()
            pg.wait_for_timeout(5000)
            shot(pg, "s03_home.png", "3. 登录成功：赛事大厅")

            pg.locator("div.but_box").first.click()
            pg.wait_for_timeout(3500)
            shot(pg, "s04_event.png", "4. 赛事详情")

            pg.locator("div.but_box").first.click()
            pg.wait_for_timeout(3500)
            shot(pg, "s05_rules.png", "5. 赛项规则")

            pg.locator("div.btn_start").first.click()
            pg.wait_for_timeout(7000)
            shot(pg, "s06_tasks.png", "6. 题单 + 实时排行榜")

            if a.task:
                pg.mouse.wheel(0, 300)
                pg.wait_for_timeout(600)
                el = pg.get_by_text(a.task, exact=False).first
                el.scroll_into_view_if_needed()
                pg.wait_for_timeout(500)
                el.click()
                pg.wait_for_timeout(3500)
                shot(pg, "s07_modal.png", "7. 打开题目", a.task)

                if a.flag:
                    pg.fill("input[placeholder='请输入Flag']", a.flag)
                    pg.wait_for_timeout(400)
                    shot(pg, "s08_typed.png", "8. 填入解出的 flag", a.flag)
                    pg.locator("p.btn").filter(has_text="提交").first.click()
                    pg.wait_for_timeout(1500)
                    shot(pg, "s09_result.png", "9. 点击提交，平台返回")
                    pg.wait_for_timeout(2500)
                    shot(pg, "s10_result2.png", "10. 提交结果")
        except Exception as e:
            print("ERR", type(e).__name__, e)
        print("SUBMIT RESPONSES:", posts)
        br.close()

    try:
        font_title = ImageFont.truetype(r"C:\Windows\Fonts\msyhbd.ttc", 30)
        font_note = ImageFont.truetype(r"C:\Windows\Fonts\msyh.ttc", 20)
    except Exception:
        font_title = font_note = ImageFont.load_default()

    annotated = []
    for i, (path, title, note) in enumerate(shots, 1):
        im = Image.open(path).convert("RGB")
        W, H = im.size
        band = 78
        canvas = Image.new("RGB", (W, H + band), (12, 18, 32))
        canvas.paste(im, (0, band))
        d = ImageDraw.Draw(canvas)
        d.rectangle([18, 16, 62, 60], fill=(0, 180, 255))
        d.text((30, 20), str(i), font=font_title, fill=(0, 0, 0))
        d.text((78, 14), title, font=font_title, fill=(235, 245, 255))
        if note:
            d.text((80, 47), note, font=font_note, fill=(120, 200, 240))
        out = os.path.join(a.out, f"step{i:02d}.png")
        canvas.save(out)
        annotated.append((out, title, note))

    rows = "\n".join(
        f'<section><div class="cap"><span class="n">{i}</span><div><h3>{t}</h3><p>{n}</p></div></div>'
        f'<img src="step{i:02d}.png" loading="lazy"></section>'
        for i, (_, t, n) in enumerate(annotated, 1))
    html = f"""<!doctype html><meta charset="utf-8"><title>CTF 可视化流程</title>
<style>
body{{margin:0;background:#070b14;color:#e6f1ff;font-family:"Microsoft YaHei",system-ui}}
header{{padding:28px 40px;background:linear-gradient(90deg,#071a2e,#0b2f4a);border-bottom:1px solid #16456b}}
h1{{margin:0;font-size:26px}} header p{{color:#7fb6d9;margin:8px 0 0}}
.wrap{{max-width:1180px;margin:0 auto;padding:28px 20px 60px}}
section{{margin:0 0 34px;background:#0b1424;border:1px solid #17395c;border-radius:12px;overflow:hidden;box-shadow:0 10px 30px #0008}}
.cap{{display:flex;gap:16px;align-items:center;padding:16px 20px;background:#0e1c30;border-bottom:1px solid #17395c}}
.n{{width:38px;height:38px;border-radius:10px;background:#00b4ff;color:#02121f;font-weight:700;display:flex;align-items:center;justify-content:center;font-size:18px;flex:0 0 auto}}
.cap h3{{margin:0;font-size:17px}} .cap p{{margin:4px 0 0;color:#7fb6d9;font-size:13px}}
img{{display:block;width:100%;height:auto}}
</style>
<header><h1>CTF 可视化解题流程</h1><p>{a.task or '题单巡检'}</p></header>
<div class="wrap">{rows}</div>
"""
    html_path = os.path.join(a.out, "flow.html")
    open(html_path, "w", encoding="utf-8").write(html)
    print("html:", html_path)

    frames = []
    for path, _, _ in annotated:
        im = Image.open(path).convert("RGB")
        im.thumbnail((1000, 1000))
        frames.append(im)
    if frames:
        frames[0].save(os.path.join(a.out, "flow.gif"), save_all=True,
                       append_images=frames[1:], duration=1900, loop=0)
        print("gif:", os.path.join(a.out, "flow.gif"))
    try:
        os.startfile(html_path)
    except Exception:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
