# ctf-agent-console — 本地 CTF 智能体系统（源码包）

在 Windows 上自建的一套「浏览器控制台 + 赛场 + CLI 编码 agent」CTF 自动答题系统。
本仓库是**脱敏后的源码快照**（apiKey / token 全部替换为 `REDACTED-BY-PACKAGER`），
用于外部代码评审，不含截图、日志、备份与题库正文。

- 直接下载打包：`console-src-v2.zip`（355 KB，83 个文件）
- 先读这份导读往下看，它写了系统在干什么、入口在哪、最该看的四个机制、以及我想被挑刺的五个点

---
# 鏈湴 CTF 鏅鸿兘浣撶郴缁?鈥?婧愮爜鍖呰鏄庯紙缁欏閮ㄨ瘎瀹¤€咃級

鎵撳寘鏃堕棿锛?026-12-10 路 Windows 11 路 Python 3.13 路 鍏ㄩ儴涓烘湰鏈鸿嚜寤轰唬鐮侊紙鏃犵涓夋柟妗嗘灦锛?
**杩欎唤鍖呮槸琚劚鏁忚繃鐨?*锛氭墍鏈?`apiKey` / token 宸叉浛鎹㈡垚 `REDACTED-BY-PACKAGER` 鎴?`sk-REDACTED`銆傛埅鍥俱€佸浠芥枃浠讹紙`*.keep*`銆乣*.bak*`锛夈€佹棩蹇椼€乣__pycache__`銆侀搴撴鏂囥€佽瘉鎹洰褰曢兘娌℃墦杩涙潵銆?
---

## 1. 杩欏涓滆タ鍦ㄥ共浠€涔?
鍦ㄤ竴鍙?Windows 鏈哄櫒涓婅窇涓€涓?*鏈湴 CTF 鑷姩绛旈绯荤粺**锛?
- 涓€涓祻瑙堝櫒鎺у埗鍙帮紙`console/`锛屽崟鏂囦欢 `webui.py` 璧?HTTP 鏈嶅姟锛岀鍙?8899锛屽墠绔?HTML/CSS/JS 鍏ㄩ儴鍐呰仈鍦?Python 閲岋級
- 涓€涓悗绔€岃禌鍦恒€嶏紙`arena/`锛宍C:\ctf_arena`锛夛細棰樼洰鐩綍銆侀槦浼嶉槦鍒椼€乫lag 鏍￠獙銆侀粦鍚嶅崟/鎷︽埅銆侀绠椼€佸揩鐓с€佹棩蹇?- 涓€涓?CLI 缂栫爜 agent 琚弽澶嶈皟鐢細`opencode-cli.exe run --session <id> --agent <name> --format default`锛屾瘡涓笓瀹讹紙web/pwn/reverse/crypto/misc锛夋槸涓€浠?markdown 瀹氫箟锛坄arena/.opencode/agents/*.md`锛宖rontmatter 閲屽啓 `model` 鍜?`skills`锛?- 鎺у埗鍙拌礋璐ｏ細鎻愪氦棰樼洰 鈫?鍏ラ槦 鈫?璧峰瓙杩涚▼璺?agent 鈫?鎶?stdout/鏃ュ織 鈫?鏄剧ず瀵硅瘽銆佹棗鏍囥€佺敤閲忋€佹姤鍛?
杩愯鏂瑰紡锛歚鍚姩鎺у埗鍙?bat`锛堢瓑浠?`python -X utf8 tools/webui.py --port 8899 --no-open`锛夛紝渚濊禆鍙湁鏍囧噯搴?+ `PyYAML`銆?
---

## 2. 鐩綍涓庡叆鍙?
```
console/                         鈫?娴忚鍣ㄦ帶鍒跺彴锛堝師璺緞 C:\Users\shi\Desktop\鏅鸿兘浣撴帶鍒跺彴锛?  tools/webui.py      194KB      鈫?涓荤▼搴忥細HTTP 鏈嶅姟 + 鍏ㄩ儴鍓嶇锛堣矾鐢便€?3 涓〉闈€丄PI 鍒嗗彂锛?  tools/pipeline.py    48KB      鈫?闃熷垪鍏ラ槦/璋冨害/瀛愯繘绋?鏃ュ織閲囬泦/棰勭畻
  tools/ctfdata.py     41KB      鈫?棰樼洰鐩綍銆乫lag 鍒ゅ畾銆侀槦鍒楀簱銆佷細璇濊鍐欍€佸垹闄ゆ帴鍙?  tools/ctf_ui.py      36KB      鈫?棰樼洰/瀵硅瘽椤靛墠绔墖娈?  tools/experts.py     27KB      鈫?涓撳閰嶇疆锛堟ā鍨嬨€佹妧鑳斤級銆佹ā鍨嬬洰褰曘€佷腑杞珯鍙戠幇/鎺ュ叆
  tools/usage.py  tools/selfcheck.py  tools/board.py  ...锛堢敤閲忋€佽嚜妫€銆佺湅鏉跨瓑锛?  docs/design.md  docs/acceptance.md  docs/faq.md  docs/reproduce.md
  opencode.json                  鈫?缂栫爜 agent 鐨?provider/妯″瀷澹版槑锛坅piKey 宸茶劚鏁忥級

arena/                           鈫?璧涘満锛堝師璺緞 C:\ctf_arena锛?  tools/monitor.py     53KB      鈫?鐩戞帶/璋冨害涓诲惊鐜€佷簨浠舵祦銆佺姸鎬佹満
  tools/cf.py          45KB      鈫?骞冲彴瀵规帴锛堥鐩媺鍙栥€佹彁浜?flag銆侀檺閫燂級
  tools/openai_shim.py 28KB      鈫?鎶?CLI 鐨?OpenAI 鍏煎璇锋眰杞粰涓婃父涓浆绔?  tools/pretest.py  tools/blackboard.py  tools/doctor.py  tools/digest.py ...
  bin/ctfkit.py                  鈫?鍛戒护琛屽叆鍙ｏ紙棰樺簱鎿嶄綔銆佸惎鍔ㄥ満鏅€佹彁浜わ級
  .opencode/agents/*.md          鈫?6 涓笓瀹跺畾涔夛紙鍚?ctf-commander 缂栨帓锛?  .opencode/skills/*.md          鈫?鎶€鑳藉寘锛坵eb/pwn/reverse/crypto/misc/handoff/no-gradient/cf-platform锛?  AGENTS.md  TOOLS.md  README.md 浠诲姟涔?md  CHANGELOG.md

schema/                          鈫?涓変釜 SQLite 搴撶殑 schema + 姣忚〃琛屾暟锛堟病鏈夋暟鎹級
  console.sql  board.sql  arena-blackboard.sql
sample-challenge/鏂囦欢鍖呭惈/        鈫?涓€閬撻鐨勬暟鎹牱渚嬶紙棰樼洰.md / writeup.md / flag.txt锛?TREE.txt                         鈫?涓よ竟鐩綍鏍?+ 鏂囦欢澶у皬
```

---

## 3. 鍏抽敭鏈哄埗锛堣瘎瀹℃椂鏈€璇ョ湅鐨勫洓鐐癸級

1. **闃熷垪涓庤繘绋?*锛歚pipeline.py` 璧?`opencode-cli.exe`锛屾妸 `--session` 鍥哄畾鍒颁竴鏉?`session_v2` 璁板綍涓婏紝stdout 鎸夎钀?`<arena>/logs/pipe/<棰樺悕>-<灏?>.log`锛岄€€鍑虹爜鍜岃€楁椂鍐欏洖闃熷垪搴撱€?2. **浼氳瘽涓庢秷鎭?*锛氫細璇濆拰娑堟伅閮藉湪 opencode 鐨?SQLite锛坄session_v2` / `session_message`锛夐噷锛屾帶鍒跺彴鐨勩€屽璇濋〉銆嶇洿鎺ヨ瀹冿紝鍥犳鎺у埗鍙颁細璇濅笌 CLI 浼氳瘽鏄悓涓€鏉¤褰曪紙鍙画璺戯級銆?3. **妯″瀷鏉ユ簮**锛歚experts.py` 鏈変笁灞傗€斺€擿opencode.json` 澹版槑 鈫?`.opencode/models_catalog.json` 瀹炴椂鎷夊彇鐨?`/models` 鍏ㄩ噺 鈫?涓撳 md 鐨?frontmatter銆傛湭澹版槑鐨勬ā鍨嬩細琚?`ensure_model()` 鑷姩琛ヨ繘澹版槑锛屽惁鍒?CLI 鎶?`Model unavailable`銆?4. **flag 鍒ゅ畾**锛歚ctfdata.py` 璇婚鐩洰褰曠殑 `flag.txt` 鍋氳鑼冨寲姣斿锛堝ぇ灏忓啓/绌虹櫧/`flag{}` 鍖呰９锛夛紝骞舵妸灏濊瘯鍐欒繘榛戞澘锛坄solved`/`attempts`锛夈€?
---

## 4. 宸茬煡闂涓庢兂闂殑鐐?
- `webui.py` 宸茬粡 194KB 鍗曟枃浠讹紙鍓嶇鍏ㄩ儴鍐呰仈锛夛紝鎷嗗垎涓洪潤鎬佽祫婧?+ 妯℃澘鏄惁鍊煎緱锛屾€庝箞鎷嗛闄╂渶灏忥紵
- 闃熷垪璋冨害鐩墠鏄崟杩涚▼涓茶 + 鍥哄畾骞跺彂涓婇檺锛屾病鏈夌湡姝ｇ殑浼樺厛绾?鍥炲～锛屾槸鍚﹂渶瑕侀噸鍐欙紵
- `monitor.py`锛?3KB锛夊拰 `pipeline.py`锛?8KB锛夎亴璐ｆ湁閲嶅彔锛氳皝璇ヨ礋璐ｉ噸璇曘€佽皝璇ヨ礋璐ｉ绠楁墸鍑忥紝杈圭晫鎬庝箞鍒掞紵
- flag 璇垽锛堟彁浜ゆ纭?flag 琚垽閿欙級鍘嗗彶涓婂嚭鐜拌繃锛岀幇鍦ㄩ潬瑙勮寖鍖?+ 鎵嬪姩澶嶆牳鍏滃簳锛屾槸鍚︽湁鏇寸ǔ鐨勫仛娉曪紵
- SQLite 涓夊簱锛坈onsole/board/opencode锛夊垎鏁ｅ湪涓嶅悓鐩綍锛屼簨鍔¤法搴擄紝鏄惁鏈夊繀瑕佸悎骞舵垨寮曞叆 WAL 鍗忚皟锛?
---

## 5. 鎬庝箞蹇€熻窇璧锋潵鐪嬫噦

```powershell
# 鍙湅鎺у埗鍙?UI锛堜笉闇€瑕侀搴擄級
cd console; python -X utf8 tools/webui.py --port 8899 --no-open   # 娴忚鍣ㄥ紑 http://127.0.0.1:8899

# 鍙浠ｇ爜鐨勮瘽锛屾寜杩欎釜椤哄簭鐪嬶細webui.py 鐨?route()/API 鍒嗗彂 鈫?pipeline.py 璋冨害
#   鈫?ctfdata.py 鏁版嵁灞?鈫?experts.py 閰嶇疆灞?鈫?ctf_ui.py 鍓嶇鐗囨 鈫?arena/tools/monitor.py
```

闇€瑕佹敞鎰忥細鍘熺▼搴忛噷鏈夊緢澶氫腑鏂?UI 鏂囨銆乄indows 缁濆璺緞锛坄C:\ctf_arena`銆乣C:\Users\shi\...`锛夊拰纭紪鐮佺鍙ｏ紙8899 / 8788 / 4096锛夛紝璇勫鏃舵寜闇€鏇挎崲銆