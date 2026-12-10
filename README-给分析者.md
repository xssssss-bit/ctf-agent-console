# 本地 CTF 智能体系统 — 源码包说明（给外部评审者）

打包时间：2026-12-10 · Windows 11 · Python 3.13 · 全部为本机自建代码（无第三方框架）

**这份包是被脱敏过的**：所有 `apiKey` / token 已替换成 `REDACTED-BY-PACKAGER` 或 `sk-REDACTED`。截图、备份文件（`*.keep*`、`*.bak*`）、日志、`__pycache__`、题库正文、证据目录都没打进来。

---

## 1. 这套东西在干什么

在一台 Windows 机器上跑一个**本地 CTF 自动答题系统**：

- 一个浏览器控制台（`console/`，单文件 `webui.py` 起 HTTP 服务，端口 8899，前端 HTML/CSS/JS 全部内联在 Python 里）
- 一个后端「赛场」（`arena/`，`C:\ctf_arena`）：题目目录、队伍队列、flag 校验、黑名单/拦截、预算、快照、日志
- 一个 CLI 编码 agent 被反复调用：`opencode-cli.exe run --session <id> --agent <name> --format default`，每个专家（web/pwn/reverse/crypto/misc）是一份 markdown 定义（`arena/.opencode/agents/*.md`，frontmatter 里写 `model` 和 `skills`）
- 控制台负责：提交题目 → 入队 → 起子进程跑 agent → 抓 stdout/日志 → 显示对话、旗标、用量、报告

运行方式：`启动控制台.bat`（等价 `python -X utf8 tools/webui.py --port 8899 --no-open`），依赖只有标准库 + `PyYAML`。

---

## 2. 目录与入口

```
console/                         ← 浏览器控制台（原路径 C:\Users\shi\Desktop\智能体控制台）
  tools/webui.py      194KB      ← 主程序：HTTP 服务 + 全部前端（路由、13 个页面、API 分发）
  tools/pipeline.py    48KB      ← 队列入队/调度/子进程/日志采集/预算
  tools/ctfdata.py     41KB      ← 题目目录、flag 判定、队列库、会话读写、删除接口
  tools/ctf_ui.py      36KB      ← 题目/对话页前端片段
  tools/experts.py     27KB      ← 专家配置（模型、技能）、模型目录、中转站发现/接入
  tools/usage.py  tools/selfcheck.py  tools/board.py  ...（用量、自检、看板等）
  docs/design.md  docs/acceptance.md  docs/faq.md  docs/reproduce.md
  opencode.json                  ← 编码 agent 的 provider/模型声明（apiKey 已脱敏）

arena/                           ← 赛场（原路径 C:\ctf_arena）
  tools/monitor.py     53KB      ← 监控/调度主循环、事件流、状态机
  tools/cf.py          45KB      ← 平台对接（题目拉取、提交 flag、限速）
  tools/openai_shim.py 28KB      ← 把 CLI 的 OpenAI 兼容请求转给上游中转站
  tools/pretest.py  tools/blackboard.py  tools/doctor.py  tools/digest.py ...
  bin/ctfkit.py                  ← 命令行入口（题库操作、启动场景、提交）
  .opencode/agents/*.md          ← 6 个专家定义（含 ctf-commander 编排）
  .opencode/skills/*.md          ← 技能包（web/pwn/reverse/crypto/misc/handoff/no-gradient/cf-platform）
  AGENTS.md  TOOLS.md  README.md 任务书.md  CHANGELOG.md

schema/                          ← 三个 SQLite 库的 schema + 每表行数（没有数据）
  console.sql  board.sql  arena-blackboard.sql
sample-challenge/文件包含/        ← 一道题的数据样例（题目.md / writeup.md / flag.txt）
TREE.txt                         ← 两边目录树 + 文件大小
```

---

## 3. 关键机制（评审时最该看的四点）

1. **队列与进程**：`pipeline.py` 起 `opencode-cli.exe`，把 `--session` 固定到一条 `session_v2` 记录上，stdout 按行落 `<arena>/logs/pipe/<题名>-<尾6>.log`，退出码和耗时写回队列库。
2. **会话与消息**：会话和消息都在 opencode 的 SQLite（`session_v2` / `session_message`）里，控制台的「对话页」直接读它，因此控制台会话与 CLI 会话是同一条记录（可续跑）。
3. **模型来源**：`experts.py` 有三层——`opencode.json` 声明 → `.opencode/models_catalog.json` 实时拉取的 `/models` 全量 → 专家 md 的 frontmatter。未声明的模型会被 `ensure_model()` 自动补进声明，否则 CLI 报 `Model unavailable`。
4. **flag 判定**：`ctfdata.py` 读题目目录的 `flag.txt` 做规范化比对（大小写/空白/`flag{}` 包裹），并把尝试写进黑板（`solved`/`attempts`）。

---

## 4. 已知问题与想问的点

- `webui.py` 已经 194KB 单文件（前端全部内联），拆分为静态资源 + 模板是否值得，怎么拆风险最小？
- 队列调度目前是单进程串行 + 固定并发上限，没有真正的优先级/回填，是否需要重写？
- `monitor.py`（53KB）和 `pipeline.py`（48KB）职责有重叠：谁该负责重试、谁该负责预算扣减，边界怎么划？
- flag 误判（提交正确 flag 被判错）历史上出现过，现在靠规范化 + 手动复核兜底，是否有更稳的做法？
- SQLite 三库（console/board/opencode）分散在不同目录，事务跨库，是否有必要合并或引入 WAL 协调？

---

## 5. 怎么快速跑起来看懂

```powershell
# 只看控制台 UI（不需要题库）
cd console; python -X utf8 tools/webui.py --port 8899 --no-open   # 浏览器开 http://127.0.0.1:8899

# 只读代码的话，按这个顺序看：webui.py 的 route()/API 分发 → pipeline.py 调度
#   → ctfdata.py 数据层 → experts.py 配置层 → ctf_ui.py 前端片段 → arena/tools/monitor.py
```

需要注意：原程序里有很多中文 UI 文案、Windows 绝对路径（`C:\ctf_arena`、`C:\Users\shi\...`）和硬编码端口（8899 / 8788 / 4096），评审时按需替换。