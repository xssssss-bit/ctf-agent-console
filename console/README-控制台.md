# CTF 控制台（本地网页版）

一个跑在 **127.0.0.1** 上的单文件网页控制台，把「考核工程 UI」和「真 CTF 答题台」合在一起：
对话直接打给现场里的 OpenCode agent，附件能上传、能送进对话，每道题能登记 flag，黑板三张表可读可写。

## DACTF 蜂群指挥中心（feature/swarm-v1）

- 左侧「CTF 工作台 → 蜂群指挥中心」查看 SQLite 持久化队列、等待调度、正在执行、已完成、失败终止数量，以及 Agent 之间的 侦察员 / 解题员 / 验证员 / 救援员 交接消息。
- 已补齐 `#/swarm` 前端路由：支持按题目范围过滤、5 秒自动刷新、切换「只看异常」；任务表显示状态/尝试次数/最后错误，消息流显示角色交接。
- 支持按题目相对路径过滤消息；该页为只读监控，不会触发扫描、运行 Agent 或提交 Flag。
- 数据库来自蜂群运行目录的 `.cf_blackboard.db`。只有在 DACTF monitor 已启动并实际派发任务后，才会出现对应队列和交接数据；空白不代表程序故障。
- 页面 API：`GET /api/swarm/state`（可选 `?rel=题目相对路径`），以只读 SQLite 方式读取状态，不返回 `solved.flag` 字段。
- 若界面显示「尚未生成」，先确认已在同一现场目录启动 `arena/tools/monitor.py`；启动控制台本身不会自动启动蜂群。

## 起

双击 **`启动控制台.bat`**（或 `python -X utf8 tools\webui.py --port 8899`），浏览器自动开 `http://127.0.0.1:8899/`。

首次运行会在 `console.json` 里记住 CTF 现场根目录；找不到就自动扫桌面下的
`*\.opencode\agents\ctf-commander.md`，取最近修改的那个，并把路径写回去。

## 视觉与导航

- 默认使用暗色液态玻璃风格：半透明面板、背景模糊、紫蓝渐变高光与细亮边框；保留原布局和交互，不替换成普通后台模板。
- 首次打开时将「高级诊断 / 历史考核」折叠收纳，原页面仍保留，可随时展开，不删除历史功能。

## 页面

| 路由 | 干什么 |
|---|---|
| `#/dashboard` | 任务用时、并发重叠、最近任务板 |
| `#/chat` | **与智能体对话**：选会话 / 新建会话 / 选择智能体与模型 / 带附件发问 / 实时输出 |
| `#/attach` | **题目与附件**：73 题列表（搜索、已解/未解筛选）、每题附件表（大小/来源/SHA256）、拖拽上传、下载、送进对话、**flag 登记** |
| `#/bb` | **共享黑板**：facts / attempts / solved 三列，可直接写入 |
| `#/swarm` | **蜂群指挥中心**：队列状态、智能体交接消息；当前页面每 5 秒自动刷新，纯只读 |
| `#/roles` `#/runs` `#/evidence` `#/console` `#/settings` | 角色卡、任务板、证据预览、一键派单、模型与 Key |

## 数据落在哪

| 东西 | 位置 |
|---|---|
| 现场根 | `console.json` → `root`；界面「设置」页可见 |
| 附件登记 | `<控制台>\.console.db` → `attachments(rel,name,path,size,sha,origin)` |
| flag 登记 | 同库 `flags(rel,seq,title,flag,status,source,worker)`，同时写 `<题>/flag.txt`（不带换行） |
| 对话 | 同库 `chats` / `messages`（网页历史，不污染 opencode 自己的库） |
| 黑板 | **现场根** `.cf_blackboard.db`，表结构与 `tools/blackboard.py` 完全一致 → 智能体立即可见 |
| 上传的附件 | `<题>/files/_upload/<原名>`，重名自动 `-1` |
| 跑 agent 的日志 | 网页内 `JOB.lines`；opencode 侧仍写自己的 `logs/<session>` |

## 对话是怎么打出去的

`POST /api/ctf/ask` → `ctfdata.ask_argv()` 拼：

```
opencode-cli.exe run --session <ses_web_…> --agent ctf-commander --model <当前模型> \
  --format default --file <附件…> "<你发的话>"
```

`cwd` = 现场根（agent 按 cwd 的 `.opencode/agents/` 加载，所以不能乱换目录）。
子进程输出由读线程收进环形缓冲，`GET /api/output?since=N` 增量取；退出后把结果写回 `messages`，前端 700ms 轮询。

已验证：`exit=0`、`OK` 落库、会话可续聊；带附件时 `--file` 生效。

## 两种 flag 语义（别混）

- 题目的 `flag.txt` 存在 = **本地有答案**（`status=found`），界面算「已解」。
- 你登记并选「已验证 / 已提交」= 同时写 `flags` 表 + 黑板 `solved` 表 → 派单时主控会跳过该题。

`task.json` 里的 `solved` 是**抓取当时的平台快照**（全 false），不当作真相；所以「已解 34/73」按 `flag.txt` 算。

## 安全边界

- 只监听 `127.0.0.1`；`/api/ctf/file` 走 `safe_join` 白名单，越界返回 403。
- 页面不显示也不读取 `.cf_token.json` / `.cf_config.json`（与 agent 的 deny 规则一致）。
- 模型 Key 存 `opencode.json`（JSONC，改 Key 用正则补丁并保留注释，改前备份 `.bak`）。

## 接口一览

```
GET  /api/state                     工程任务板 + 动作表 + 当前 job
GET  /api/output?since=N            当前 job 增量输出
GET  /api/preview?path=             只读预览 outputs/ logs/ docs/ inputs/meta/
GET  /api/ctf/state?ev=             现场根、agent、73 题、会话列表、黑板计数
GET  /api/ctf/chal?rel=             单题详情（task.json、附件+SHA、flag、writeup）
GET  /api/ctf/file?path=[&raw=1]    预览（text/plain）或下载（attachment）
GET  /api/ctf/chat?session=         网页会话消息
GET  /api/ctf/bb                    黑板三张表
POST /api/ctf/upload                multipart：rel + file*
POST /api/ctf/flag                  rel + flag + status
POST /api/ctf/bb                    kind=fact|attempt|solved
POST /api/ctf/chat_new              新建网页会话
POST /api/ctf/ask                   session + text + files[] → 起一次 opencode run
POST /api/run | /api/stop | /api/key*   考核工程派单与 Key
```

## 已知限制

- 一次只跑一个 job（网页侧互斥），要并行得去 `#/console` 用 `runner.py` 的线程池。
- 对话历史存 `.console.db`，与 opencode 自己的会话库分离；换机会话号会丢（`.db` 跟着走就不丢）。
- SHA256 只显示前 16 位，完整值在 `title` 悬浮里。

## 流水线（自动解题，第六页 `#/pipe`）

比赛时的最短路径：**你只负责把附件丢进一个文件夹，剩下交给它**。

```
下载附件 → 丢进 INBOX → 自动认领分类 → 派发给对应领域专家（独立会话）
        → 发现答案后写入该题 flag.txt → 绑定到题目 + 黑板记账 → 生成 writeup.md → 你去平台提交
```

### 用法
1. 打开 `#/pipe`，页面会显示当前监听的 INBOX 路径（默认 `<现场根>\inbox`，可在 `console.json` 里改）。
2. 把 **题目目录 / zip / 单个附件** 丢进这个文件夹（子目录名随意）。
3. 点「立即扫描」或直接「启动流水线」（1–8 并发槽），任务按 `queued → running → flag/failed` 状态流转。
4. 发现答案后点击「看 writeup」复核，点「题目与附件」回到该题详情核对 flag，确认无误后去平台提交，回来点「标记已提交」。

### 它做了什么（`tools/pipeline.py`）
| 步骤 | 实现 |
|---|---|
| 认领 | `ingest()` 把 INBOX 顶层条目搬进 `challenges/inbox/<名>/`，zip/tar 解到 `files/_extracted/`（防越界） |
| 分类 | `classify()` 读 `题目.md/README/task.md` 关键词 + 扩展名兜底（`.apk/.jar/.pyc`→reverse、`.pcap/.zip`→misc、`.sage`→crypto） |
| 派单 | `opencode-cli run --session ses_pipe_xxx --agent ctf-xxx --model <解析出的模型> --auto`，`cwd` 固定为现场根 |
| 隔离 | 每题一个独立 session；prompt 明令只在本题目录内工作，不许 grep 别的题目录（防抄错 flag） |
| 取旗 | 先信 `flag.txt`（agent 亲手写），再用日志兜底；模板串（`flag{%d}`）与「其他题已存在的 flag」一律拒绝 |
| 绑定 | `ctfdata.set_flag()` 写 `flag.txt` + `flags` 表；`blackboard attempts` 记一条尝试 |
| 出 WP | `writeup.md`：元信息 / 结论 / 附件表（含 SHA） / 智能体原始输出 / 待人工确认清单 |

### 状态与观察
- 队列落 `.console.db` 的 `queue` 表（`status ∈ queued|running|flag|failed|submitted|skipped`，含 `session/attempts/started/finished/note`）。
- 日志逐题一份：`<现场根>\logs\pipe\<题名>-<会话尾6>.log`，原始 stdout/stderr 全留（含 智能体的每次读写）。
- 页面每 3 秒轮询 `/api/pipe/state`，实时看排队/执行/出旗/失败。

### 实测（本机，真模型）
| 题 | 分类 | 用时 | 结果 |
|---|---|---|---|
| 演示-签到题（base64） | ctf-misc | 22s | `flag{demo_pipeline_ok}` |
| 演示-RSA给p和q | ctf-crypto | 12s | `flag{rsa_pipe_ok_02}` |

### 环境前置（踩过的坑）
- **代理**：若 `opencode` 报 `ConnectionRefused`，先 `Test-NetConnection 127.0.0.1 -Port 7877`；代理已死就清掉 9 个 `*_PROXY` 变量后 `opencode-cli.exe service restart`（服务进程会继承启动时的死代理）。
- **模型**：`pipeline` 会从现场 `opencode.json`（JSONC）里解析 provider/模型，优先 `deepseek-v4.1-flash-1017 → deepseek-v4.1-flash → deepseek-chat`。
- **时间预算**：prompt 里给了 6 分钟纪律与「同一手法连续失败 2 次必须换方向」；超时由 `--timeout`（默认 900s）兜底并 `taskkill /T`。
