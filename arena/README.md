# cf-orchestrator-agent

一个用于 **目标平台 竞赛平台** 的 OpenCode 多 agent 解题编排包：
**主 agent 指挥 → 按类别并行派子 agent → 统一验证提交 → 汇报（含没解出的）**。

> 仅用于授权的课堂练习/比赛环境。请先填写 `任务书.md` 中的授权范围与账号。

## 它包含什么

```
cf-orchestrator-agent/
  opencode.json                 默认 agent = ctf-commander，权限配置（含 deny/ask）
  AGENTS.md                     项目纪律（授权、证据、交接、不编造 flag）
  install.ps1                   一键安装到指定项目目录
  任务书.md                      授权模板（账号 / 范围 / 目标 / 判定）
  .opencode/
    agents/
      ctf-commander.md          主 agent：拉题、派发、验证、提交、汇报
      ctf-misc.md               MISC 子 agent
      ctf-crypto.md             CRYPTO 子 agent
      ctf-reverse.md            REVERSE 子 agent
      ctf-web.md                WEB 子 agent
      ctf-pwn.md                PWN 子 agent
    skills/
      cf-platform/SKILL.md      平台接口手册（实测修正版）
      no-gradient/SKILL.md      无梯度题判定与解题协议
      handoff/SKILL.md          解不出时的交接契约
      misc/ crypto/ reverse/ web/ pwn/
  tools/
    cf.py                       平台 CLI（登录 / 题单 / 容器 / 附件 / 提交 / 探测）
    monitor.py                  题库监控 + 自动委派 + 自动解题 + 自动提交
    visualize.py                浏览器流程截图 + HTML + GIF
  run-monitor.ps1               监控模式前台启动脚本
  start-monitor.ps1             后台常驻启动（推荐给 agent 自动调用）
  stop-monitor.ps1              停止监控
  docs/
    WORKFLOW.md                 编排流程与角色职责
```

## 安装

```powershell
# 方式一：装到已有项目
powershell -ExecutionPolicy Bypass -File .\install.ps1 -Project D:\my-ctf

# 方式二：直接在本目录用
cd cf-orchestrator-agent
opencode
```

装完后默认 agent 就是 `ctf-commander`。

## 快速开始

```powershell
$env:CF_PASS = "你的密码"
python tools\cf.py login --user 你的账号
python tools\cf.py events          # 找 eventsId
python tools\cf.py tasks           # 题单
python tools\cf.py status          # 进度
python tools\cf.py pods --name "题目名"   # 容器题靶机地址

# 平台地址还没确认时（不需要登录，匿名探测）
python tools\cf.py discover --base "http://1.2.3.4/prod-api"
```

然后对 `ctf-commander` 说：

> 把未解的题按类别派子 agent 解，flag 你来验证提交。解不出就交交接单。

## 编排模型

```
ctf-commander（主）
 ├─ cf.py 拉题/状态/容器
 ├─ subagent(ctf-misc)     ─┐
 ├─ subagent(ctf-crypto)    │ 并行，各自只解题
 ├─ subagent(ctf-reverse)   │ 返回 FLAG 或 HANDOFF
 ├─ subagent(ctf-web)       │
 ├─ subagent(ctf-pwn)      ─┘
 ├─ 验证来源/格式
 ├─ cf.py submit  ← 只有主 agent 能提交
 └─ visualize.py → 截图/HTML/GIF
```

## 两种合格产出

子 agent 交回的东西只有两种算合格：

```
FLAG: flag{...}
```

或者一份五字段交接单：

```
HANDOFF:
  走到哪：<已确认的事实，每条带地址或命令>
  被证伪：<试过并排除的方向，写清为什么>
  下一步：<具体到函数名 / 偏移 / 命令>
  卡在哪：<缺资源 / 缺理解 / 缺信息>
  产物：<work/ 下哪些文件有用，哪些是废的>
```

**「已尝试多种方法，未能解决」不算产出。** 一份好的交接单对团队的价值高于一次侥幸的 flag —— 它把「我失败了」变成「这条路是死的，那条还有 30 米」。

配套两个技能：

- `no-gradient`：开始解题前先分诊这道题有没有梯度。无梯度的题（自研 VM、GC、精确堆布局、只回 yes/no 的协议）错一个字节就是静默 EOF，试错拿不到方向，必须换成「列清单 + 纸上推演」。
- `handoff`：规定试不动了交什么、怎么交、怎样才算交接到位。

## 自动监控模式（新题自动解；提交需显式授权）

```powershell
$env:CF_USER = "bk002"
$env:CF_PASS = "你的密码"

# 前台运行（默认安全模式：自动解题，但不向平台提交）
python tools\monitor.py --interval 60

# 只有确认比赛规则允许自动提交、且授权范围已核对后，才显式开启：
python tools\monitor.py --interval 60 --auto-submit

# 后台常驻（推荐）
powershell -NoProfile -ExecutionPolicy Bypass -File .\start-monitor.ps1 -Interval 60
powershell -NoProfile -ExecutionPolicy Bypass -File .\start-monitor.ps1 -Interval 60 -AllUnsolved

# 如确认赛事规则允许自动提交，再显式加 -AutoSubmit：
powershell -NoProfile -ExecutionPolicy Bypass -File .\start-monitor.ps1 -Interval 60 -AllUnsolved -AutoSubmit

# 状态 / 停止
python tools\monitor.py --status
powershell -NoProfile -ExecutionPolicy Bypass -File .\stop-monitor.ps1
```

主 agent 的默认行为：接到「开始/继续解题」时先查 `--status`，未运行就自动用 `start-monitor.ps1` 后台启动，不手动逐题派发。

流程：

```
每 60s 轮询题单
  └─ 新 relevancyId → 选类别 agent
       └─ opencode run --agent ctf-xxx --auto
            └─ 解析 FLAG: flag{...}
                 ├─ 默认：本地证据复核后标记 solved-local，不提交
                 └─ 仅 --auto-submit：调用 cf.py 提交
                      ├─ data:true   → 记录 flag.txt，继续监控
                      ├─ data:false  → 带平台反馈重试（--max-attempts 2）
                      │                 判错达 --max-wrong 次 → wrong-answer，停止重试
                      └─ 无 FLAG     → 收 HANDOFF 写进 writeup.md，不提交
```

常用参数：

| 参数 | 说明 |
|---|---|
| `--all-unsolved` | 启动时把已有未解题也纳入（默认只处理启动后新增） |
| `--once` | 只扫描/执行一轮，然后退出 |
| `--dry-run` | 只打印派发计划，不真正跑 agent、不提交 |
| `--no-submit` | 解题但不提交（默认） |
| `--auto-submit` | 显式启用平台提交；仅在赛事规则允许时使用 |
| `--max-parallel 9` | 同时处理的题目数 |
| `--max-agent-parallel 9` | 全局同时运行的 Agent 进程上限，避免题目并发 × 双路求解导致 API 过载 |
| `--max-attempts 2` | 单题最多尝试次数（决定派几次 agent） |
| `--max-wrong 0` | 同一题被平台判错几次后停止自动重试；**默认 0 = 判错一次就停**，最省提交配额 |
| `--model provider/model` | Recon/默认模型，默认 `deepseek/deepseek-flash` |
| `--solver-models model-a,model-b,model-c` | 可选异构 Solver 模型竞速；需在 OpenCode 配置对应 provider，留空时沿用 `--model` |
| `--verifier-model provider/model` | 可选独立验证模型；留空时沿用 `--model` |
| `--rescue-model provider/model` | 可选救援模型；留空时沿用 `--model` |
| `--visualize` | 提交成功后自动生成截图/HTML/GIF |

状态与日志：

- `.cf_monitor_state.json`：每题的 status / attempts / wrong / session / flag
- `monitor.log`：时间线日志

状态取值：`todo`（待解）、`solved`（已交成功）、`solved-local`（解出但没提交）、`failed`（本轮失败可重试）、`wrong-answer`（判错达阈值，不再自动重试）、`waiting-pod`（容器没起来，不算一次尝试）、`skipped`（未知类别）。

> 注意：默认不会自动提交。即使启用 `--auto-submit`，也只有蜂群独立验证通过的候选才会进入提交流程；平台 `data:false` 会按重试阈值停手。

## 安全约定

- OpenCode 权限规则按最后匹配项生效；所有 Agent 的危险操作拒绝规则放在宽泛 allow 规则之后，避免被覆盖。显式 `deny` 即使在 `opencode run --auto` 下也不会被自动批准。
- Solver / Verifier 禁止 websearch、webfetch、项目工具源码和 Agent 配置编辑；拒绝常见破坏性系统命令，并禁止访问项目工作目录之外的文件路径。
- **边界说明：这仍不是完整 OS 沙箱。** Agent 的 shell 在宿主机用户权限下运行，命令内动态网络访问无法仅靠提示词或命令黑名单严格限制。真实比赛前应使用专用虚拟机/容器与出站防火墙，只允许明确授权的题目靶机；不要在含个人资料、生产凭据或重要文件的主机上直接运行。
- 密码只走 `CF_PASS` 环境变量或交互输入，不落盘、不打印。
- token 只缓存在 `.cf_token.json`（已被 `.gitignore` 忽略）。Windows 上写入后会用 `icacls` 收紧 ACL，Linux/macOS 用 `chmod 600`。
- **附件是不可信输入**：出题人给的文件可能诱导执行。`setup.sh`、`.exe`、Office 宏、`npm install` 一律先在隔离容器里看。
- 平台自身漏洞只记录、不利用。
- 容器题只打 `pods` 返回的本账号 `destPort`。

## 编码注意

本包所有 `.md` 都是 **UTF-8 无 BOM**。Windows PowerShell 5.1 的 `Get-Content -Raw` 会按 codepage 936 解码，中文全变乱码（`缂栨帓娴佹祦绋` 这种）。

```powershell
Get-Content .\README.md -Encoding UTF8 -Raw     # 对
Get-Content .\README.md -Raw                    # 错，中文乱码
```

## 平台怪癖（一定要知道）

1. 鉴权头是 `Authorization: Bearerw <token>`（**多一个 w**）。
2. `competitionId` ≠ `eventsId`；拉题/提交/容器都用 `eventsId`。
3. 容器列表 `eventsGetContainerList` **必须带 `questionName`**，否则永远是空。
4. 提交字段叫 `containerId`，但值要填 `relevancyId`；还要带 captcha `uuid`。
5. 容器题页面显示的 flag 可能是镜像展示值；平台判 `data:false` 时去容器文件里找真实 flag。

换平台时执行 `ctf-commander.md` §8 的自动迁移流程，并把新差异补进 `.opencode/skills/cf-platform/SKILL.md`。

## DACTF 自主协作蜂群（feature/swarm-v1）

监控器已接入 \`tools/swarm.py\`，单题流程升级为：

\`\`\`
附件/题面 → RECON → SOLVER-A ⇄ SOLVER-B（并行）→ 独立 VERIFIER
                         └→ 必要时 RESCUE → 再验证
\`\`\`

- 每道题、每个角色使用独立且稳定的 OpenCode session ID；不同题目不共享对话上下文。
- SQLite 协作消息总线按 `event:challenge` 隔离，RECON 线索广播给本题 Solver，Solver 交接材料定向交给 Verifier，失败路线与证据可供 Rescue 复盘；当前采用阶段同步交接（不是 Agent 进程间实时双向流式聊天），并拒绝写入 Flag/Token/密码等敏感文本。
- RECON 先盘点证据和线索；两条独立 SOLVER 路线并行求解、互相交叉补充；VERIFIER 必须明确输出 \`VERDICT: VERIFIED\` 才放行。
- 验证失败时最多触发一次有边界的 RESCUE；不会无限创建 Agent。单题默认最多 9 次角色调用；普通题 2 路并行，困难题或多领域题动态扩展到 3 路；每个候选由不同路线的专家复核。
- 蜂群模块不直接提交平台。只有独立 `ctf-verifier` 明确通过后，监控器才会进入原有提交流程；快筛命中也只能作为未经验证的线索，不再绕过验证直接提交。
- 黑板的 \`solved\` 记录改为平台明确接受后写入；本地候选或仅通过模型验证的答案不会伪装成已完成。
- 现有 \`--max-parallel\` 仍控制并行题目数；单题内角色按阶段执行，避免无约束扩容造成 API 费用失控。

### 蜂群单元测试

在仓库根目录执行：

\`\`\`bash
python -m unittest discover -s arena/tools -p "test_swarm.py" -v
\`\`\`

测试覆盖会话隔离、独立验证门控、候选答案放行条件、消息总线的题目隔离/接收方过滤/敏感内容拒绝。平台登录、在线靶场和提交流程仍需在用户自己的授权比赛环境中做端到端验收。


**提交安全默认值：** 蜂群默认只解题并进行本地证据复核，不会自动向比赛平台提交答案。只有确认赛事规则允许自动提交、平台和靶场均在授权范围内时，才显式添加 \`--auto-submit\`。这可以避免未知赛制下误触提交、消耗提交次数或触发平台风控。

### 第二阶段：跨领域动态协作与证据账本

- 根据题面和附件线索对 Web、Crypto、Pwn、Reverse、Misc 五个专家域进行轻量路由；只有出现多条领域线索时才跨域切换，保留原题分类作为回退。
- 默认 Solver-A 走主路由，Solver-B 走独立的第二领域；候选答案交由另一领域专家复核，避免同一专家自证。
- Agent 使用 `EVIDENCE: 类型 | 文件路径或命令 | 可复核事实 | 置信度` 输出证据；编排器解析、去重并写入 SQLite 黑板。
- 证据账本按题目隔离，简报只回注本题证据；不跨题共享答案或 flag。敏感 token / flag 形态的内容不会写入证据摘要。
- 运行日志与状态文件会记录本题路由专家、角色调用和证据条数，便于复盘。

验证命令：

```bash
python -m unittest discover -s arena/tools -p "test_*.py" -v
```

### 第三阶段：依赖 DAG 与失败路线淘汰

单题任务现在按依赖图执行，而不是简单按固定顺序串行：

```text
                  ┌─ SOLVER-A ─ VERIFIER-A ─┐
RECON ────────────┤                         ├─ RESCUE（条件触发）─ VERIFIER
                  └─ SOLVER-B ─ VERIFIER-B ─┘
```

- DAG 调度器只释放依赖已完成的任务；救援节点必须等求解/验证分支完成后才能启动。
- 没有候选答案时，允许跳过空验证节点，再进入一次有上限的 Rescue。
- 每条未产出可验证结果的专家路线会写入该题的黑板尝试记录；下一轮路由读取 `FAILED_ROUTE: ctf-...`，避免重复走已失败的领域路线。
- 证据、失败路线、尝试记录和 solved 记录均使用 `赛事ID:题目ID` 作为黑板键，避免不同比赛中题目编号相同导致串线。
- 当前状态文件保存 DAG、角色、路由、失败专家和证据数量，便于后续可视化回放。


### 自适应扩容策略

- 普通题默认启动两条独立求解路线，减少不必要的模型调用。
- 题目难度标记为困难/Hard/Expert，或检测到至少两个领域各有多条证据线索时，动态增加第三条 SOLVER-C。
- 第三路优先分配给第三个有证据支撑的专家域；没有足够跨域证据时沿用主专家，但保持独立会话。
- 单题角色调用硬上限提高到 9（RECON + 最多 3 Solver + 最多 3 Verifier + 一次 Rescue + Rescue Verifier）；全局并发仍受 `--max-agent-parallel` 限制。

#### 异构模型竞速（可选）

DACTF 支持按角色配置不同模型，不要求所有人使用同一个模型：
- `--solver-models` 给并行 Solver 分配不同模型，按角色顺序循环分配。
- `--verifier-model` 独立指定验证模型，避免 Solver 与 Verifier 共用同一模型。
- `--rescue-model` 可把更强/更慢的模型留给前序路线失败后的 Rescue。
- 未配置时完全兼容原来的单模型模式；模型必须已经在本机 OpenCode provider 中可用。不同 provider 的 API 费用与可用性由用户自己的配置决定。

示例（仅示意，需先在 OpenCode 配置好这些模型）：

```powershell
$env:CF_SOLVER_MODELS = "provider/fast-model,provider/strong-model"
$env:CF_VERIFIER_MODEL = "provider/independent-review-model"
$env:CF_RESCUE_MODEL = "provider/strong-model"
python tools/monitor.py --interval 60 --max-parallel 3 --max-agent-parallel 6 --no-submit
```

监控器的 SQLite 黑板队列现在实际参与派题：每道题使用赛事+题目唯一任务键，跨监控进程原子认领，运行期间持有租约，失败按 `--max-attempts` 有界重试；同一任务被其他监控实例持有时会进入等待态，完成后同步状态。


## 专家工具箱（DACTF Expert Tool Registry）

蜂群为每个专家提供独立的只读工具白名单，公共工具按角色授权，不再把所有专家视为同一工具权限。

| 专家 | 专属/扩展工具 |
|---|---|
| Recon | 文件清单、文件头信息、SHA-256、字符串提取、文本检索、压缩包目录 |
| Web | Recon 基础工具、文本解码 |
| Crypto | SHA-256、字符串、熵分析、Base64/Hex/URL 解码 |
| Pwn | ELF 头部静态识别、字符串、文件元信息；不执行题目二进制 |
| Reverse | ELF 静态识别、字符串、文件元信息、压缩包目录 |
| Misc | 熵分析、编码解码、压缩包目录、PCAP 全局头识别 |
| Verifier / Rescue | 只读公共工具及跨领域静态检查 |

### 调用方式

从 `arena` 目录、在题目工作区内调用：

```powershell
python tools/sandbox.py --workspace "D:\\ctf-challenges\\ai-events-123\\01-example" --role recon --tool list_files
python tools/sandbox.py --workspace "D:\\ctf-challenges\\ai-events-123\\01-example" --role crypto --tool entropy --path files/challenge.bin
python tools/sandbox.py --workspace "D:\\ctf-challenges\\ai-events-123\\01-example" --role reverse --tool elf_info --path files/challenge.elf
python tools/sandbox.py --workspace "D:\\ctf-challenges\\ai-events-123\\01-example" --role misc --tool archive_list --path files/challenge.zip
```

工具结果为 JSON。工具目录由 `swarm.py` 按实际派发的专家注入 Prompt；调用前还会在工具端再次校验角色白名单。

### 当前边界

- 仅限显式指定的本地题目工作区，拒绝工作区外路径。
- 不联网、不发起端口扫描、不访问比赛平台、不提交 Flag。
- 不执行题目二进制，不运行任意命令，不解压或写入附件。
- 单文件读取上限 16 MiB；目录结果和输出条数有上限。
- 这是应用层只读工具权限，不等同于 OS/Docker 沙箱。Agent 的 Shell 仍需后续接入进程级隔离；没有真正沙箱时不得把它描述为主机级安全边界。


### Docker 工具沙箱与进程级停止

专家工具调用入口改为 `tools/sandbox.py`，不会再建议 Agent 直接在宿主机执行 `expert_tools.py`：

```powershell
# 首次使用前准备 Docker Desktop，并拉取基础镜像
docker pull python:3.12-slim

# 只读、禁网地执行专家工具（示例）
python tools/sandbox.py --workspace "D:\\ctf-challenges\\event-123\\01-example" --role crypto --tool entropy --path files/challenge.bin
```

容器策略：`--network none`、根文件系统只读、题目目录与工具代码只读挂载、移除 Linux capabilities、`no-new-privileges`、PID/内存/CPU 限额、非 root 用户和受限临时目录。Docker 不存在或启动失败时返回错误，不会回退到宿主机执行。

蜂群现在支持候选答案到达后立即调用独立 Verifier；Verifier 明确返回 `VERDICT: VERIFIED` 时，调度器会请求取消同题其他 Solver，并通过进程注册表终止对应 OpenCode 进程树。普通测试 Runner 不提供取消钩子时，保持原有等待行为。

**隔离范围说明：** 当前 Docker 沙箱覆盖注册的只读专家工具，不代表整个 OpenCode Agent 已在容器内运行。Agent 的主 Shell 尚未整体迁入 Docker；比赛平台访问与提交仍不由此沙箱处理。后续需要将完整 Agent 运行器容器化，才可称为全 Agent OS 级隔离。


### 可插拔专家工具

在 `arena/tools/plugins/` 中新增受信任的 Python 插件文件（必须导出 `register(registry)`），即可注册新工具；注册时必须明确声明专家角色白名单、工具描述和处理函数。工具注册中心会校验名称、角色、重复项和插件数量，并将插件工具一并显示在对应专家工具箱中。

插件处理函数签名示例：

```python
def register(registry):
    def inspect_header(path, query="", **kwargs):
        with path.open("rb") as handle:
            return {"header": handle.read(16).hex()}
    registry.register(
        "inspect_header",
        ("recon", "misc"),
        "Read a small file header.",
        inspect_header,
    )
```

插件目录中的代码属于受信任扩展代码；它会在 Docker 工具沙箱内执行。不要安装来源不明的插件。插件不能获得宿主机网络或可写题目目录权限。


### 专家角色与专属工具矩阵

所有专家共享受限文件基础能力（列目录、文件元信息、SHA-256、字符串提取、文本检索）；每个角色再获得按任务域授权的专属工具。工具目录由蜂群按当前专家角色自动注入提示词，角色不能调用未授权工具。

| 专家 | 专属工具 | 用途 |
|---|---|---|
| Recon 侦察 | `archive_list`、`magic_header`、`web_url_inventory` | 归档目录枚举（不解压）、文件类型识别、从本地材料提取 URL（不发请求） |
| Web | `decode_text`、`archive_list`、`web_url_inventory` | 编码文本分析、归档清单、静态 URL/参数名提取（不访问网站） |
| Crypto 密码学 | `entropy`、`decode_text`、`crypto_base64_candidates`、`crypto_xor_single_byte` | 熵分析、常见编码解码、Base64 候选识别、单字节 XOR 候选排序 |
| Pwn 二进制利用分析 | `elf_info`、`pwn_elf_hardening` | ELF 头和 NX/PIE 线索静态检查；不运行二进制、不发起利用 |
| Reverse 逆向 | `elf_info`、`pwn_elf_hardening`、`reverse_pe_info`、`archive_list` | ELF/PE 头、基础缓解标志、归档目录静态检查 |
| Misc 综合 | `entropy`、`decode_text`、`archive_list`、`pcap_info`、`misc_pcap_summary`、`crypto_base64_candidates`、`crypto_xor_single_byte` | 文件熵、编码、PCAP/PCAPNG 元数据和常见谜题线索 |
| Verifier 独立验证 | 各域只读检查工具 | 复核候选依据、静态检查文件特征；不把本地验证等同平台 Accepted |
| Rescue 救援 | 各域只读检查工具 | 读取失败路线和证据后做有限补救，不扩大目标范围 |

新增专家工具放在 `arena/tools/plugins/`，通过注册表声明角色授权；控制台展示和 Agent 提示词会读取同一份角色工具目录。插件为受信任代码，必须审查来源。所有内置插件只读本地题目文件，不联网、不写文件、不执行题目程序。工具覆盖不是“每个专家都能调用所有工具”：这是刻意的最小权限设计。
