# Web 访问日志异常分析与归因 —— OpenCode 多智能体项目

| | |
|---|---|
| 单位 | 河南工业贸易职业学院 |
| 姓名 | 石朕豪 |
| 提交日期 | 2026-11-30（主体运行 11-27，独立验收闭环运行 11-30） |
| 项目类型 | OpenCode 多智能体协同实践考核 |
| 场景类别 | 运维（校内 Web 服务访问日志分析） |

四个 Agent 协同分析一天的 Web 访问日志：两个分析员**同时**从不同视角切入（横向统计聚类 / 纵向时间线归因），协调员做输入检查、并发派单、一致性校验与汇总，独立验收员不参与生产、只按验收标准逐条核验并出机器可读报告。

**输入是可复现的合成数据，全程离线可跑，不需要任何外部服务。**

---

## 1. 场景与目标

安全运营每天要回答一个重复的问题：**「今天有没有人搞事？搞到哪一步了？」**

这件事天然可分两路：

- **横向**：谁的量不对、谁的错误率高、谁的 UA 可疑 —— 统计聚类
- **纵向**：谁先干了什么、后干了什么 —— 会话切分与阶段归因

两路读同一份日志但视角独立，互不依赖，最后拼起来才是完整判断。这正是本项目要演示的协作形态。

**业务目标**：对 2026-11-20 全天 4 个分片、12,810 条访问日志，产出

1. 一份按风险排序的异常清单（含可回查的日志行号证据）
2. 一份攻击链还原（阶段划分 + 置信度 + 明确的「能证明什么、不能证明什么」）
3. 一份汇总报告（业务结论 + 证据索引 + 分歧 + 局限）

**输入**：`inputs/logs/access-*.log`（合成数据，文件头有 `SYNTHETIC` 标注）
**字段说明**：`inputs/meta/schema.md`
**验收标准**：`inputs/meta/task.md`（7 条，逐条可查）

---

## 2. 环境

| 项 | 值 |
|---|---|
| 操作系统 | Windows 11（x64） |
| OpenCode | **v2.1.0**（`opencode-cli.exe`，`--version` 输出 `opencode v2.1.0`） |
| 模型 | `deepseek/deepseek-chat`（DeepSeek，OpenAI 兼容接口） |
| Python | 3.13（脚本均用 `python -X utf8` 运行） |
| 依赖 | 仅标准库（`sqlite3` / `json` / `subprocess` / `threading`），无第三方包 |

**版本与模型的记录位置（如实说明）**：

| 记录 | 11-27 的 5 个 run | 11-30 的 3 个 run |
|---|---|---|
| `.board.db` 每行 `model` 字段 | ✅ 全部 `deepseek/deepseek-chat` | ✅ 同 |
| `_summary.json` 的 `model` | ❌ 当时的 runner 尚未写该字段 | ✅ |
| `_summary.json` 的 `opencode_version` | ❌ 当时尚未写该字段 | ✅ `opencode v2.1.0` |
| 日志尾标 `# finished_at=...` | ❌ 11-30 升级 runner 后才追加 | ✅ |

11-27 各 run 的版本依据是间接但可查的：`# cmd=` 头行记录的二进制路径是 `%LOCALAPPDATA%\Programs\@opencodedesktop\resources\opencode-cli.exe`，该文件修改时间为 2026-10-20（早于全部运行、此后未更新），2026-11-30 对同一文件执行 `--version` 输出 `opencode v2.1.0`。详见 `logs/opencode-version-note.md`。

**为什么用标准库**：评审拿到包不需要装任何东西就能跑记录层与验证脚本。

---

## 3. 目录

```
.
├── AGENTS.md                    全局纪律（所有 Agent 必读）
├── opencode.json                provider / 模型 / 权限矩阵
├── .opencode/agents/
│   ├── log-coordinator.md       协调员（primary）
│   ├── log-cluster.md           异常聚类分析员（subagent）
│   ├── log-attribute.md         攻击链归因分析员（subagent）
│   └── log-verifier.md          独立验收员（subagent，只写 outputs/verifier/）
├── inputs/                      只读输入
│   ├── meta/task.md             业务目标与验收标准
│   ├── meta/schema.md           日志字段说明
│   └── logs/access-*.log        4 个分片，共 12,810 条
├── outputs/                     产物（四块互不越界）
│   ├── cluster/                 聚类分析员独占
│   │   ├── anomalies.json       现行产物（5 异常 / 17 证据）
│   │   ├── archive/anomalies-v1.json  修订前快照（5 异常 / 14 证据）
│   │   ├── diff-v1-v2.md        两版逐条差异
│   │   └── work/                分析员写的脚本（可审计）
│   ├── attribute/               归因分析员独占
│   ├── coordinator/             协调员独占
│   │   ├── preflight.md         输入完整性检查
│   │   ├── timeline.md          任务时序（并发证据）
│   │   ├── consistency.md       两份产物的一致性核对
│   │   ├── revision-log-r20261127e.md  按验收 finding 的修订对照
│   │   └── selfcheck.md         自检报告（脚本生成）
│   ├── verifier/                独立验收员独占
│   │   ├── acceptance_report.json      初验（6 pass + 1 partial，4 条 finding）
│   │   ├── acceptance_report_r2.json   复验（7/7 pass）
│   │   └── work/                验收脚本与实跑输出（r2_verify.py / r2_verify_run.txt）
│   └── final/report.md          最终报告
├── plans/                       每轮的派单计划（plan.json）
├── logs/
│   ├── taskboard.jsonl / taskboard.csv   任务板纯文本导出（.board.db 的可读版）
│   ├── opencode-version-note.md          版本记录的依据说明
│   └── <run_id>/               runner 写的原始执行日志，永久保留
│       ├── <task_id>.log       每个任务一份（头行含 cmd，11-30 起尾部含 finished_at）
│       └── _summary.json       结构化汇总
├── tools/
│   ├── board.py                 共享任务板（SQLite），时间与产物的唯一真相
│   ├── runner.py                并发调度器
│   ├── export_taskboard.py      任务板导出（jsonl + csv）
│   ├── make_logs.py             合成日志生成器（固定种子，可字节级复现）
│   ├── verify_evidence.py       证据回查工具（38 条逐条比对行号）
│   ├── selfcheck.py             对照考核要求逐项断言（21 项）
│   ├── artifact_status.py       产物哈希台账 vs 磁盘现状
│   ├── package.py               脱敏扫描 + 打包
│   └── reproduce.ps1            一键复现与自检（两种模式）
└── docs/
    ├── design.md                设计说明（角色/依赖/并发/写入规则）
    ├── acceptance.md            验收与复盘（两轮真实修订 + 一次可控异常）
    ├── faq.md                   评审问答（12 个问题）
    └── reproduce.md             复现说明（只读校验 / 完整重跑）
```

---

## 4. 安装与启动

### 4.1 装 OpenCode

```bash
# 任选其一
winget install opencode            # 或从 opencode.ai 下载
opencode --version                 # 应显示 v2.1.0 或更高
```

### 4.2 配模型

编辑 `opencode.json`，把 `provider.deepseek.options.apiKey` 换成你自己的 Key：

```json
"provider": {
  "deepseek": {
    "options": {
      "baseURL": "https://api.deepseek.com/v1",
      "apiKey": "REDACTED-BY-PACKAGER"
    }
  }
}
```

> 仓库里提交的是占位符，**不含任何真实密钥**。

### 4.3 复现数据（可选）

日志已随包提供。要重新生成：

```bash
python -X utf8 tools/make_logs.py
```

固定随机种子 `20261120`，每次生成结果一致。

### 4.4 跑一轮完整分析

**第一步：并发派两个分析员**（约 2 分钟）

```bash
python -X utf8 tools/runner.py --plan plans/plan-r20261127a.json
```

输出会实时打印每个任务的 `started_at` / `finished_at` 和重叠区间。

**第二步：协调员汇总**（约 1 分钟）

```bash
python -X utf8 tools/runner.py --plan plans/plan-r20261127a-coord.json
```

**第三步：验收**

```bash
python -X utf8 tools/verify_evidence.py            # 证据回查，应全绿
python -X utf8 tools/board.py overlaps r20261127a  # 并发证据
python -X utf8 tools/selfcheck.py                  # 21 项自检，退出码 0
```

### 4.5 或者直接用 OpenCode 交互

```bash
opencode run --agent log-coordinator --auto \
  "按 inputs/meta/task.md 跑一轮完整分析，派单用 tools/runner.py，产出手册里要求的四份文件"
```

---

## 5. 预期结果

一次成功运行的标志：

| 检查 | 期望 |
|---|---|
| `outputs/cluster/anomalies.json` | 5 条异常，17 条证据，每条带真实行号 |
| `outputs/attribute/attribution.json` | 4 条攻击链，21 条证据 |
| `outputs/final/report.md` | 6 节俱全，每条结论指回 A-xxx / C-xxx |
| `verify_evidence.py` | `38/38 通过` |
| `board.py overlaps` | `T-001 × T-002 重叠 52 秒` |
| `outputs/verifier/acceptance_report_r2.json` | `final_verdict = pass`，7/7 标准通过 |
| `outputs/verifier/work/r2_verify_run.txt` | 复验脚本实跑输出，A1–A7 全 pass，exit_code=0 |
| `tools/selfcheck.py` | 21 项全 PASS，退出码 0 |
| `logs/taskboard.jsonl` | 9 个任务 / 8 个 run / 4 个角色，全部有起止时间与日志路径 |

**关于结果内容**：合成数据里埋了 4 组行为模式（扫描、爆破、注入、上传回访）。分析员应该全部发现。如果漏了某一组，说明阈值或类型判定有问题——这正是可以拿来讨论的点。

---

## 6. 关键设计（详见 `docs/design.md`）

### 四个角色，权限互斥（三个生产者 + 一个独立验收者）

| 角色 | 能写 | 不能写 |
|---|---|---|
| `log-cluster` | `outputs/cluster/` | `outputs/attribute/`、`outputs/final/`、`inputs/`、`tools/` |
| `log-attribute` | `outputs/attribute/` | `outputs/cluster/`、`outputs/final/`、`inputs/`、`tools/` |
| `log-coordinator` | `outputs/coordinator/`、`outputs/final/`、`plans/` | 两个分析员的目录、`inputs/`、`tools/` |
| `log-verifier` | `outputs/verifier/` | **全部生产目录**（`cluster/`、`attribute/`、`final/`、`coordinator/`）、`inputs/`、`tools/` |

权限写在 `opencode.json` 与各自的 agent frontmatter 里。需要说清楚它的强度：这是 **`edit` 工具级的拒绝**——越界 `edit` 会在运行时报错，而不是静默越界；但它约束不了拥有 `shell` 的角色用脚本写文件。所以准确的措辞是"工具级隔离 + 可用 `selfcheck.py` 断言产物目录交叉为 0"，不是沙箱级的"锁死"。

**验收者为什么单独一个角色**：生产者给自己打分不算验收。`log-verifier` 没参与任何生产，只按 `inputs/meta/task.md` 的 7 条标准逐条判定，**只写 `outputs/verifier/`，对被验收文件是只读的**——发现问题只能记录，不能自己动手改，改与不改都要由协调员在 `outputs/coordinator/` 留痕。

### 记录层是核心

`tools/board.py` 管三件事，全部由 `runner.py` 在**进程启停时**写入，agent 不参与：

| 风险 | 规则 |
|---|---|
| 重复执行 | 同一 `task_id` 只允许一行 `running`，唯一部分索引拦截 |
| 覆盖写入 | 同路径产物若 SHA256 与已登记不同，直接拒绝 |
| 无条件重提 | `finished_at` 只能从 `NULL` 填一次 |
| 日志被删 | `logs/<run_id>/<task_id>.log` 永久保留 |

**这些是旧版的教训**：v6.0 的 `monitor.py` 在 `finally` 里 `os.unlink()` 把日志删了，导致「跑过但证明不了跑过」。本版一行不删。

**哈希台账的边界（如实说明）**：「同路径不同哈希直接拒绝」只在 **runner 运行时** 成立。两处人工修订绕过了它：① T-001R 的产物当时登记为 `anomalies-v2.json`，第二轮修订时被改名为 `anomalies.json`；② T-006 与提交前的修订直接改了 `report.md` / `revision-log` 等已登记文件。因此 `.board.db` 的 `artifacts` 表里有两条记录与磁盘现状不一致，这是设计边界而非数据错误。`python -X utf8 tools/artifact_status.py` 会把台账哈希与磁盘现哈希逐条对照并标出差异，评审可以直接看。

---

## 6.5 评审怎么快速验证（三条命令）

```powershell
# ① 只读校验：不改任何文件，检查输入可复现、证据可回查、并发有据、要求逐项达标
powershell -ExecutionPolicy Bypass -File tools\reproduce.ps1

# ② 单独跑自检：21 项对照考核要求，结果写进 outputs/coordinator/selfcheck.md
python -X utf8 tools\selfcheck.py

# ③ 单独跑证据回查：38 条证据逐条打开日志比对行号
python -X utf8 tools\verify_evidence.py
```

期望输出：

| 命令 | 期望 |
|---|---|
| `reproduce.ps1` | 结论「全部检查通过」；4 个分片重放哈希一致；38/38 证据通过；1 对并发重叠；任务板 9 行 / 8 run / 4 角色 |
| `selfcheck.py` | 21 项全 PASS，退出码 0 |
| `verify_evidence.py` | 证据回查 38/38 通过，退出码 0 |

如果只想看结论：`.board.db` 里跑 `python -X utf8 tools\board.py overlaps`，看重叠区间。

---

## 6.6 三轮修订一览（详见 `docs/acceptance.md` §2 与 §6）

| 轮次 | 发现的问题 | 性质 | 修法 |
|---|---|---|---|
| 第一轮 | A-004 被标为 `abnormal_ua`，但该 IP 的 UA 是完全正常的 Chrome UA | 分类体系缺项，模型只能兜底 | 补 `upload_followup` 类型 + 类型选择判定表 + 禁止兜底硬约束 → 重跑得 v2 |
| 第二轮 | 修订只改了产物，`consistency.md` / `report.md` 仍引用旧值；验证脚本只查 v1，**v2 的 17 条证据从未被回查** | 修订未定义传播范围；用新文件名表达版本导致下游静默失配 | v1 归档进 `archive/`，v2 恢复 canonical 名；重跑回查得到 38/38；新增 `selfcheck.py` 把「修订是否传播」变成自动断言 |
| 第三轮 | 独立验收员按 7 条标准复核，6 pass + 1 partial，给出 4 条 finding：报告第 1 节第 6 条与证据索引第 ⑥ 行引用错位的 `unverified` 下标；TOP N 表与第 5 节仍写 A-004=`abnormal_ua`/0.72；`consistency.md` 第 4 节与第 1 节自相矛盾 | 第二轮的「传播」只靠人工核对，缺一个不参与生产的角色来查 | 协调员按 finding 逐条改（`revision-log-r20261127e.md` 记录改前/改后/依据）→ 复验 7/7 pass、F-1～F-4 全部 closed；复验又抓出 1 处残留引用（N-1）并已清掉 |

第二轮的教训写成了一条规则：**修订不新建文件名，只覆盖现行路径；旧版本移入 `archive/` 并在文件名里带版本号。** 这样任何按路径引用的工具与文档都自动读到新值。

---

### 6.6.1 八轮运行与九个任务（全部可回查）

| run_id | 实际运行日期 | 任务 | 角色 | 起 → 止 | 状态 | 说明 |
|---|---|---|---|---|---|---|
| `r20261127a` | 11-27 | T-001 / T-002 | log-cluster / log-attribute | 20:59:52→21:00:44 / 20:59:52→21:01:58 | done/done | **并发，重叠 52 秒** |
| `r20261127a-coord` | 11-27 | T-003 | log-coordinator | 21:02:08→21:03:03 | done | 汇总（读两份产物） |
| `r20261127a-fix` | 11-27 | T-001R | log-cluster | 21:03:34→21:04:40 | done | 分类体系修订 |
| `r20261127c-anomaly` | 11-27 | T-004 | log-attribute | 21:04:46→21:05:26 | **timeout** | 故意 40 秒超时（可控异常），note=`exceeded 40s` |
| `r20261127c-retry` | 11-27 | T-004R | log-attribute | 21:05:32→21:06:40 | done | 换 task_id 重试成功 |
| `r20261127d-verify` | **11-30** | T-005 | log-verifier | 09:34:28→09:35:17 | done | 初验：6 pass + 1 partial |
| `r20261127e-revise` | **11-30** | T-006 | log-coordinator | 09:36:12→09:36:54 | done | 按 finding 修订 |
| `r20261127f-verify2` | **11-30** | T-007 | log-verifier | 09:37:18→09:38:14 | done | 复验：7/7 pass |

> - 精确到秒的起止与日志路径以 `logs/taskboard.jsonl` 为准（由 `tools/export_taskboard.py` 从 `.board.db` 导出），上表是它的摘要；`python tools/board.py overlaps r20261127a` 可复算重叠。
> - 后三个 run 的 `run_id` 沿用了 `r20261127*` 前缀以保持序列连续，但**实际运行于 2026-11-30**，以任务板时间为准。
> - 52 秒是任务板秒级精度的结果。按两份原始日志内的事件时间戳（毫秒）复算，两进程首事件相差 38 ms，T-002 在 T-001 运行窗口内发出了 96 个事件，交错可在日志中逐行核对。

### 6.6.2 复验轮（T-007）的执行方式——如实说明

T-007 的 OpenCode 会话**没有暴露 shell/exec 工具**（日志中可见 `Unknown tool 'shell'`），因此验收员写的 `outputs/verifier/work/r2_verify.py` **当时并未被执行**；`acceptance_report_r2.json` 的 7 条 verdict 是验收员逐文件读取、按同一逻辑人工核算得出的。这一点写在该报告的 `meta.execution_note` / `meta.execution_caveat` 里，没有包装成"脚本重新执行"。

提交前（2026-11-30 09:54）由作者在 OpenCode 之外实跑了该脚本，输出保存在 `outputs/verifier/work/r2_verify_run.txt`：**A1–A7 全部 pass，exit_code=0**，与人工核算逐条一致。这次实跑是对 T-007 结论的事后补充验证，不改变 T-007 的运行记录。复现命令：`python -X utf8 outputs/verifier/work/r2_verify.py`。

---

## 7. 可控异常与重试

包内包含一次真实超时的完整现场：

- `plans/plan-r20261127c-anomaly.json` —— 故意把 `timeout` 设成 40 秒
- 实际结果：`status=timeout`，`note="exceeded 40s"`，产物缺失，日志保留
- `plans/plan-r20261127c-retry.json` —— 换 `task_id` 重试，600 秒内成功

过程与数据见 `docs/acceptance.md` 第 4 节。

---

## 8. 局限

1. **数据是合成的**：噪声水平、字段缺失、时区混乱这些真实日志的毛病这里没有，阈值需在真实场景重新标定。
2. **单日单站点**：只能做站内相对异常判定，没有跨日基线。
3. **两个分析员的边界是设计的**：cluster 不做时间线、attribute 不做统计，跨维度判断只能靠协调员拼；协调员若拼错，两份各自正确的产物会得出错误结论。
4. **类型枚举仍在演化**：本轮补了 `upload_followup`，下次遇到慢速扫描、分布式低频撞库可能还要补。
5. **协调员不重分析**：这是刻意约束（防既当裁判又当运动员），代价是它发现不了「两边一起错」。
6. **11-27 的 5 个 run 缺少结构化版本记录**：当时的 runner 还没把 `opencode_version` / `model` 写进 `_summary.json`，也没在日志尾部追加 `# finished_at`。模型可由 `.board.db` 的 `model` 字段佐证；版本只能靠二进制文件时间 + 当前 `--version` 间接证明（见 §2 与 `logs/opencode-version-note.md`）。后三个 run 已补齐，但没有回头改写旧记录。
7. **复验轮（T-007）的脚本是事后跑的**：该会话无 shell 工具，7 条 verdict 为人工逐文件核算；脚本实跑是提交前由作者在 OpenCode 之外完成的（见 §6.6.2）。初验轮（T-005）的 v1–v7 脚本则在会话内真实执行过。
8. **日志文件的 mtime 不能再作为运行结束时间的旁证**：脱敏（替换路径中的用户名）改写过全部日志文件，mtime 变为脱敏时间。可用的旁证是：文件**创建时间**（9/9 与 `started_at` 相差 <1 秒）、`_summary.json` 的 mtime（8/8 与 run 结束时间一致）、以及日志内事件的毫秒时间戳。
9. **权限是工具级的**：`edit` 的 deny 约束不了 `shell`，独立性靠产物目录交叉检查（`selfcheck.py`）与人工审阅保证，不是沙箱。
10. **哈希台账不覆盖人工修订**：见 §6「哈希台账的边界」。

---

## 9. 数据声明

`inputs/logs/` 下全部为**合成数据**，用于教学与考核演示：

- IP 取自 RFC 5737 文档保留段（`192.0.2.0/24`、`198.51.100.0/24`、`203.0.113.0/24`）与 RFC 1918 私网段
- 路径、User-Agent、Referer 均为虚构
- 任何与真实系统、真实攻击者的重合都是巧合
- 生成器 `tools/make_logs.py` 可审计，固定种子可复现
---

## 9.5 脱敏处理说明

提交前对工程做了三类清理，均不改变任何证据行号与数据内容：

| 项 | 处理 | 影响 |
|---|---|---|
| API Key | `opencode.json` 的 `apiKey` 改为占位符 `sk-REDACTED` | 评审需自行填入才能跑 Replay；只读校验不受影响 |
| 本机用户名/绝对路径 | 9 份原始执行日志**正文**中的 `C:\Users\<用户名>`（共 1,339 处，含工具输出里的路径）统一替换为 `C:\Users\<USER>`；`tools/runner.py` 改为按 `%LOCALAPPDATA%` 推导路径，不再写死；复验脚本的实跑输出同样处理 | 证据行号、行数、`raw` 原文不受影响，`verify_evidence.py` 复跑仍 38/38。替换只动用户名片段，不改分隔符，日志内 JSON 行仍可解析 |
| 个人标识 | 全工程扫描邮箱 / 手机号 / 学号 / 真实密钥 | 0 命中（`tools/package.py` 打包时会再扫一次，命中即停止打包） |

日志里的数据行（`evidence.raw` 指向的那些行）**一字未改**，只替换了路径中的用户名片段。脱敏后复扫 `logs/` 下 `Users\<用户名>` 残留为 **0**。

**副作用（如实说明）**：脱敏改写了日志文件，所以日志的 mtime 不再等于运行结束时间。需要交叉验证时间时请用文件创建时间、`_summary.json` 的 mtime 和日志内事件时间戳（见 §8 第 8 条）。

---

## 10. 与本人工作的关联

### 10.1 岗位场景对应

考核要求选题与本人的教学、科研、行政或运维工作相关。本项目落在**运维**这一栏，同时可以直接转成**教学**样例：

| 四类工作 | 本项目对应点 |
|---|---|
| 运维 | 河南工业贸易职业学院校内 Web 服务（教学平台 / 实验室门户 / 课程站点）的访问日志。值班时要回答「今天有没有人搞事、搞到哪一步」，这正是本项目的输入形态；换成真实站点日志只改 `inputs/logs/` 与 `inputs/meta/schema.md` |
| 教学 | 可作为我校「日志分析与多智能体协作」的课堂演示：四个角色的职责边界、两个分析员互相看不见造成的分歧、协调员如何判定不一致、验收员为什么要独立于生产者，都是现成的教学素材 |
| 科研 | 并发调度的记录层（`run_id`/`task_id`/起止时间/日志路径）本身可复用为「多智能体任务时序可核查性」的实验装置 |
| 行政 | 若换成 OA / 教务系统的导出日志，只改 `inputs/logs/` 与 `inputs/meta/schema.md`，角色与调度不变 |

### 10.2 为什么是这种日志

安全运营每天要回答一个重复的问题：**「今天有没有人搞事？搞到哪一步了？」**

这件事天然可分两路：横向看谁的量不对、谁的错误率高、谁的 UA 可疑；纵向看谁先干了什么、后干了什么。两路读同一份日志但视角独立，互不依赖，最后拼起来才是完整判断。这正是本项目要演示的协作形态。

本项目把"一个人翻日志"拆成四个角色，是为了让这件事可复现、可留痕：聚类给出"哪些 IP 值得看"，归因给出"这些 IP 是什么路数"，协调员给出"两份结论对不对得上"，验收员给出"这些结论够不够过标准"。换成真实站点的日志，只需替换 `inputs/logs/` 下的文件，角色定义、调度器、记录层都不必改。

### 10.3 与课堂 CTF 案例的改造关系

考核任务书明确「可以复用课堂调度思路，但需说明改造之处」。本项目复用的是**并发调度与共享状态**这一层（线程池、子进程启动、超时、防重复防覆盖），改造之处有三点：

1. **换掉了验收对象**——CTF 的验收是"flag 对不对"，一次性判定；这里的验收是"证据能不能回查"，需要逐条比对日志行号与原文。
2. **补齐了记录层**——旧版只有 `status` 和 `pid`，证明不了时序；本版每次执行都落 `started_at`/`finished_at`/`input_path`/`output_path`/`log_path`，并有 `selfcheck.py` 自动断言。
3. **新增了独立性要求**——旧版多个 worker 可以互相看产物，这里两个分析员**故意互相看不到**（`deny` 交叉），让协调员的一致性检查有意义。

题目编号、题目内容、平台接口与 flag 判定逻辑**一律未带入本工程**。
