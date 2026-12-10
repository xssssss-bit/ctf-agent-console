# 设计说明

## 1. 场景

**脱敏 Web 访问日志异常分析与事件归因。**

安全运营日常最重复的一件事：拿到一天的访问日志，判断「今天有没有人搞事、搞到哪一步」。这件事天然可以拆给两个人并行做——一个人做**横向统计**（谁的量不对、谁的错误率高），一个人做**纵向时间线**（谁先干了什么、后干了什么）。两个人看同一份数据但视角不同，互不依赖，最后拼起来才是完整判断。

选这个场景的三个理由：

1. **输入完全可控**：日志是自建的合成数据，不依赖任何外部系统，评审可以原地复现。
2. **并发是天然的**：两个视角独立成立，不是为了凑并发而硬拆。
3. **产物可验证**：每条结论都要指回日志行号，对不对一眼能查。

## 2. 角色

| 角色 | 类型 | 职责 | 输入 | 输出 | 工具权限 | 验收标准 |
|---|---|---|---|---|---|---|
| `log-coordinator` | primary | 检查输入完整性 → 写 plan → 调 runner 并发派单 → 比对两份产物 → 汇总最终报告 | `inputs/meta/*`、两个分析员的产物、`board.db` | `outputs/coordinator/*.md`、`outputs/final/report.md`、`plans/*.json` | 读全部；写 `outputs/coordinator/`、`outputs/final/`、`plans/`；**不可写** `outputs/cluster/`、`outputs/attribute/`、`inputs/`；shell 允许 `tools/runner.py` 与 `tools/board.py` | 产物齐全 + 六节报告 + 每条结论有证据路径 |
| `log-cluster` | subagent | 按 IP / UA / 状态码 / 路径 / 时间窗做统计聚类，产出排序异常清单 | `inputs/logs/*.log`、`inputs/meta/schema.md` | `outputs/cluster/anomalies.json`、`selfcheck.md`、`work/*.py` | 读全部；写 `outputs/cluster/`；**不可写** `outputs/attribute/`、`outputs/final/`、`inputs/`、`tools/`；**不可再派 subagent** | anomalies 非空 + 每条 ≥1 条真实行号证据 + 阈值显式 |
| `log-attribute` | subagent | 按会话切分与阶段识别，把异常串成攻击链 | `inputs/logs/*.log`、`inputs/meta/schema.md` | `outputs/attribute/attribution.json`、`selfcheck.md`、`work/*.py` | 同上，写 `outputs/attribute/`；**不可写** `outputs/cluster/`；**不可再派 subagent** | chains 至少 1 条含 ≥2 阶段 + impact 不越界 + 证据可回查 |
| `log-verifier` | subagent | **独立验收**：不参与生产，按 `inputs/meta/task.md` 7 条标准逐条核验两份分析产物与汇总，出机器可读验收报告 + 修订清单 | `inputs/meta/task.md`、两份产物、`outputs/final/report.md`、`logs/taskboard.jsonl` | `outputs/verifier/acceptance_report*.json`、`work/*.py` | 读全部；**只写** `outputs/verifier/`；**不可写** `outputs/cluster/`、`outputs/attribute/`、`outputs/final/`、`outputs/coordinator/`、`inputs/`、`tools/`；**不可再派 subagent**；核验必须自己抽证据、自己算重叠，不采信产物自述 | 7 条逐条有 verdict + method + observed；有 fail 即整体 fail |

**为什么两个分析员互相看不到对方的产物**：如果 cluster 先跑完，attribute 读到「203.0.113.45 是扫描器」，它就会带着这个锚点去看日志，那些「差一点就能自己发现」的线索会被跳过。独立性是一致性检查有意义的前提——两个独立视角得出同一结论，才叫相互印证。

## 3. 任务拆解与依赖

```
                    ┌─────────────────────────────┐
                    │  inputs/ 日志 + 任务书        │
                    └──────────────┬──────────────┘
                                   │
                    ┌──────────────▼──────────────┐
                    │  T-000 输入完整性检查         │  ← coordinator，串行，前置门禁
                    │  （失败则中止，不派单）        │
                    └──────────────┬──────────────┘
                                   │ 通过
              ┌────────────────────┴────────────────────┐
              │          同一 plan.json 并发派单          │
   ┌──────────▼──────────┐              ┌──────────────▼──────────┐
   │  T-001 log-cluster  │              │  T-002 log-attribute    │
   │  横向统计聚类         │  ◄─ 并行 ─►  │  纵向时间线归因           │
   │  → anomalies.json    │              │  → attribution.json     │
   └──────────┬──────────┘              └──────────────┬──────────┘
              └────────────────────┬────────────────────┘
                                   │ 两者都完成
                    ┌──────────────▼──────────────┐
                    │  T-003 一致性校验 + 汇总       │  ← coordinator，串行，汇聚点
                    │  → consistency.md            │
                    │  → report.md                 │
                    └─────────────────────────────┘
```

**串行点**：T-000（输入检查，不过就不跑）→ 派单 → T-003（必须等两份产物都落地）。
**并行点**：T-001 与 T-002 之间**没有任何数据依赖**——这是设计出来的，不是碰巧。

## 4. 并发边界

| 可并发 | 依据 |
|---|---|
| T-001 与 T-002 | 读同一份只读输入，写各自独占目录，无共享可变状态 |
| 多个 run 之间 | 每个 run 有独立 `run_id`，`logs/<run_id>/` 隔离 |

| 必须串行 | 依据 |
|---|---|
| T-000 之后才能派单 | 输入不完整时分析没有意义，先检查再干活 |
| T-003 必须在两份产物之后 | 汇总要读它们，读不到就是空转 |
| 同一 task_id 不可并发 | 唯一索引 `idx_one_running` 保证，第二个会直接报错 |
| T-005 必须在两份产物 + 汇总之后 | 验收要读被验收对象，顺序反了就是空验 |
| T-006 必须在 T-005 之后 | 修订依据是 finding，没有 finding 就没有修订目标 |
| T-007 必须在 T-006 之后 | 复验要看到改后的文件，否则验的是旧状态 |
| 共享资源锁 | 三个任务各自是独立 `opencode run` 进程，但共用本机 `%LOCALAPPDATA%` 下的 opencode 数据目录。本工程在 Windows 上三进程并发实测**未出现** `SQLiteError: database is locked`（`logs/` 全量 grep 0 命中）；若在 Linux 或多用户环境复现，应为每个子任务设独立 `XDG_DATA_HOME`，否则启动瞬间会抢 SQLite 写锁 |

## 5. 共享状态与写入规则

共享状态只有一处：`.board.db`（SQLite，WAL 模式）。三张表：`runs` / `artifacts`。

| 风险 | 规则 | 实现位置 |
|---|---|---|
| **防重复** | 同一 `task_id` 只允许一行 `status='running'`，唯一部分索引拦截，第二个并发实例直接 `claim_denied` | `board.py` `CREATE UNIQUE INDEX idx_one_running` |
| **防覆盖** | 同一 `task_id` + 同一 `path` 的产物，若 SHA256 与已登记不同则**拒绝**并返回 `overwrite_denied`；不同任务写同一路径一律拒。**边界：只在 runner 运行时生效，人工改名/直接编辑不经过它**（本工程有两处此类差异，`tools/artifact_status.py` 可逐条对照） | `board.py` `record_artifact()` |
| **防无条件重提** | `finished_at` 只允许从 `NULL` 填一次，`WHERE finished_at IS NULL` 兜住；已完成任务重复 `finish()` 返回 `already_finished`，不改写原结果 | `board.py` `finish()` |
| **时间戳造假** | 起止时间由 runner 在进程启动/退出时写，agent 不参与 | `runner.py` `board.claim()` / `board.finish()` |
| **日志被删** | 输出重定向到 `logs/<run_id>/<task_id>.log`，跑完不删 | `runner.py` `run_one()` |

**旧版的教训**：v6.0 的 `monitor.py` 在 `finally` 里 `os.unlink(out_f.name)` 把日志删了，导致「跑过但证明不了跑过」。本版日志永久保留，`_summary.json` 另存一份结构化汇总。

## 6. 完成条件与失败出口

**完成**（全部满足）：
- `board.py dump <run_id>` 至少 2 条 `status=done`
- `board.py overlaps <run_id>` 至少 1 对真实重叠
- 两个 JSON 产物可被 `json.load` 解析
- `verify_evidence.py` 全部 evidence 回查通过
- `report.md` 六节俱全

**失败出口**（不允许硬撑）：

| 情况 | 处理 |
|---|---|
| 输入不完整 | 不派单，写 `preflight.md` 说明缺什么，报告写明「因输入不完整中止」 |
| 子任务超时 | `status=timeout`，写进 timeline，可换 `task_id` 重跑一次（有限重试） |
| 产物缺失 | `record_artifact` 返回 `output_missing`，不算完成 |
| 产物不合 JSON | 验收不通过，打回重跑 |
| 证据对不上行号 | `verify_evidence.py` 报错，打回重跑 |
| 一轮 2 次以上 traceback | 停下修环境，把报错原文写进 `errors.md`，不盲目重试 |

**人工出口**：协调员在任何一项验收不通过时，停在报告第 ⑥ 节写明缺什么，不自己补数据。

## 7. 为什么这么设计记录层

考核要求「任取两个子任务，需满足 `max(开始A, 开始B) < min(结束A, 结束B)`，且能由日志佐证」。

这要求三件事同时成立：**时间是真实时钟**、**时间能被独立查证**、**日志能证明该任务在那段时间里真的在跑**。

所以：
- 时间在 `board.claim()` / `board.finish()` 里由 runner 写，不在 prompt 里让 agent 自报（agent 会说谎，进程不会）
- 重叠用 SQL 算，不手写（`compute_overlaps()` 里就是那一行 `if start < end`）
- 每个任务有独立日志文件，首行写着 `task_id / role / run_id / started_at / cmd`，跑的内容全在里面

`python tools/board.py overlaps r20261127a` 一条命令出结论，评审自己跑一遍就能验。


---

## 验收-修订-复验：为什么要有第四个角色

前三轮修订（见 `docs/acceptance.md`）暴露的问题是同一个：**生产者检查不出自己没传播的修订**。
A-004 的分类改了三处，报告里还有第三处写着旧值——写脚本查也一样，因为查询规则是人写的，人没想到的地方脚本也不会去查。

所以加 `log-verifier`，它的价值不在"多一个 Agent"，在**三个刻意的不对称**：

| 不对称 | 具体做法 | 拦住了什么 |
|---|---|---|
| 立场不对称 | 不参与生产，只按 `inputs/meta/task.md` 的 7 条判定；发现问题**只能记录**，不许动手改 | 生产者"顺手把证据修好"导致证据失真 |
| 权限不对称 | 对 `outputs/cluster/`、`attribute/`、`final/`、`coordinator/` **只读**，唯一可写目录是 `outputs/verifier/` | 验收者与被验收者同体，改完再验等于自己批自己 |
| 方法不对称 | 证据抽样**自己随机抽 5 条**，重叠**自己从 `logs/taskboard.jsonl` 重算**，禁用词自己 grep，不采信产物里的 `selfcheck.md` 与 `generated_at` | 抄产物自述、把模型自填时间当证据 |

闭环三段（真实运行，非剧本）：

1. `r20261127d-verify` / T-005 → `acceptance_report.json`：7 条中 6 pass + 1 partial，4 条 finding（F-1～F-4），无 blocker，抽样 5 条证据全部逐字命中。
2. `r20261127e-revise` / T-006 → 按 F-1～F-4 逐条改 `report.md` 与 `consistency.md`，`revision-log-r20261127e.md` 记改前/改后/依据；
   期间它自己发现 `unverified` 与 `unresolved` 的下标口径不一致，**拒绝为一个不存在的 attribute 条目编造下标**，改为如实写"attribute 侧无对应条目"。
3. `r20261127f-verify2` / T-007 → `acceptance_report_r2.json`：**7/7 pass**，F-1～F-4 全部 closed，另抓出 1 处残留引用（`anomalies-v2.json` 不存在）与 1 条可改进项（修订日志未附文件哈希）。

> **关于第 3 段的执行方式（如实说明）**：T-007 的会话没有暴露 shell 工具，验收员写的 `outputs/verifier/work/r2_verify.py` 当时**未在该会话内执行**，7 条 verdict 是逐文件读取后人工核算的——这与 `log-verifier.md`「必须写脚本核验」的要求有差距，是该角色定义依赖环境工具暴露的局限。提交前由作者在 OpenCode 之外实跑了该脚本（`r2_verify_run.txt`）：A1–A7 全部 pass，与人工核算一致。第 1 段（T-005）的 v1–v7 脚本则在会话内真实执行过，工具调用可见于 `logs/r20261127d-verify/T-005.log`。

**完成条件**里因此多了一条硬性项：`outputs/verifier/acceptance_report_r2.json` 的 `final_verdict` 必须是 `pass`，
并且 `findings_recheck` 里每条 finding 的状态必须是 `closed`——`selfcheck.py` 会断言这两件事，不是靠人记。
