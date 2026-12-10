# 一键复现与自检

本脚本提供两种模式，评审可按需选择。

```powershell
# 模式 A（默认）：只读校验，不改任何文件
powershell -ExecutionPolicy Bypass -File tools\reproduce.ps1

# 模式 B：完整重跑一遍分析（写入新的 run_id，历史记录保留）
powershell -ExecutionPolicy Bypass -File tools\reproduce.ps1 -Replay
```

---

## 模式 A 做什么

| 步骤 | 命令 | 期望 |
|---|---|---|
| 1 | 检查 Python 与 opencode 可执行文件 | 打印版本 |
| 2 | 校验输入日志完整性（4 分片、行数、SYNTHETIC 标记） | 12,810 数据行 |
| 3 | 重放 `make_logs.py` 到临时目录，与 `inputs/logs` 比对哈希 | 完全一致（固定 seed） |
| 4 | 逐条回查所有证据行号 | 38/38 通过 |
| 5 | 打印 `.board.db` 里的任务时序与并发重叠 | 1 对重叠 |
| 6 | 运行 `tools/selfcheck.py` 对照考核要求逐项断言 | 全部 PASS |

模式 A **不改任何分析产物**。它只会重新生成两个派生文件：`logs/taskboard.jsonl` / `.csv`（从 `.board.db` 导出）和 `outputs/coordinator/selfcheck.md`（自检报告）。可以放心重复执行。

顺带可以看一眼产物哈希台账与磁盘现状的差异（只展示，不修改）：

```powershell
python -X utf8 tools\artifact_status.py
```

## 模式 A 额外的两步（验收闭环）

```powershell
python -X utf8 tools\export_taskboard.py      # 导出 logs/taskboard.jsonl + .csv（作业要求的扁平字段）
python -X utf8 tools\selfcheck.py              # 21 项自检，其中 4 项专查验收闭环
```

`selfcheck.py` 里与验收闭环相关的断言（缺一样就 FAIL，不靠人记）：

1. `outputs/verifier/acceptance_report.json` 与 `..._r2.json` 同时存在；
2. 初验至少挑出 1 条 finding、且自己抽的证据 ≥5 条（抄产物自述不算）；
3. 复验 `final_verdict == pass`，且 `findings_recheck` 每条状态为 `closed`；
4. 复验 7 条标准逐条 `pass`。

## 模式 B 做什么

在模式 A 之上，额外用新的 `run_id` 真实调用一次 OpenCode：

```powershell
python -X utf8 tools\runner.py --plan plans\plan-r20261127a.json --model deepseek/deepseek-chat
```

会把一轮新的 `started_at` / `finished_at` / 日志写进 `.board.db`，**已有记录不删除**。因此 `board.py dump` 会同时看到首轮与复现轮，两者都是真实调用记录。

模式 B 需要 `opencode.json` 里填入可用的 API Key，否则 agent 会因 `No API-key provided` 直接失败（这一点本身也是一次真实的失败出口演示）。

---

## 为什么输入可以重放出一模一样的日志

`tools/make_logs.py` 在开头固定了随机种子：

```python
random.seed(20261120)
```

所有"正常流量"的 IP、UA、路径、时间抖动都由这个种子驱动；四个攻击者的行为是**写死的确定性序列**。所以重放得到的四个分片与提交版逐字节一致，脚本会用 SHA256 断言这一点。

这意味着：**评审手里的证据行号，在任何一台机器上重放后仍然指向同一行。**