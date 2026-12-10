# 项目规则（所有 Agent 必读）

## 这个项目是什么

Web 访问日志异常分析与归因。四个 Agent 分工：

- `log-coordinator`（主控）：检查输入 → 写 plan → 调 runner 并发派单 → 校验两份产物 → 写最终报告
- `log-cluster`（分析员）：统计聚类，产出异常清单
- `log-attribute`（分析员）：串攻击链，产出归因结果
- `log-verifier`（独立验收员）：不参与生产，按 `inputs/meta/task.md` 的 7 条标准逐条核验产物，出验收报告与修订清单

业务目标与验收标准见 `inputs/meta/task.md`，字段格式见 `inputs/meta/schema.md`。

## 目录约定

```
inputs/              只读。logs/ 日志分片，meta/ 任务与字段说明
outputs/cluster/     log-cluster 独占
outputs/attribute/   log-attribute 独占
outputs/coordinator/ log-coordinator 独占
outputs/final/       log-coordinator 独占
outputs/verifier/    log-verifier 独占（唯一可写目录）
plans/               协调员写 plan.json
logs/<run_id>/       runner 写的原始执行日志，永久保留
tools/               调度与记录代码，只读
docs/                设计说明、验收记录
```

**越界写别的角色的目录是不允许的**。这是 `edit` 工具级的拒绝：越界 `edit` 会报错，报错就停下改路径，不要绕。它不是沙箱——有 `shell` 的角色技术上能用脚本写到别处，所以纪律本身也必须遵守，`tools/selfcheck.py` 会断言产物目录交叉为 0。

## 五条纪律

### 1. 产物路径一律绝对或仓库相对，不用裸文件名

```bash
# 对
python -X utf8 tools/runner.py --plan plans/plan-r20261127a.json
# 错（cwd 一变就找不到）
python runner.py
```

### 2. Python 一律 `-X utf8`，路径用 raw string

Windows 中文环境下不这么写必然触发 `UnicodeEncodeError: 'gbk' codec`。日志里有中文注释、文件路径有中文目录，这不是可选项。

```bash
python -X utf8 script.py          # 必须带 -X utf8
```

```python
path = r'<项目根>\inputs\logs'   # 用 r'' 或双反斜杠
```

### 3. 一轮里出现 2 次以上 traceback，先停下修环境

不要「再试一次」。同样的错误重试 5 次和 1 次结果一样。停下来：
1. 把报错原文贴进当前产物目录的 `errors.md`
2. 判断是环境问题（缺库/编码/路径）还是逻辑问题
3. 环境问题就去修（写清楚修法），逻辑问题就改代码
4. 修完重跑，`task_id` 换新号

### 4. 证据必须能回查

任何写进 JSON 的 `evidence`，都要能被下面这段验证：

```bash
python -X utf8 -c "import json;d=json.load(open(r'outputs/cluster/anomalies.json',encoding='utf-8'));print(d['anomalies'][0]['evidence'][0])"
```

拿 `file` + `line` 打开日志，`raw` 必须真的在那行。**编造行号比不写证据更糟**。

### 5. 「跑完了」不等于「跑对了」

产物必须能被 `json.load` 解析，必须满足 `inputs/meta/task.md` 的验收标准。没达标的写进 `unverified` 并说明缺什么，不要用「可能」「疑似」蒙混过关。

## 时间与并发

- 所有时间戳用 `+08:00` 时区，ISO8601，精确到秒
- 并发证据由 `tools/board.py` 从数据库算，**不要手写**
- 查重叠：`python -X utf8 tools/board.py overlaps <run_id>`

## 数据声明

`inputs/logs/` 全部是合成数据（文件头有 `SYNTHETIC`）。产物里不要写成「真实生产事件」，不要说「某公司被入侵」。这是教学演示。
