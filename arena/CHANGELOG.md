## 2026-11-10

### 1. 并发上限 5 → 9

- `tools/monitor.py` 的 `--max-parallel` 默认 5 → 9
- `start-monitor.ps1` / `run-monitor.ps1` 的 $MaxParallel 默认 5 → 9
- 理由：本机 12C24T、关掉 llama-server 后 free 7.19 GB，9 路并发峰值约 3.2 GB，留有余量
- 题库待派 9 道，9 并发可一轮全铺开

### 2. 修三个僵尸 running 与死条目残留

- `monitor.py` 的 `reap()` 异常分支不再只打日志，把对应条目从 running 落回 failed
- `main()` 启动时回收上次进程留下的孤儿 running
- `scan()` 清理已不在题库的条目（删题/停题后不再永久残留）
- `--max-wrong` 0 → 2、`--max-attempts` 2 → 3、`--timeout` 1800 → 2700
# 变更记录

## 2026-11-08

### 1. 修复监控状态竞态（进度被回写）

- 现象：子线程在跑，`.cf_monitor_state.json` 却被回写成 `todo attempts=0`；已解任务可能被重复派发、重试次数被吞。
- 原因：主循环每轮 `st = load_state()` 重新绑定字典，子线程仍持有旧字典；线程结束时 `save_state()` 用旧字典覆盖了其他任务的进度。
- 修复：整个进程只持有一个 `st` 对象，主循环不再重新加载；`save_state()` 序列化遇到并发修改时重试。
- 影响：已解任务原本就依赖服务端 `isCorrect` 校正，不受影响；未解任务的重试计数不再丢失。

### 2. 并发上限 3 → 5

- `tools/monitor.py`：`--max-parallel` 默认 5
- `start-monitor.ps1`：`-MaxParallel` 默认 5
- `run-monitor.ps1`：`-MaxParallel` 默认 5
- `--max-attempts` 仍为 2

### 3. 解题 agent 提示词优化

- 判错反馈现在带上**上次提交的 flag**，便于逐字符比对。
- 新增「先核对、再换思路」的排查顺序：
  1. 逐字符比对上次 flag（多/少字符、大小写、0/O、1/l、3/e、下划线位置）
  2. 核对 `flag{...}` 包裹格式，无空格/换行/引号
  3. 容器题确认 flag 来源：页面展示值 ≠ 真实值，真实 flag 通常在容器内 `/flag.txt`
  4. 以上排除后才换攻击思路
- 新增约束：先核对已解出的字节序列/中间结果，再扩展；无证据不要枚举大量编码或爆破。
- 保留约束：禁止读取 `docs/`、`challenges/` 下的旧 `flag.txt`、`writeup.md`、`RUN-LOG`、备份文件。

## 2026-11-09

### 1. P0 `discover` 卡死换平台流程（修）

- 问题：`cmd_discover` 首行 `need_token()`，而换平台时 token 缓存因 base 不匹配被 `load_token()` 拒 → 直接 `SystemExit("未登录")`。commander §8.2 让第一步就跑 discover，自相矛盾，迁移流程死在起点。
- 修复：discover 改为**匿名探测**，不再要求 token；新增 `--base` 临时覆盖（不改任何文件）；探 4 条端点，逐条打印 HTTP 码 + 前 200 字 + 「怎么读」提示。
- 验证：`python tools\cf.py discover --base http://127.0.0.1:9/prod-api` → 正常输出「token = 无 token，匿名探测」，不再 SystemExit。

### 2. P0 提交逻辑两份副本（合并）

- 问题：`cf.py` 与 `monitor.py` 各手写一份提交请求体，换平台必须同步改两处，漏改就「手动能交、自动交不了」。
- 修复：抽出 `cf.submit_flag(events_id, relevancy, flag, tok) -> (ok, msg)`，`cmd_submit` 与 `monitor.submit()` 都调它。`monitor.submit()` 现在只有三行。

### 3. P0 Windows 上 token 权限（修）

- 问题：`os.chmod(0o600)` 在 Windows 无效且被 `try` 吞掉，`.cf_token.json` 对同机任意进程可读。
- 修复：新增 `_harden_token_file()`，Windows 走 `icacls /inheritance:r /grant:r <user>:F`，其它平台走 chmod。

### 4. P1 权限配置（收紧）

- `edit` 对 `.opencode/**` → **deny**（防止 agent 改自己的提示词做持久化）
- `edit` 对 `AGENTS.md` / `tools/**` → **ask**
- `read` 对 `.cf_token.json` / `.cf_config.json` → **deny**
- `shell` 新增 ask：`*iex *`、`*Invoke-Expression*`、`*Remove-Item*Recurse*`、`*git push*`
- **顺序修正**：具体规则排在 `*` 兜底之前。原来 `shell "*" allow` 在前，后面的 `rm *` ask 形同虚设。

### 5. 新增技能 `no-gradient`

判据：如果「试一下」不能让你知道下一步该往哪调，这题就是无梯度的。

六节：梯度定义 / 10 行分诊表 / 四个动作（结构图、边界清单、可疑点、验证方式）/ 5 条反模式 / 时间盒 / 一句话。

### 6. 新增技能 `handoff`

规定「解不出时交什么」。五字段：走到哪 / 被证伪 / 下一步 / 卡在哪 / 产物。每字段给合格与不合格对照，全部用真实案例（`0x46900` 静态片段不是全表、立即数是 u32 不是 u8、`tag==9` vs `len_field==0xffffffff`）。

### 7. 子 agent 提示词重写（`monitor.build_prompt`）

四段：第 0 步分诊 → 第 1 步无梯度先写 `plan.md` → 第 2 步时间盒 20 分钟 → 第 3 步交接契约。硬规则第 6 条新增「不要为了产出编造 flag」。

### 8. 判错保护 `--max-wrong`

同一题被判错达阈值 → 状态转 `wrong-answer`，不再自动重试。默认 `0`（判错一次就停）。提交次数是稀缺资源。

### 9. 文档与安装

- README 删掉三处虚构引用（`visual/`、`docs/RUN-LOG.md`、`docs/LESSONS.md`），补编码坑、两种合格产出、状态取值表
- `install.ps1`：`$dirs` 去掉不存在的 `visual`，`$files` 补上三个 `.ps1`（原来装到别的项目后 `start-monitor.ps1` 根本不存在）
- `ctf-commander.md` §8.3 迁移表改为「搜函数名定位」而非数行号（改一轮之后行号全漂）
- `start-monitor.ps1` 新增 `-MaxWrong`

### 10. 其它

- `_seq()` / `_name()` 兜住 `sequence` 为 `None`、`containerName` 缺失
- `cmd_login` 对非 JSON 响应（网关 HTML 错误页）给出可读报错，不再 AttributeError
