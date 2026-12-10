# 编排流程

## 角色

| 角色 | 职责 | 不做什么 |
|---|---|---|
| `ctf-commander`（主） | 拉题、分类、派发、验证、提交、汇报、可视化 | 不长时间死磕单题 |
| `ctf-misc` / `ctf-crypto` / `ctf-reverse` / `ctf-web` / `ctf-pwn` | 只解自己类别的题，返回 `FLAG:` | 不提交、不碰其他题、不碰平台 |
| `cf.py` | 平台唯一入口 | — |
| `visualize.py` | 截图/HTML/GIF | — |

## 阶段 1：侦察

```bash
python tools/cf.py login --user <账号>
python tools/cf.py competitions
python tools/cf.py events            # 记录 eventsId
python tools/cf.py tasks             # 题单（classifyName 即类别）
python tools/cf.py status            # 已解/TODO
python tools/cf.py pull              # 下载全部附件并建目录
python tools/cf.py pods --name "<容器题名>"   # 容器题靶机地址
```

输出一份分类清单：每个未解题的 `seq / classifyName / relevancyId / 目录 / 靶机`。

## 阶段 2：并行派发

对每个未解类别，调用 `subagent`：

- agent = `ctf-<category>`
- `background = true`
- prompt 必须包含：
  1. 题目目录绝对路径、附件/`work/` 位置
  2. `relevancyId`、`containerId`、题面原文
  3. 容器题的 `destPort`
  4. 已尝试/已排除的方向
  5. 输出格式：`FLAG: flag{...}` + 复现步骤
  6. 约束：不提交、只打本靶机、不用平台漏洞

## 阶段 3：验证

主 agent 收到 flag 后：

1. 正则 `flag\{[^}]{1,128}\}`。
2. 来源可复现（脚本/请求/偏移）。
3. 容器题必须来自本账号 `destPort`。
4. **来源不合规 → 不提交**（平台漏洞、展示 flag、他人数据）。

## 阶段 4：提交

```bash
python tools/cf.py submit <relevancyId> 'flag{...}'
```

| 返回 | 含义 | 动作 |
|---|---|---|
| `data: true` | 成功 | 记录 `flag.txt`，标记已解 |
| `data: false` | 答案错误 | 回退给子 agent，找真实 flag |
| `题目已经答对` | 已解 | 视为完成 |
| `验证码错误` | uuid 过期/未带 | `cf.py` 会重新取 uuid；仍失败则重登 |
| `提交信息有误` | 字段错 | 检查 eventsId / relevancyId |

**不要**用猜测 flag 试探，平台有次数限制。

## 阶段 5：可视化

```bash
$env:CF_USER="bk002"; $env:CF_PASS="******"
python tools/visualize.py --task "<题目名>" --flag "flag{...}"
```

生成：

- `visual-output/stepNN.png`：登录 → 赛事 → 规则 → 题单 → 题目 → 填 flag → 提交 → 结果
- `visual-output/flow.html`：时间线，自动打开
- `visual-output/flow.gif`：动图

## 停止条件

- 全部题有结论。
- 平台 401/403 且重登无效。
- 用户叫停：立即停止派发和提交。

## 自动监控模式

无人值守时用 `tools/monitor.py`：

```powershell
$env:CF_USER="bk002"; $env:CF_PASS="******"
python tools/monitor.py --interval 60
```

它把上面阶段 1~4 自动化：

1. 轮询 `findContainerList`，用 `relevancyId` 去重；
2. 新题按 `classifyName` 映射到 `ctf-misc/crypto/reverse/web/pwn`；
3. `opencode run --agent <agent> --auto --archived --format json` 自动解题；
4. 从 JSON 事件流里提取 `FLAG: flag{...}`；
5. `cf.py` 的提交逻辑（eventsId + relevancyId + captcha uuid + ranksId）提交；
6. `data:false` 带上平台反馈重试，最多 `--max-attempts` 次；
7. 状态写 `.cf_monitor_state.json`，日志写 `monitor.log`。

安全默认值：

- 默认只解**启动后新增**的题，避免一上来批量消耗；需要补做旧题加 `--all-unsolved`。
- `--dry-run` 先看派发计划。
- `--no-submit` 只解不交。
- 自动提交的 flag 必须来自子 agent 的 `FLAG:` 输出，不猜。
