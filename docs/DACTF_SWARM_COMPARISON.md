# DACTF 与公开 CTF Agent 蜂群架构对照

更新：2026-12-10  
目标分支：`feature/swarm-v1`

## 对照对象

### Veria Labs / ctf-agent

公开仓库 README 自述：该系统在 BSidesSF 2026 解出 52/52 题并获得第一名。该成绩属于项目方公开自述，本文件不将其视为独立审计结果。

其公开架构要点：

- 赛事级 Coordinator LLM 轮询题目并协调各题蜂群。
- 每道题并行启动多个不同模型，公开示例包括 Claude Opus、GPT-5.4、GPT-5.4-mini、GPT-5.3-Codex。
- 各 Solver 在独立 Docker 沙箱内工作，预装 pwn、reverse、crypto、forensics、web、stego 工具。
- Solver 之间通过 message bus 共享发现；Coordinator 读取轨迹并提供定向指导。
- 新题自动发现；首个找到 flag 的 Solver 获胜；支持操作员向运行中的 Solver 发送提示。

来源：https://github.com/verialabs/ctf-agent

### Planner-directed CTF research（2026）

2026-11-05 发布的开放论文研究了持久 Planner + 按需创建、上下文隔离的 Specialist 架构。在 NYU CTF Bench 200 题测试集上，系统得到 41 个原始 accepted flags，审计后保留 29 个 genuine solves（14.5%）；stateful 单 Agent 基线为 3/200（1.5%）。但其资源匹配的架构×模型升级实验指出，模型升级贡献显著，而在所测预算下 Planner 结构本身没有显著主效应。结论：蜂群不等于 Agent 越多越强，必须同时测成本、上下文协调开销和真实复现率。

来源：https://link.springer.com/article/10.1007/s10207-026-01350-x

## 架构对照

| 能力 | Veria ctf-agent（公开描述） | 当前 DACTF |
|---|---|---|
| 赛事总控 | Coordinator LLM + 5 秒轮询 | monitor + ctf-commander |
| 单题并行 | 多模型同时竞速 | 2 路默认、困难/多领域扩至 3 路 |
| 模型多样性 | Claude / GPT 多模型 | 已支持可配置异构模型列表；默认仍兼容单模型 |
| 独立验证 | README 强调首个 Solver 找到 flag | 独立 ctf-verifier；未通过不放行 |
| 执行隔离 | 每个 Solver 独立 Docker | 尚未实现每 Solver 独立 Docker 沙箱 |
| 共享发现 | 运行中 message bus | SQLite 证据账本/类别事实；不是实时消息总线 |
| 任务恢复 | 自动发现与运行 | SQLite 原子 claim、租约、过期回收、有界重试 |
| 工具生态 | 每个沙箱预装专业工具链 | 本机 ctfkit + 专家技能/已有工具 |
| 首个成功即停 | README 描述 race winner | 当前仍收集 Solver 结果后验证；未实现可靠的运行中进程取消 |
| 安全控制 | Docker 沙箱 | OpenCode 显式拒绝规则；宿主机 shell 网络边界仍未完全隔离 |
| 费用控制 | 多模型竞速带来较高并发成本 | 全局 Agent semaphore、角色上限、可选模型分层 |

## 当前已落地的 DACTF 增强

1. 单题 Solver 真正并发；单路异常不会取消其他路线。
2. Recon → 并行 Solver → 独立 Verifier → 最多一次 Rescue 的有界流程。
3. 可为 Solver-A/B/C、Verifier、Rescue 分别指定模型；不配置时沿用原模型。
4. SQLite 任务队列接入 monitor 派题入口：赛事+题目唯一键、原子租约、跨进程去重、有界重试和等待状态同步。
5. ZIP/TAR 安全解包：路径检查、文件数/大小/总量/压缩比/深度限制、拒绝 ZIP 符号链接、临时目录完成后再替换。
6. OpenCode 权限规则修正为显式 deny 放在 allow 之后；Solver/Verifier 拒绝网页搜索/网页抓取、敏感配置读取、源码和 Agent 配置编辑、常见破坏性命令及项目外目录访问。
7. CI 对并行行为、单路异常、异构模型路由、队列竞争/租约/重试、压缩包安全和权限规则顺序进行回归测试。

## 尚未完成、不能冒充已完成的能力

- **Docker/OS 级隔离**：OpenCode shell 仍以当前宿主机用户权限运行。权限规则和提示词不能替代容器、虚拟机及出站防火墙。
- **实时 Message Bus**：现有 SQLite 是持久证据账本，不是 Solver 运行中即时互相投递消息的总线。
- **首个验证成功即终止其他 Solver**：当前并发分支会汇总后验证；还没有安全终止正在运行的子进程。
- **自适应模型升级策略**：已可分别配置模型，但还没有根据无进展、工具失败、预算消耗动态触发升级的完整闭环。
- **真实平台 E2E**：没有用用户的真实赛事账号、真实题目和授权靶场运行验证；CI 仅证明编译和离线单元测试通过。

## 建议验收顺序

1. 在隔离 VM/容器内先做无提交 dry-run，确认题目目录、出站目标和工具权限。
2. 用人工制作的 Web/Crypto/Pwn/Reverse/Misc 题目集做端到端回放，记录每题真实 solve、误报、Token、耗时和工具调用。
3. 再做首个验证成功即停、实时消息总线和 stall-triggered model escalation。
4. 只有比赛规则允许且平台范围明确时，才由用户显式启用提交；平台接受状态必须与本地 VERIFIED 分开记录。
