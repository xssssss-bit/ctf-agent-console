# DACTF 蜂群本机测试指南

本分支用于本机验证。先只测试控制台和本地黑板，不连接真实比赛平台，不提交 Flag。

## 1. 获取指定分支

在 Windows PowerShell 中：

```powershell
git clone https://github.com/xssssss-bit/ctf-agent-console.git
cd ctf-agent-console
git fetch origin
git checkout feature/swarm-v1
git pull
```

确认分支：

```powershell
git branch --show-current
```

应显示 `feature/swarm-v1`。

## 2. 启动网页控制台

需要 Python 3.10 或更高版本：

```powershell
cd console
.启动控制台.bat
```

或直接运行：

```powershell
python -X utf8 tools\webui.py --port 8899
```

浏览器打开 `http://127.0.0.1:8899/`，左侧「CTF 工作台」中应出现「蜂群指挥中心」。

## 3. 零风险离线演示（推荐先做）

在另一个 PowerShell 窗口：

```powershell
cd arena
python tools\swarm_demo.py
```

这个演示使用模拟 Agent 和合成题目，只写入本地 `.cf_blackboard.db`：
- 创建 queued / running / done 三种示例队列状态；
- 模拟 RECON → 并行 Solver → Verifier 的阶段交接；
- 不调用 OpenCode、不访问网络、不登录比赛平台、不提交 Flag。

然后回到浏览器打开「蜂群指挥中心」，点刷新或等待自动刷新，即可看到演示数据。演示记录会留在本地黑板中；如需清空，先停止 monitor 和控制台，再备份后删除 `arena\.cf_blackboard.db`，下次启动会重新建库。

## 4. 先验收控制台页面

- 打开「蜂群指挥中心」，页面应正常显示四种队列计数、任务队列表和 Agent 协作消息。
- 尚未运行 monitor 时，显示数据库尚未生成或没有任务是正常现象。
- 页面右上方可输入题目相对路径过滤。
- 点击刷新，观察接口是否返回状态。
- 浏览器开发者工具 Network 中，`GET /api/swarm/state` 应返回 JSON。
- 这个页面是只读监控，不会启动 Agent、扫描平台或提交答案。

## 5. 自动化测试（建议先执行）

在仓库根目录：

```powershell
python -m compileall -q arena/tools
python -m compileall -q console/tools
python -m unittest discover -s arena/tools -p "test_*.py" -v
```

GitHub Actions 对应工作流也会执行编译、蜂群单元测试和压缩包安全测试。

## 6. 模型配置与实战前置条件

- 在本机 OpenCode 中先配置可用的模型 provider；不要把 API Key 发到聊天或提交到 Git。
- 先用本地附件/练习题验证 Solver、Verifier 和 Rescue 的角色调用。
- 异构模型参数可选：`--solver-models`、`--verifier-model`、`--rescue-model`；所有模型名必须是本机 OpenCode 已配置的 `provider/model`。
- 真正启动 monitor 还需要你自己的授权平台账号与赛事配置；不要在不知道平台地址、赛事规则和授权范围时启动在线轮询。
- 默认不自动提交。不要添加 `--auto-submit`，除非赛事规则明确允许并且你已确认题目范围。
- 当前 Agent shell 仍可能继承宿主机用户权限；本分支尚未完成 Docker 执行沙箱。建议先在专用虚拟机或隔离环境中测试，不要在含个人资料和重要凭据的主力环境里运行。

## 当前已完成 / 尚未完成

已完成：并行 Solver、独立 Verifier、有限 Rescue、异构模型路由、SQLite 持久化任务队列、按题目隔离的阶段交接消息、蜂群控制台只读监控、ZIP/TAR 安全解包测试。

尚未完成：Docker/OS 级沙箱、运行中 Solver 的进程级早停、基于停滞信号的动态模型升级、真实赛事端到端验收。控制台显示队列和消息，不代表这些尚未完成的能力已经存在。
