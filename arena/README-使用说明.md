# CTF Orchestrator Agent · v5.0（手工派发版 · 脱敏）

> 这是 **2026-11-15 跑出 78 道题的那一版**，原样打包，只做了平台信息脱敏。
> 不是自动化 monitor 版——这一版的核心是**主控 agent 手工派发、一题一会话**。

---

## 一、先搞清楚这版和 monitor 版的区别

| | **v5.0 手工派发（本包）** | monitor 自动化版 |
|---|---|---|
| 谁派题 | `ctf-commander` 主控 agent 自己判断、自己调 subagent | `tools/monitor.py` 按队列机械派发 |
| 会话 | 一题一个新会话，上下文干净 | 一分类一个长驻会话，上下文累积 |
| 并发 | 主控一次开多路 subagent | `--max-parallel`，但按分类占槽 |
| flag 收取 | agent 语义理解，格式多杂都能交 | 正则匹配，格式一变就漏 |
| 战绩 | **78 题 / 20.3 小时 / ¥151.67** | 一次跑通 1 题（2026-11-16 首跑） |
| 可靠性 | 高，但要人盯着 | 中，会沉默失败 |

**结论**：要稳妥出题，用这一版。要无人值守批量跑，才用 monitor 版。

---

## 二、首次使用（5 步）

### 1. 放到你的工作目录

```powershell
# 解压后把整个文件夹放到任意路径，例如：
D:\ctf\cf-orchestrator-agent\
```

### 2. 装依赖

```powershell
pip install requests ddddocr beautifulsoup4
```

`ddddocr` 用于识别登录验证码，必须装。

### 3. 设置环境变量

```powershell
$env:CF_BASE = 'https://你的平台域名'      # 必填，否则 cf.py 直接退出
$env:CF_USER = '你的账号'
$env:CF_PASS = '你的密码'
```

永久生效（可选）：

```powershell
[Environment]::SetEnvironmentVariable('CF_BASE','https://你的平台域名','User')
```

### 4. 验证登录

```powershell
cd D:\ctf\cf-orchestrator-agent
python tools\cf.py login
python tools\cf.py whoami        # 应输出 {..., "logged_in": true}
```

`whoami` 返回 `logged_in: false` 但 `login` 说成功 → 是 `EP["info"]` 端点不对，换成平台真正能证明登录态的页面（参考 `tools/cf.py` 里 `EP` 字典）。

### 5. 开跑

打开 opencode，在这个目录下新建会话，选 `ctf-commander` agent，然后：

```
把平台上 events=1 的未解题按分类派给对应的 subagent，一题一会话，解出来就提交。
```

**不要开 monitor.py**——那是自动化路线，和这一版是两种玩法。

---

## 三、平台适配（换站只改一个字典）

`tools/cf.py` 顶部有个 `EP` 字典，全平台的 URL 都在里面：

```python
EP = {
    "login":   "/login/check.html",
    "captcha": "/captcha.html",
    "groups":  "/challenges/index.html",
    "list":    "/challenges/index/gid/{eventsId}.html",
    "list_tid":"/challenges/index/gid/{eventsId}/tid/{tid}.html?page={page}",
    "detail":  "/challenges/detail/id/{cid}.html",
    "submit":  "/challenges/checkFlag.html",
    "attach":  "/attachment/download/file/{fid}.html",
    ...
}
```

换平台 = 改这个字典 + 改 `_parse_cards()` 的解析正则。`monitor.py`、`blackboard.py`、`pretest.py` 一行都不用动。

---

## 四、目录约定

```
cf-orchestrator-agent\
├── .opencode\
│   ├── agents\          6 个 agent 定义（commander + 5 个分类）
│   └── skills\          8 个技能手册
├── tools\
│   ├── cf.py            平台适配层（唯一需要改的文件）
│   ├── monitor.py       自动派发器（本包不用）
│   ├── blackboard.py    跨 agent 共享黑板（SQLite）
│   ├── pretest.py       免费预判（不花钱先筛一遍）
│   └── ...
├── challenges\<host>\   ← 题目落盘位置，按平台域名自动分目录
├── evidence\            日志、题单缓存
├── AGENTS.md            项目纪律（所有 agent 都会读到）
└── opencode.json        opencode 配置
```

---

## 五、已知限制（这一版本身就有的）

1. **`AGENTS.md` 会注入所有 agent**，包括子 agent。里面「自动监控」和「团队结构」两节（约 4.8 KB）只对 commander 有意义，但每轮都在烧 token。
2. **`write` 用得多（1,753 次）、`edit` 用得少（182 次）**——改一行也重写全文。
3. **flag 格式不规范**：历史 49 个 flag 里 20% 不是 `flag{` 开头（各种大写变体、`KEY{}`、`falg{}` 拼写错误都有）。这一版靠 agent 语义理解能交上，但换成 monitor 的正则就会漏。
4. **没有并发上限控制**，主控一次开太多路会互相污染黑板。

---

## 六、脱敏说明

本包已清除以下内容 —— 对全包扫描「平台域名 / 平台品牌名 / 内网 IP / 两个测试账号 / 密码 / 平台业务名」，**全部 0 命中**：

- `tools/cf.py`：`BASE` 改为读 `CF_BASE` 环境变量，未设置直接报错退出；Cookie `domain` 改为从 `CF_BASE` 派生 `_HOST`；注释里的平台名全部中性化
- `.opencode/skills/cf-platform/SKILL.md`：真实 IP 换成 `{CF_BASE}` / `{HOST}`
- `tools/visualize.py`：`CF_SITE` 默认值清空
- `任务书.md`：平台地址换成 `{CF_BASE}`
- 不含任何 `.cf_token.json` / `.cf_config.json` / `challenges/` 题目数据 / `evidence/` 日志

**`opencode.json` 里保留了模型 provider 和 apiKey**——不保留就跑不起来。如果你要分享给别人，记得把 apiKey 换成你自己的。

---

## 七、改坏了怎么回滚

解压包本身就是干净基线，重新解压一次即可。没有隐藏状态文件。

---

## 八、为了让包开箱可用，额外修的三处

原版 `tools/cf.py`（11-15 跑出 78 题那份）有三个**不影响解题、但会让人误判**的问题，已修：

1. **`EP["info"]` 端点错**：原来是 `/member`——那个地址返回的是「关于平台」页，未登录也返回 200。改成 `/challenges/index.html`，这才是能证明登录态的页面（页面导航栏里有 `/user/info/id/<uid>.html`）。
2. **`whoami` 的登录判定写了等于没写**：原代码 `"登录" not in html[:0]` —— `html[:0]` 是空字符串，永远不含「登录」，所以 `logged_in` 恒为 `True`。改成 `st==200 and "请登录" not in html[:800] and len(html)>5000`。
3. **分类正则兼容增强**：原版用 `gid/{eventsId}/tid/{tid}` 拼接，当 `eventsId` 不是纯数字（比如平台自己的 slug）时匹配 0 组 → 所有题落到 MISC。改成跟随页面真实写出的 gid。

这三处都只影响「你看到的诊断信息」和「分类是否分对」，**不改变派题与提交逻辑**。

其余文件（6 个 agent 定义、8 个 skill、monitor.py、blackboard.py、AGENTS.md、opencode.json）与 11-15 原版逐字节一致。
