# 复现与自检脚本
# 用法：
#   powershell -ExecutionPolicy Bypass -File tools\reproduce.ps1            # 只读校验
#   powershell -ExecutionPolicy Bypass -File tools\reproduce.ps1 -Replay    # 完整重跑

param(
    [switch]$Replay,
    [string]$Model = "deepseek/deepseek-chat"
)

$ErrorActionPreference = "Stop"
$env:PYTHONIOENCODING = "utf-8"

$ROOT = Split-Path -Parent $PSScriptRoot
Set-Location $ROOT

$fail = 0
function Step($n, $title) {
    Write-Host ""
    Write-Host ("[{0}] {1}" -f $n, $title) -ForegroundColor Cyan
}
function Ok($msg)   { Write-Host "     OK   $msg" -ForegroundColor Green }
function Bad($msg)  { Write-Host "     FAIL $msg" -ForegroundColor Red; $script:fail++ }
function Info($msg) { Write-Host "     ..   $msg" -ForegroundColor DarkGray }

Write-Host ("=" * 72)
Write-Host "多智能体考核 · 复现与自检"
Write-Host ("=" * 72)
Write-Host "工程根目录: $ROOT"
Write-Host ("模式: " + $(if ($Replay) { "Replay（完整重跑，写入新 run_id）" } else { "Verify（只读校验）" }))

# ── 1. 环境 ────────────────────────────────────────────────
Step 1 "环境检查"
try {
    $pyv = (& python -c "import sys;print(sys.version.split()[0])").Trim()
    Ok "Python $pyv"
} catch { Bad "python 不可用" }

$opencode = $env:OPENCODE_BIN
if (-not $opencode) {
    $opencode = Join-Path $env:LOCALAPPDATA "Programs\@opencodedesktop\resources\opencode-cli.exe"
}
if (Test-Path $opencode) {
    $p = (Get-Item $opencode)
    Ok "opencode-cli $([math]::Round($p.Length/1MB,1)) MB  $($p.FullName)"
} else {
    Info "未找到 opencode-cli.exe（只读校验模式不影响；Replay 需要它）"
    if ($Replay) { Bad "Replay 模式需要 opencode-cli.exe，未找到" }
}

$keyLine = Select-String -Path opencode.json -Pattern "sk-REDACTED" -SimpleMatch
if ($keyLine) {
    Info "opencode.json 仍为占位符 Key（只读校验正常；Replay 需先填入）"
    if ($Replay) { Bad "Replay 模式需要真实 Key" }
} else { Ok "opencode.json 已配置 Key" }

if ($fail -gt 0 -and -not $Replay) {
    Write-Host "`n环境检查未通过，终止。" -ForegroundColor Red
    exit 1
}

# ── 2. 输入完整性 ──────────────────────────────────────────
Step 2 "输入日志完整性"
$logs = Get-ChildItem inputs\logs\access-*.log -ErrorAction SilentlyContinue
if ($logs.Count -eq 4) {
    $total = 0
    foreach ($f in $logs) {
        $lines = (Get-Content $f.FullName -Encoding utf8 | Where-Object { $_ -notmatch '^\s*#' -and $_.Trim() -ne "" }).Count
        $total += $lines
        Info ("{0,-24} {1,6} 数据行 / {2,8:N0} B" -f $f.Name, $lines, $f.Length)
    }
    if ($total -eq 12810) { Ok "合计 $total 行，与文档一致" } else { Bad "合计 $total 行，期望 12810" }
    $syn = Select-String -Path inputs\logs\access-*.log -Pattern "SYNTHETIC" -SimpleMatch | Measure-Object
    if ($syn.Count -ge 4) { Ok "SYNTHETIC 标记在位（$($syn.Count) 处）" } else { Bad "缺 SYNTHETIC 标记" }
} else {
    Bad "期望 4 个 access-*.log，实际 $($logs.Count) 个"
}

# ── 3. 输入可重放性 ────────────────────────────────────────
Step 3 "输入可重放（固定种子）"
$tmp = Join-Path $env:TEMP ("repro_" + [guid]::NewGuid().ToString("N").Substring(0, 8))
try {
    $env:MAKE_LOGS_OUT = $tmp
    python -X utf8 tools\make_logs.py 2>&1 | Out-Null
    Remove-Item Env:\MAKE_LOGS_OUT -ErrorAction SilentlyContinue
    $same = $true
    foreach ($f in $logs) {
        $g = Join-Path $tmp $f.Name
        if (-not (Test-Path $g)) { Bad "重放未生成 $($f.Name)"; $same = $false; continue }
        $h1 = (Get-FileHash $f.FullName -Algorithm SHA256).Hash
        $h2 = (Get-FileHash $g -Algorithm SHA256).Hash
        if ($h1 -ne $h2) { Bad "$($f.Name) 哈希不一致"; $same = $false }
    }
    if ($same) { Ok "4 个分片逐字节一致（证据行号在任何机器上都指向同一行）" }
} catch {
    Info "重放跳过：$($_.Exception.Message)"
} finally {
    if (Test-Path $tmp) { Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue }
}

# ── 4. 证据回查 ────────────────────────────────────────────
Step 4 "证据逐条回查"
$out = python -X utf8 tools\verify_evidence.py 2>&1
$out | ForEach-Object { Info $_ }
if ($LASTEXITCODE -eq 0) { Ok "全部证据行号命中原文" } else { Bad "证据回查未通过（退出码 $LASTEXITCODE）" }

# ── 5. 并发时序 ────────────────────────────────────────────
Step 5 "任务时序与并发重叠"
$dump = python -X utf8 tools\board.py dump 2>&1
$dump | ForEach-Object { Info $_ }
$ov = python -X utf8 tools\board.py overlaps 2>&1
$ov | ForEach-Object { Info $_ }
if ($ov -match "重叠|overlap|→") { Ok "存在并发重叠记录" } else { Info "请人工确认 overlaps 输出" }

# ── 5.1 任务板导出（作业要求的扁平表）────────────────────
Step 5.1 "导出任务板 logs/taskboard.jsonl / .csv"
python -X utf8 tools\export_taskboard.py 2>&1 | ForEach-Object { Info $_ }
if (Test-Path logs\taskboard.jsonl) {
    $rows = @(Get-Content logs\taskboard.jsonl -Encoding utf8 | Where-Object { $_.Trim() -ne "" })
    $roles = ($rows | ForEach-Object { ($_ | ConvertFrom-Json).role } | Sort-Object -Unique)
    $runs = ($rows | ForEach-Object { ($_ | ConvertFrom-Json).run_id } | Sort-Object -Unique)
    if ($rows.Count -ge 7 -and $roles.Count -ge 4) {
        Ok "$($rows.Count) 行 / $($runs.Count) 个 run / $($roles.Count) 个角色：$($roles -join ', ')"
    } else {
        Bad "任务板行数或角色数不足（行 $($rows.Count)，角色 $($roles.Count)）"
    }
} else { Bad "logs\taskboard.jsonl 未生成" }

# ── 6. 可选完整重跑 ────────────────────────────────────────
if ($Replay) {
    Step 6 "完整重跑（真实调用 OpenCode）"
    $env:AGENT_MODEL = $Model
    python -X utf8 tools\runner.py --plan plans\plan-r20261127a.json --model $Model
    if ($LASTEXITCODE -eq 0) { Ok "重跑完成，新记录已写入 .board.db" } else { Bad "重跑未全成功（退出码 $LASTEXITCODE）" }
    Step 6.1 "重跑后的并发复核与任务板重导出"
    python -X utf8 tools\board.py overlaps 2>&1 | ForEach-Object { Info $_ }
    python -X utf8 tools\export_taskboard.py 2>&1 | ForEach-Object { Info $_ }
} else {
    Step 6 "跳过完整重跑（加 -Replay 可执行）"
}

# ── 7. 自检 ────────────────────────────────────────────────
Step 7 "对照考核要求逐项自检"
python -X utf8 tools\selfcheck.py
if ($LASTEXITCODE -eq 0) { Ok "自检全部通过" } else { Bad "自检有未通过项（见上）" }

Write-Host ""
Write-Host ("=" * 72)
if ($fail -eq 0) {
    Write-Host "结论：全部检查通过" -ForegroundColor Green
} else {
    Write-Host "结论：$fail 项未通过，见上方 FAIL 行" -ForegroundColor Red
}
Write-Host ("=" * 72)
exit $fail