param(
  [int]$Interval = 60,
  [switch]$AllUnsolved,
  [switch]$Once,
  [switch]$DryRun,
  [switch]$NoSubmit,
  [switch]$Visualize,
  [int]$MaxParallel = 9,
  [int]$MaxAttempts = 3,
  [int]$MaxWrong = 2,
  [string]$Model = $env:CF_MODEL,
  [string]$Deadline = "",
  [switch]$NoTriage,
  [switch]$NoPretest
)

$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $here

if (-not $env:CF_USER -or -not $env:CF_PASS) {
  Write-Host "请先设置账号：" -ForegroundColor Yellow
  Write-Host '  $env:CF_USER="bk002"; $env:CF_PASS="你的密码"' -ForegroundColor Yellow
  exit 1
}

$args = @("tools\monitor.py", "--interval", $Interval, "--max-parallel", $MaxParallel, "--max-attempts", $MaxAttempts, "--max-wrong", $MaxWrong)
if ($Model) { $args += @("--model", $Model) }
if ($AllUnsolved) { $args += "--all-unsolved" }
if ($Deadline) { $args += @("--deadline", $Deadline) }
if ($NoTriage) { $args += "--no-triage" }
if ($NoPretest) { $args += "--no-pretest" }
if ($Once) { $args += "--once" }
if ($DryRun) { $args += "--dry-run" }
if ($NoSubmit) { $args += "--no-submit" }
if ($Visualize) { $args += "--visualize" }

Write-Host ("python " + ($args -join " ")) -ForegroundColor Cyan
python @args
