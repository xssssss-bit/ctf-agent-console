param(
  [int]$Interval = 60,
  [switch]$AllUnsolved,
  [int]$MaxParallel = 9,
  [int]$MaxAttempts = 3,
  [int]$MaxWrong = 2,
  [string]$Model = $env:CF_MODEL,
  [string]$Deadline = "",
  [switch]$NoTriage,
  [switch]$Visualize
)

$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $here

if (-not $env:CF_USER -or -not $env:CF_PASS) {
  Write-Host "Set CF_USER / CF_PASS first:"
  Write-Host '  $env:CF_USER="bk002"; $env:CF_PASS="<password>"'
  exit 1
}

$status = python tools\monitor.py --status
if ($status -match "^RUNNING") {
  Write-Host $status
  exit 0
}

$argsList = @("tools\monitor.py", "--interval", "$Interval",
              "--max-parallel", "$MaxParallel", "--max-attempts", "$MaxAttempts",
              "--max-wrong", "$MaxWrong")
if ($Model) { $argsList += @("--model", $Model) }
if ($AllUnsolved) { $argsList += "--all-unsolved" }
if ($Deadline) { $argsList += @("--deadline", $Deadline) }
if ($NoTriage) { $argsList += "--no-triage" }
if ($Visualize) { $argsList += "--visualize" }

Start-Process -FilePath "python" -ArgumentList $argsList -WorkingDirectory $here -WindowStyle Hidden
Start-Sleep -Seconds 2
python tools\monitor.py --status
Write-Host "Monitor started in background. Log: $here\monitor.log"
Write-Host ""
Write-Host "Architecture:"
Write-Host "  commander  cf-commander      (triage once at start)"
Write-Host "  workers    cf-worker-misc    cf-worker-crypto  cf-worker-reverse"
Write-Host "             cf-worker-web     cf-worker-pwn"
Write-Host "  All worker sessions are long-lived: the same category keeps"
Write-Host "  the same session id, so knowledge accumulates instead of"
Write-Host "  restarting from zero on every challenge."
Write-Host ""
Write-Host "Team memory: $here\.cf_blackboard.db  (inspect: python tools\blackboard.py)"