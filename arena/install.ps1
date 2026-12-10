param(
  [Parameter(Mandatory = $true)][string]$Project,
  [switch]$Force
)

$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path

if (-not (Test-Path $Project)) { throw "项目目录不存在：$Project" }
$root = (Resolve-Path $Project).Path
if ($root -eq (Resolve-Path $here).Path) { throw "不能装到源目录本身" }

$files = @('opencode.json', 'AGENTS.md', '任务书.md', 'README.md', '.gitignore',
           'run-monitor.ps1', 'start-monitor.ps1', 'stop-monitor.ps1')
$dirs = @('.opencode', 'tools', 'docs')

$copied = 0
$skipped = 0

foreach ($rel in $files) {
  $src = Join-Path $here $rel
  if (-not (Test-Path $src)) { continue }
  $dst = Join-Path $root $rel
  $d = Split-Path -Parent $dst
  if (-not (Test-Path $d)) { New-Item -ItemType Directory -Force -Path $d | Out-Null }
  if ((Test-Path $dst) -and -not $Force) { $skipped++; continue }
  Copy-Item $src $dst -Force
  $copied++
}

foreach ($rel in $dirs) {
  $src = Join-Path $here $rel
  if (-not (Test-Path $src)) { continue }
  Get-ChildItem $src -Recurse -File | ForEach-Object {
    $sub = $_.FullName.Substring($src.Length + 1)
    $dst = Join-Path (Join-Path $root $rel) $sub
    $d = Split-Path -Parent $dst
    if (-not (Test-Path $d)) { New-Item -ItemType Directory -Force -Path $d | Out-Null }
    if ((Test-Path $dst) -and -not $Force) { $script:skipped++; return }
    Copy-Item $_.FullName $dst -Force
    $script:copied++
  }
}

Write-Host ""
Write-Host "完成：复制 $copied 个文件，跳过 $skipped 个。目标：$root" -ForegroundColor Green
Write-Host ""
Write-Host "下一步："
Write-Host "  1. cd $root"
Write-Host "  2. 填写 任务书.md（账号/授权范围）"
Write-Host "  3. `$env:CF_PASS='你的密码'; python tools\cf.py login --user 你的账号"
Write-Host "  4. opencode   （默认 agent = ctf-commander）"
