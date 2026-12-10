# setup.ps1 — 一键补齐 CTF 工具链（幂等，可反复跑）
# 用法：右键"使用 PowerShell 运行"，或  pwsh -File setup.ps1
# 只装缺的，已装的跳过。

$ErrorActionPreference = 'Continue'

# ---------- 0. 清掉死代理（Windows 上最常见的 pip 失败原因） ----------
foreach ($v in 'HTTP_PROXY','HTTPS_PROXY','ALL_PROXY','http_proxy','https_proxy','all_proxy') {
    [Environment]::SetEnvironmentVariable($v, $null, 'Process')
}
Write-Host "[0] 代理变量已清空" -ForegroundColor DarkGray

# ---------- 1. Python ----------
$py = Get-Command python -ErrorAction SilentlyContinue
if (-not $py) {
    Write-Host "[!] 未找到 python，请先安装 Python 3.10+" -ForegroundColor Red
    Write-Host "    winget install Python.Python.3.13"
    exit 1
}
Write-Host "[1] Python: $((python --version 2>&1)) @ $($py.Source)" -ForegroundColor Green

# ---------- 2. 必备 pip 包（缺失才装） ----------
$pkgs = @(
    # P0 核心
    'requests','beautifulsoup4','lxml','pillow','numpy',
    'pycryptodome','gmpy2','ddddocr','capstone',
    # P0 新增
    'z3-solver','py7zr','exifread','piexif','pytesseract',
    # P1 可选（失败不影响主体）
    'stegano','scikit-image'
)

$missing = @()
foreach ($p in $pkgs) {
    $mod = switch ($p) {
        'beautifulsoup4' { 'bs4' }
        'pillow'         { 'PIL' }
        'pycryptodome'   { 'Crypto' }
        'z3-solver'      { 'z3' }
        'scikit-image'   { 'skimage' }
        default          { $p.Replace('-','_') }
    }
    python -c "import $mod" 2>$null
    if ($LASTEXITCODE -ne 0) { $missing += $p }
}

if ($missing.Count -eq 0) {
    Write-Host "[2] pip 包齐全" -ForegroundColor Green
} else {
    Write-Host "[2] 需要安装 $($missing.Count) 个包：$($missing -join ', ')" -ForegroundColor Yellow
    # 关键：Windows 下 $env:X='' 清不掉代理，必须在 Python 进程内 del os.environ
    $installer = @'
import os, sys
for k in list(os.environ):
    if 'proxy' in k.lower():
        del os.environ[k]
pkgs = sys.argv[1:]
from pip._internal.cli.main import main
for src in ['https://mirrors.aliyun.com/pypi/simple/', 'https://pypi.org/simple']:
    sys.argv = ['pip', 'install'] + pkgs + ['-i', src, '--quiet']
    rc = main()
    if rc == 0:
        sys.exit(0)
sys.exit(1)
'@
    $tmp = Join-Path $env:TEMP '_dsh_pip_clean.py'
    $installer | Set-Content -Path $tmp -Encoding UTF8
    python -X utf8 $tmp @missing
    if ($LASTEXITCODE -ne 0) {
        Write-Host "    [!] 自动安装失败，请手动执行：" -ForegroundColor Red
        Write-Host "        pip install $($missing -join ' ') -i https://mirrors.aliyun.com/pypi/simple/" -ForegroundColor Red
    }
}

# ---------- 3. 外部命令行工具（winget） ----------
if (-not (Get-Command winget -ErrorAction SilentlyContinue)) {
    Write-Host "[3] 无 winget，跳过外部工具（可手动装 7zip / exiftool / tesseract）" -ForegroundColor Yellow
} else {
    $tools = @{
        '7z'        = @('7zip.7zip',        '7z')
        'exiftool'  = @('exiftool',         'exiftool')
        'tesseract' = @('UB-Mannheim.TesseractOCR', 'tesseract')
        'r2'        = @('radare2',          'r2')
    }
    foreach ($name in $tools.Keys) {
        $pkgId, $cmd = $tools[$name]
        if (Get-Command $cmd -ErrorAction SilentlyContinue) {
            Write-Host "    $name 已装" -ForegroundColor DarkGray
        } else {
            Write-Host "    安装 $name ($pkgId)…" -ForegroundColor Yellow
            winget install --id $pkgId -e --accept-source-agreements --accept-package-agreements --silent
        }
    }
}

# ---------- 4. 自检 ----------
Write-Host "`n===== 自检结果 =====" -ForegroundColor Cyan
python tools/doctor.py 2>$null
if ($LASTEXITCODE -ne 0) {
    Write-Host "（tools/doctor.py 不存在，下面用内联检查）" -ForegroundColor DarkGray
    python -X utf8 -c @"
import importlib, shutil
libs = ['PIL','numpy','Crypto','gmpy2','pwn','requests','bs4','lxml','cv2',
        'capstone','ddddocr','z3','py7zr','exifread','piexif','pytesseract','stegano']
print('--- Python 库 ---')
for m in libs:
    try: importlib.import_module(m); print('  OK  ', m)
    except Exception: print('  --  ', m)
print('--- 命令行 ---')
for c in ['python','pip','7z','exiftool','tesseract','r2','binwalk','sqlmap','gdb','objdump','jadx','apktool','tshark','ffmpeg']:
    print(('  OK   ' if shutil.which(c) else '  --   ') + c)
"@
}

Write-Host "`n完成。缺的项会列在上面，按 TOOLS.md 里的说明补装即可。" -ForegroundColor Green
Write-Host "提醒：本脚本不会改 AGENTS.md / cf.py / monitor.py，只补环境。" -ForegroundColor DarkGray
