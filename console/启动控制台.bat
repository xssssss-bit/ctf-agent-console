@echo off
chcp 65001 >nul
cd /d "%~dp0"
title 多智能体控制台

where python >nul 2>nul
if errorlevel 1 (
  echo [x] 找不到 python，请先安装 Python 3.10+ 并勾选 Add to PATH
  pause & exit /b 1
)

echo 正在启动控制台（浏览器会自动打开）…
echo.
python -X utf8 tools\webui.py --port 8899
if errorlevel 1 pause