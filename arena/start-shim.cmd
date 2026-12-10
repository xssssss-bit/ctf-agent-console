@echo off
chcp 65001 >nul
cd /d "%~dp0"
echo ============================================
echo  CTF Agent  AI  ->  cf-orchestrator agents
echo ============================================
echo  Base URL : http://127.0.0.1:8791/v1
echo  API Key  : any
echo  Model    : ctf-commander / ctf-web / ctf-pwn / ctf-reverse / ctf-crypto / ctf-misc
echo --------------------------------------------
python tools\openai_shim.py --port 8791 --timeout 600
pause
