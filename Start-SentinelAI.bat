@echo off
rem Double-click to start SentinelAI. Nothing has to be typed: the browser opens the sign-in page. Windows asks once
rem whether the capture helper may run as Administrator; answer No if you only want to look around.
title SentinelAI - keep this window open
cd /d "%~dp0"
set "SENTINEL_OFFER_CHAT=1"
call scripts\_python.bat || exit /b 1
"%SENTINEL_PY%" scripts\run_platform.py --init-demo --mode live --with-capture --serve-lab auto --open
pause
