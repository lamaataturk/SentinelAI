@echo off
rem Shows the recorded FOX dataset (AIT) that the agents worked through. Not live: no capture, no firewall, nothing to type.
rem Close the other SentinelAI windows first.
title SentinelAI - FOX dataset replay - keep this window open
cd /d "%~dp0"
call scripts\_python.bat || exit /b 1
"%SENTINEL_PY%" scripts\run_platform.py --network fox --open
pause
