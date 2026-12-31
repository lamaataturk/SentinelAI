@echo off
rem Opens only the capture helper, in its own Administrator window. The dashboard keeps running as a normal user.
cd /d "%~dp0"
call scripts\_python.bat || exit /b 1
"%SENTINEL_PY%" scripts\capture_helper.py --elevate
if errorlevel 1 pause
