@echo off
rem Finds the Python that has SentinelAI's packages and stores it in SENTINEL_PY. Used by the Start-*.bat files.
rem A Python that also has the chatbot's packages is preferred.
set "SENTINEL_PY="
set "ANY_PY="
set "SENTINEL_NEEDS=import fastapi, streamlit, argon2, cryptography, reportlab, scapy, sklearn"
set "SENTINEL_CHAT=import importlib.util as u, sys; sys.exit(0 if all(map(u.find_spec, ('langchain_chroma', 'sentence_transformers', 'networkx', 'langchain_groq'))) else 1)"
set "HAS_CHAT="
for %%P in ("%~dp0..\.venv\Scripts\python.exe" "%CONDA_PREFIX%\python.exe") do if exist "%%~P" call :try "%%~P"
for /f "delims=" %%I in ('python -c "import sys; print(sys.executable)" 2^>nul') do call :try "%%I"
for /f "delims=" %%I in ('py -3 -c "import sys; print(sys.executable)" 2^>nul') do call :try "%%I"
for %%P in ("%USERPROFILE%\miniconda3\python.exe" "%USERPROFILE%\anaconda3\python.exe") do if exist "%%~P" call :try "%%~P"
if defined SENTINEL_PY goto :chat
if not defined ANY_PY (
  echo Python was not found. Install it from https://www.python.org and tick "Add python.exe to PATH".
  pause
  exit /b 1
)
echo SentinelAI needs some Python packages that are not installed yet.
choice /m "Install them now"
if errorlevel 2 exit /b 1
"%ANY_PY%" -m pip install -r "%~dp0..\requirements.txt" -r "%~dp0..\requirements-capture.txt"
"%ANY_PY%" -c "%SENTINEL_NEEDS%"
if errorlevel 1 ( echo The installation did not work. The lines above say why. & pause & exit /b 1 )
set "SENTINEL_PY=%ANY_PY%"
"%SENTINEL_PY%" -c "%SENTINEL_CHAT%" >nul 2>nul && set "HAS_CHAT=1"

:chat
if defined HAS_CHAT exit /b 0
if not defined SENTINEL_OFFER_CHAT exit /b 0
echo.
echo The chatbot (Ask SentinelAI) needs extra packages. The download is large and can take 10 minutes or more.
choice /t 60 /d N /m "Install the chatbot now (N starts without it)"
if errorlevel 2 exit /b 0
"%SENTINEL_PY%" -m pip install -r "%~dp0..\requirements-rag.txt"
"%SENTINEL_PY%" -c "%SENTINEL_CHAT%" >nul 2>nul || echo The chatbot could not be installed. Everything else works.
exit /b 0

:try
if defined HAS_CHAT exit /b 0
if not defined ANY_PY set "ANY_PY=%~1"
"%~1" -c "%SENTINEL_NEEDS%" >nul 2>nul || exit /b 0
if not defined SENTINEL_PY set "SENTINEL_PY=%~1"
"%~1" -c "%SENTINEL_CHAT%" >nul 2>nul || exit /b 0
set "SENTINEL_PY=%~1"
set "HAS_CHAT=1"
exit /b 0
