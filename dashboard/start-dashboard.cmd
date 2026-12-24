@echo off
rem Serves this folder at http://127.0.0.1:5180, for this computer only. Without Python it opens the page directly.
cd /d "%~dp0"
set "RUN="
py -3 --version >nul 2>nul && set "RUN=py -3"
if not defined RUN python --version >nul 2>nul && set "RUN=python"
if not defined RUN (
  start "" "%~dp0index.html"
  exit /b
)
echo VANTAGE is at http://127.0.0.1:5180  Close this window to stop it.
start "" "http://127.0.0.1:5180/"
%RUN% -m http.server 5180 --bind 127.0.0.1
pause
