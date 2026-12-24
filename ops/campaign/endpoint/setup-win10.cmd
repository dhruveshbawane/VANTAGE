@echo off
rem Double-click. Asks for administrator rights and for the exact name of the lab machine, copies itself to the local disk, then sets up this Windows 10 lab machine. Undo: setup-win10.cmd undo
fltmc >nul 2>&1
if errorlevel 1 (
  powershell.exe -NoProfile -Command "Start-Process -FilePath $env:ComSpec -Verb RunAs -ArgumentList '/c','\"\"%~f0\" %1\"'"
  exit /b
)
rem The name must be typed by a person, so that the setup cannot run on another machine by accident. Nothing is copied before this check.
set "VANTAGE_NAME="
set /p "VANTAGE_NAME=Type the exact name of the Windows 10 lab machine: "
powershell.exe -NoProfile -Command "if ($env:VANTAGE_NAME -and $env:VANTAGE_NAME -cmatch '^[A-Za-z0-9-]{1,15}$' -and $env:VANTAGE_NAME -ceq $env:COMPUTERNAME) { exit 0 } else { exit 1 }"
if errorlevel 1 (
  echo STOP: this is not the machine that you named. Nothing changed.
  pause
  exit /b 1
)
set "LOCAL=%ProgramData%\VANTAGE-setup-win10"
if /i not "%~dp0"=="%LOCAL%\" robocopy "%~dp0." "%LOCAL%" /MIR /NJH /NJS /NP /NFL /NDL >nul
set OPTIONS=
if /i "%1"=="undo" set OPTIONS=-Undo
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%LOCAL%\setup-win10.ps1" -ExpectedHostName "%VANTAGE_NAME%" %OPTIONS%
pause
