@echo off
rem Right-click, "Run as administrator". Options are passed on, for example: setup-windows.cmd -Remove
set OPTIONS=%*
if "%OPTIONS%"=="" set OPTIONS=-AllowRestart
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0setup-windows.ps1" %OPTIONS%
pause
