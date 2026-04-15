@echo off
setlocal
set "SCRIPT=%~dp0scripts\packaging\Invoke-TodayWfp.ps1"

powershell -ExecutionPolicy Bypass -File "%SCRIPT%" -Action check-env
exit /b %ERRORLEVEL%
