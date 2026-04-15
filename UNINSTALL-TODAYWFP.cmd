@echo off
setlocal
set "SCRIPT=%~dp0scripts\packaging\Invoke-TodayWfp.ps1"

powershell -ExecutionPolicy Bypass -File "%SCRIPT%" -Action uninstall-dev -Configuration debug -InitProfile runtime-only
if errorlevel 1 goto :fail

echo.
echo TodayWfp dev uninstall completed.
exit /b 0

:fail
set "ERR=%ERRORLEVEL%"
echo.
echo TodayWfp dev uninstall failed with exit code %ERR%.
exit /b %ERR%
