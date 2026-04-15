@echo off
setlocal
set "SCRIPT=%~dp0scripts\packaging\Invoke-TodayWfp.ps1"
set "CERT=%~dp0packaging\driver\certs\todayclient-test-driver.pfx"

powershell -ExecutionPolicy Bypass -File "%SCRIPT%" -Action check-env
if errorlevel 1 goto :fail

if not exist "%CERT%" (
  powershell -ExecutionPolicy Bypass -File "%SCRIPT%" -Action new-test-cert -Configuration debug -InitProfile runtime-only
  if errorlevel 1 goto :fail
)

powershell -ExecutionPolicy Bypass -File "%SCRIPT%" -Action build -Configuration debug -InitProfile runtime-only
if errorlevel 1 goto :fail

powershell -ExecutionPolicy Bypass -File "%SCRIPT%" -Action sign -Configuration debug -InitProfile runtime-only
if errorlevel 1 goto :fail

powershell -ExecutionPolicy Bypass -File "%SCRIPT%" -Action install-dev -Configuration debug -InitProfile runtime-only
if errorlevel 1 goto :fail

echo.
echo TodayWfp dev install completed.
exit /b 0

:fail
set "ERR=%ERRORLEVEL%"
echo.
echo TodayWfp dev install failed with exit code %ERR%.
exit /b %ERR%
