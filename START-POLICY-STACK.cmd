@echo off
setlocal
powershell -ExecutionPolicy Bypass -File "%~dp0scripts\packaging\Start-PolicyStack-Manual.ps1" -ShowPipeStatus %*
set ERR=%ERRORLEVEL%
if not "%ERR%"=="0" (
  echo.
  echo Policy stack start failed with exit code %ERR%.
)
exit /b %ERR%
