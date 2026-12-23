@echo off
rem Lint, format, dependency, type, C++ warning checks and tests; see tools\check_quality.ps1.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0tools\check_quality.ps1" %*
exit /b %ERRORLEVEL%
