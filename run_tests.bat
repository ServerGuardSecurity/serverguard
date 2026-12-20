@echo off
rem Runs the Python tests; see run_tests.ps1 for options and reports.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0run_tests.ps1" %*
exit /b %ERRORLEVEL%
