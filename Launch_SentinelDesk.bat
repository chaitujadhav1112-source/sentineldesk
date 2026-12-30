@echo off
setlocal
set "NoDefaultCurrentDirectoryInExePath=1"
set "PYTHONHOME="
set "PYTHONSTARTUP="
set "PYTHONINSPECT="
set "PYTHONBREAKPOINT="
cd /d "%~dp0"
set "PYTHONPATH=%~dp0src"
where py >nul 2>&1
if not errorlevel 1 (
    py -3 -s -m sentineldesk gui
) else (
    python.exe -s -m sentineldesk gui
)
if errorlevel 1 pause
endlocal
