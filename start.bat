@echo off
rem LiveSentinel launcher - prefers py launcher, falls back to python on PATH
setlocal
cd /d "%~dp0"
where py >nul 2>nul && (start "" py -3 "%~dp0sentinel.py") || (start "" python "%~dp0sentinel.py")
endlocal
