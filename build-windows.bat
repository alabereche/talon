@echo off
setlocal
title TALON - Windows x64 Builder
cd /d "%~dp0"
echo ========================================================================
echo   TALON -- Computer-Use MCP Server (Rust + C11)
echo   Launching Windows x64 Build ^& Packaging Pipeline...
echo ========================================================================
echo.
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\build-windows.ps1" %*
set EXITCODE=%ERRORLEVEL%
echo.
if %EXITCODE% EQU 0 (
    echo [SUCCESS] Build complete. Open the dist\ directory to run talon.exe.
) else (
    echo [ERROR] Build exited with code %EXITCODE%. See details above.
)
echo.
pause
exit /b %EXITCODE%
