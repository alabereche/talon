@echo off
setlocal
title TALON v0.1.0 - Professional Windows x64 EXE Builder
cd /d "%~dp0"
echo ========================================================================
echo   TALON v0.1.0 -- Universal Computer-Use MCP Engine (Rust + C11)
echo   Launching Automated Windows x64 Build ^& Packaging Pipeline...
echo ========================================================================
echo.
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\build-windows.ps1" %*
set EXITCODE=%ERRORLEVEL%
echo.
if %EXITCODE% EQU 0 (
    echo [SUCCESS] Build complete! Open dist\TALON-v0.1.0-win64\ to run talon.exe.
) else (
    echo [ERROR] Build exited with code %EXITCODE%. See details above.
)
echo.
pause
exit /b %EXITCODE%
