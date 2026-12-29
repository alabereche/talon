<#
.SYNOPSIS
    TALON v0.1.0 — Automated Production Windows x64 EXE Builder & Packager
.DESCRIPTION
    1. Automatically discovers Visual Studio Build Tools via vswhere.exe and imports
       vcvars64.bat (cl.exe, lib.exe, rc.exe) so C11 Native Vision + Multi-Res Icon +
       PerMonitorV2 DPI Manifest are compiled and embedded automatically.
    2. Verifies Rust/Cargo toolchain (zero external crates; builds 100% offline!).
    3. Compiles optimized release binary `talon.exe`, runs full verification suite,
       and packages a clean portable distribution folder `dist\TALON-v0.1.0-win64\`.
.PARAMETER SkipTests
    Skip `cargo test` for faster rebuilds.
.PARAMETER InstallMcp
    Automatically register TALON inside `%USERPROFILE%\.gemini\config\mcp_config.json`.
#>
[CmdletBinding()]
param(
    [switch]$SkipTests,
    [switch]$InstallMcp
)

$ErrorActionPreference = "Stop"
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
Set-Location $RepoRoot

function Write-Step([string]$Msg) {
    Write-Host ""
    Write-Host ">>> $Msg" -ForegroundColor Cyan
}

function Import-MsvcEnvironment {
    if (Get-Command cl.exe -ErrorAction SilentlyContinue) {
        Write-Host "[OK] MSVC cl.exe already active on PATH." -ForegroundColor Green
        return $true
    }

    $vswherePaths = @(
        "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe",
        "${env:ProgramFiles}\Microsoft Visual Studio\Installer\vswhere.exe"
    )
    $vswhere = $vswherePaths | Where-Object { Test-Path $_ } | Select-Object -First 1
    if (-not $vswhere) {
        Write-Host "[INFO] Visual Studio Build Tools not detected via vswhere.exe." -ForegroundColor Yellow
        Write-Host "       TALON will still compile cleanly using its pure-Rust vision engine." -ForegroundColor Yellow
        return $false
    }

    $installPath = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath 2>$null
    if (-not $installPath) {
        $installPath = & $vswhere -latest -products * -property installationPath 2>$null
    }
    if (-not $installPath) {
        return $false
    }

    $vcvars = Join-Path $installPath "VC\Auxiliary\Build\vcvars64.bat"
    if (-not (Test-Path $vcvars)) {
        return $false
    }

    Write-Host "[OK] Found Visual Studio at: $installPath" -ForegroundColor Green
    Write-Host "     Importing x64 MSVC toolchain (cl.exe, lib.exe, rc.exe)..." -ForegroundColor DarkGray
    $envLines = cmd.exe /c "`"$vcvars`" >nul 2>&1 && set"
    foreach ($line in $envLines) {
        if ($line -match "^([^=]+)=(.*)$") {
            [System.Environment]::SetEnvironmentVariable($Matches[1], $Matches[2], "Process")
        }
    }

    if (Get-Command cl.exe -ErrorAction SilentlyContinue) {
        Write-Host "[OK] Native C11 MSVC acceleration + Win32 .ico/.manifest embedding ENABLED!" -ForegroundColor Green
        return $true
    }
    return $false
}

Write-Host "========================================================================" -ForegroundColor Cyan
Write-Host "  TALON v0.1.0 -- Professional Windows x64 Release Pipeline" -ForegroundColor White
Write-Host "  Zero External Dependencies | Rust + C11 | PerMonitorV2 2K/4K Ready" -ForegroundColor DarkGray
Write-Host "========================================================================" -ForegroundColor Cyan

Write-Step "1/5 Checking Rust toolchain"
if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
    Write-Host "[ERROR] Rust (cargo) is not installed on this machine." -ForegroundColor Red
    Write-Host "        Install Rust from: https://win.rustup.rs/x86_64" -ForegroundColor Yellow
    Write-Host "        Then re-run build-windows.bat!" -ForegroundColor Yellow
    exit 1
}
$rustcVer = & rustc --version
$cargoVer = & cargo --version
Write-Host "[OK] $rustcVer | $cargoVer" -ForegroundColor Green

Write-Step "2/5 Detecting MSVC C11 & Win32 Resource Toolchain"
$hasMsvc = Import-MsvcEnvironment

Write-Step "3/5 Building optimized release binary (talon.exe)"
$env:RUSTFLAGS = "-D warnings"
& cargo build --release --bin talon
if ($LASTEXITCODE -ne 0) {
    throw "cargo build --release --bin talon failed with exit code $LASTEXITCODE"
}

$exePath = Join-Path $RepoRoot "target\release\talon.exe"
if (-not (Test-Path $exePath)) {
    throw "Expected binary not found at $exePath"
}
$exeSizeMb = [Math]::Round((Get-Item $exePath).Length / 1MB, 2)
Write-Host "[OK] Built $exePath ($exeSizeMb MB)" -ForegroundColor Green

Write-Step "4/5 Running verification & benchmarks"
if (-not $SkipTests) {
    & cargo test --workspace --release
    if ($LASTEXITCODE -ne 0) {
        throw "cargo test --workspace --release failed with exit code $LASTEXITCODE"
    }
}
& $exePath version
& $exePath demo --backend virtual
& $exePath bench

Write-Step "5/5 Packaging portable distribution (dist\TALON-v0.1.0-win64)"
$distDir = Join-Path $RepoRoot "dist\TALON-v0.1.0-win64"
New-Item -ItemType Directory -Force -Path $distDir | Out-Null

$distExe = Join-Path $distDir "talon.exe"
$oldExe = Join-Path $distDir "talon.exe.old"
if (Test-Path $oldExe) {
    Remove-Item -Force $oldExe -ErrorAction SilentlyContinue
}
try {
    Copy-Item -Force $exePath $distExe -ErrorAction Stop
} catch [System.IO.IOException] {
    Write-Host "[INFO] Existing talon.exe is in use; rotating to talon.exe.old for seamless upgrade..." -ForegroundColor Yellow
    Move-Item -Force $distExe $oldExe
    Copy-Item -Force $exePath $distExe
}
Copy-Item -Force (Join-Path $RepoRoot "README.md") (Join-Path $distDir "README.md")
if (Test-Path (Join-Path $RepoRoot "assets\talon.ico")) {
    Copy-Item -Force (Join-Path $RepoRoot "assets\talon.ico") (Join-Path $distDir "talon.ico")
}
if (Test-Path (Join-Path $RepoRoot "assets\talon.png")) {
    Copy-Item -Force (Join-Path $RepoRoot "assets\talon.png") (Join-Path $distDir "talon.png")
}
if (Test-Path (Join-Path $RepoRoot "assets\talon-operator-rule.md")) {
    Copy-Item -Force (Join-Path $RepoRoot "assets\talon-operator-rule.md") (Join-Path $distDir "talon-operator-rule.md")
}
Copy-Item -Force (Join-Path $RepoRoot "scripts\install-antigravity-mcp.ps1") (Join-Path $distDir "install-antigravity-mcp.ps1")

$distExe = (Join-Path $distDir "talon.exe")
$escapedExe = $distExe.Replace("\", "\\")

# Write pre-configured Antigravity mcp_config.json snippet
@"
{
  "mcpServers": {
    "talon": {
      "command": "$escapedExe",
      "args": ["mcp", "--backend", "auto", "--policy", "senior"]
    }
  }
}
"@ | Set-Content -Encoding UTF8 (Join-Path $distDir "antigravity-mcp-config.json")

# Write 1-click Mission Control launcher
@"
@echo off
title TALON Mission Control Studio
cd /d "%~dp0"
start "" "http://127.0.0.1:7788/"
"%~dp0talon.exe" serve --backend auto --policy senior --host 127.0.0.1 --port 7788 --audit-log "%~dp0talon_audit.jsonl"
pause
"@ | Set-Content -Encoding ASCII (Join-Path $distDir "Start-Mission-Control.bat")

# Write 1-click Antigravity MCP installer wrapper
@"
@echo off
title TALON - Connect to Antigravity MCP
cd /d "%~dp0"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0install-antigravity-mcp.ps1" -TalonExe "%~dp0talon.exe"
pause
"@ | Set-Content -Encoding ASCII (Join-Path $distDir "Install-Antigravity-MCP.bat")

# Also generate a clean release ZIP of the portable Windows bundle
$distZip = Join-Path $RepoRoot "dist\TALON-v0.1.0-win64.zip"
if (Test-Path $distZip) { Remove-Item -Force $distZip }
$zipItems = Get-ChildItem -Path $distDir -File | Where-Object { $_.Extension -ne ".old" } | Select-Object -ExpandProperty FullName
Compress-Archive -Path $zipItems -DestinationPath $distZip -CompressionLevel Optimal

Write-Host ""
Write-Host "========================================================================" -ForegroundColor Green
Write-Host "  TALON WINDOWS BUILD COMPLETE!" -ForegroundColor Green
Write-Host "  Executable : $distExe ($exeSizeMb MB)" -ForegroundColor White
Write-Host "  Bundle ZIP : $distZip" -ForegroundColor White
Write-Host "  C11 Native : $hasMsvc" -ForegroundColor White
Write-Host "  Next Steps :" -ForegroundColor Cyan
Write-Host "    1) Double-click 'Start-Mission-Control.bat' to launch the Live HUD" -ForegroundColor White
Write-Host "    2) Double-click 'Install-Antigravity-MCP.bat' to wire Antigravity!" -ForegroundColor White
Write-Host "========================================================================" -ForegroundColor Green

if ($InstallMcp) {
    & (Join-Path $distDir "install-antigravity-mcp.ps1") -TalonExe $distExe
}
