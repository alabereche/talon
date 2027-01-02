<#
.SYNOPSIS
    Installer for TALON on Windows x64.
.DESCRIPTION
    Downloads the requested TALON Windows x64 release from GitHub, verifies its SHA-256
    checksum fail-closed against SHA256SUMS.txt, extracts it to %LOCALAPPDATA%\TALON
    (no admin required), adds it to the user PATH (preserving REG_EXPAND_SZ entries),
    and optionally registers the `talon` MCP server in Antigravity if present.
.EXAMPLE
    irm https://raw.githubusercontent.com/alabereche/talon/main/scripts/install.ps1 | iex
#>
[CmdletBinding()]
param(
    [string]$Repo = "alabereche/talon",
    [string]$Version = "latest",
    [string]$InstallDir = "",
    [ValidateSet("senior", "readonly", "permissive")]
    [string]$Policy = "senior",
    [switch]$SkipPath,
    [switch]$SkipMcp
)

$ErrorActionPreference = "Stop"

if ($Repo -notmatch '^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$') {
    throw "Invalid Repo '$Repo' (expected owner/repo)."
}

if (-not $InstallDir) {
    $InstallDir = Join-Path $env:LOCALAPPDATA "TALON"
}

Write-Host "TALON Installer (Windows x64)" -ForegroundColor Cyan
Write-Host "  Repository : https://github.com/$Repo" -ForegroundColor Gray
Write-Host "  Target dir : $InstallDir" -ForegroundColor Gray

# Ensure TLS 1.2+ without disabling newer TLS versions
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

$apiUrl = if ($Version -eq "latest") {
    "https://api.github.com/repos/$Repo/releases/latest"
} else {
    "https://api.github.com/repos/$Repo/releases/tags/$Version"
}

$headers = @{ "User-Agent" = "talon-installer" }
try {
    $release = Invoke-RestMethod -Uri $apiUrl -Headers $headers -TimeoutSec 30
} catch {
    Write-Host ""
    Write-Host "[ERROR] Could not fetch release metadata from $apiUrl" -ForegroundColor Red
    Write-Host "        If no GitHub Release is published yet, clone and build locally:" -ForegroundColor Yellow
    Write-Host "        git clone https://github.com/$Repo.git && cd talon && .\build-windows.bat" -ForegroundColor White
    exit 1
}

$expectedUrlPrefix = "https://github.com/$Repo/releases/download/"
$zipAsset = $release.assets | Where-Object {
    $_.name -like "TALON-*-win64.zip" -and $_.browser_download_url -like "$expectedUrlPrefix*"
} | Select-Object -First 1
if (-not $zipAsset) {
    Write-Host "[ERROR] Release '$($release.tag_name)' does not contain a valid TALON-*-win64.zip asset." -ForegroundColor Red
    exit 1
}

$sumAsset = $release.assets | Where-Object {
    $_.name -eq "SHA256SUMS.txt" -and $_.browser_download_url -like "$expectedUrlPrefix*"
} | Select-Object -First 1
if (-not $sumAsset) {
    Write-Host "[ERROR] Release '$($release.tag_name)' is missing SHA256SUMS.txt; refusing unverified installation." -ForegroundColor Red
    exit 1
}

$tmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("talon-install-" + [Guid]::NewGuid().ToString("N").Substring(0, 8))
New-Item -ItemType Directory -Force -Path $tmpDir | Out-Null

try {
    $zipPath = Join-Path $tmpDir $zipAsset.name
    Write-Host "Downloading $($zipAsset.name) ($($release.tag_name))..." -ForegroundColor Cyan
    Invoke-WebRequest -Uri $zipAsset.browser_download_url -OutFile $zipPath -Headers $headers -UseBasicParsing

    $sumPath = Join-Path $tmpDir "SHA256SUMS.txt"
    Invoke-WebRequest -Uri $sumAsset.browser_download_url -OutFile $sumPath -Headers $headers -UseBasicParsing

    $escapedName = [regex]::Escape($zipAsset.name)
    $pattern = "^\s*([0-9a-fA-F]{64})\s+\*?$escapedName\s*$"
    $expectedHash = $null
    foreach ($line in (Get-Content -Path $sumPath)) {
        if ($line -match $pattern) {
            $expectedHash = $Matches[1].ToLower()
            break
        }
    }
    if (-not $expectedHash) {
        throw "SHA256SUMS.txt does not contain a valid SHA-256 entry for $($zipAsset.name)."
    }

    $actualHash = (Get-FileHash -Algorithm SHA256 $zipPath).Hash.ToLower()
    if ($actualHash -ne $expectedHash) {
        throw "SHA-256 mismatch for $($zipAsset.name)! Expected $expectedHash, got $actualHash"
    }
    Write-Host "[OK] SHA-256 verified: $actualHash" -ForegroundColor Green

    $extractDir = Join-Path $tmpDir "extracted"
    Expand-Archive -Path $zipPath -DestinationPath $extractDir -Force

    # Handle either flat archive or single nested folder inside the zip.
    $exeFound = Get-ChildItem -Path $extractDir -Filter "talon.exe" -Recurse | Select-Object -First 1
    if (-not $exeFound) {
        throw "talon.exe not found inside $($zipAsset.name)"
    }
    $sourceRoot = $exeFound.Directory.FullName

    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null

    # Rotate running talon.exe cleanly if upgrading in-place.
    $destExe = Join-Path $InstallDir "talon.exe"
    if (Test-Path $destExe) {
        $oldExe = Join-Path $InstallDir "talon.exe.old"
        Remove-Item -Force -ErrorAction SilentlyContinue $oldExe
        try {
            Move-Item -Force $destExe $oldExe -ErrorAction Stop
        } catch {
            # Will overwrite directly if not locked.
        }
    }

    Copy-Item -Path (Join-Path $sourceRoot "*") -Destination $InstallDir -Recurse -Force
    Write-Host "[OK] Installed talon.exe to $destExe" -ForegroundColor Green

    if (-not $SkipPath) {
        $envKey = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey("Environment", $true)
        try {
            $rawPath = $envKey.GetValue("Path", "", [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            $parts = if ($rawPath) { $rawPath -split ";" | Where-Object { $_ -ne "" } } else { @() }
            if ($parts -notcontains $InstallDir) {
                $newPath = ($parts + $InstallDir) -join ";"
                $envKey.SetValue("Path", $newPath, [Microsoft.Win32.RegistryValueKind]::ExpandString)
                Write-Host "[OK] Added $InstallDir to User PATH (restart terminal to use 'talon' globally)" -ForegroundColor Green
            }
        } finally {
            if ($envKey) { $envKey.Dispose() }
        }
    }

    if (-not $SkipMcp) {
        $antigravityDir = Join-Path $env:USERPROFILE ".gemini"
        $mcpInstaller = Join-Path $InstallDir "install-antigravity-mcp.ps1"
        if ((Test-Path $antigravityDir) -and (Test-Path $mcpInstaller)) {
            Write-Host "Registering TALON in Antigravity MCP config..." -ForegroundColor Cyan
            & powershell -NoProfile -ExecutionPolicy Bypass -File $mcpInstaller -TalonExe $destExe -Policy $Policy
        } else {
            Write-Host ""
            Write-Host "To connect TALON to Antigravity, Claude Desktop, Cursor, or VS Code:" -ForegroundColor Cyan
            Write-Host "  Run: & `"$destExe`" init-mcp" -ForegroundColor White
        }
    }

    Write-Host ""
    Write-Host "Installation complete. Version:" -ForegroundColor Green
    & $destExe version
}
finally {
    Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $tmpDir
}
