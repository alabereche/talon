<#
.SYNOPSIS
    Safely registers TALON (`talon.exe`) inside Antigravity's `mcp_config.json`.
.DESCRIPTION
    Creates a timestamped backup if `mcp_config.json` already exists, preserves all
    existing top-level keys and other MCP servers, merges the `talon` entry, validates
    the JSON output, and replaces the config file atomically.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$TalonExe = "",
    [ValidateSet("senior", "readonly", "permissive")]
    [string]$Policy = "senior",
    [switch]$InstallRule
)

$ErrorActionPreference = "Stop"

if (-not $TalonExe) {
    $distCandidates = @(Get-ChildItem -Path (Join-Path $PSScriptRoot "..\dist") -Filter "talon.exe" -Recurse -ErrorAction SilentlyContinue | Select-Object -ExpandProperty FullName)
    $candidates = @(
        (Join-Path $PSScriptRoot "talon.exe")
    ) + $distCandidates + @(
        (Join-Path $PSScriptRoot "..\target\release\talon.exe")
    )
    $TalonExe = $candidates | Where-Object { $_ -and (Test-Path $_) } | Select-Object -First 1
}

if (-not $TalonExe -or -not (Test-Path $TalonExe)) {
    Write-Host "[ERROR] Could not locate talon.exe. Run build-windows.bat first." -ForegroundColor Red
    exit 1
}

$TalonExe = (Resolve-Path $TalonExe).Path
$configDir = Join-Path $env:USERPROFILE ".gemini\config"
$configPath = Join-Path $configDir "mcp_config.json"

New-Item -ItemType Directory -Force -Path $configDir | Out-Null

$root = [ordered]@{}
$servers = [ordered]@{}
if (Test-Path $configPath) {
    $stamp = Get-Date -Format "yyyyMMdd-HHmmss"
    $backup = "$configPath.bak-$stamp"
    Copy-Item -Force $configPath $backup
    Write-Host "[OK] Backed up existing config to: $backup" -ForegroundColor DarkGray

    $raw = Get-Content -Raw -Encoding UTF8 $configPath
    if (-not [string]::IsNullOrWhiteSpace($raw)) {
        $parsed = $raw | ConvertFrom-Json
        foreach ($prop in $parsed.PSObject.Properties) {
            if ($prop.Name -eq "mcpServers" -and $prop.Value) {
                foreach ($srv in $prop.Value.PSObject.Properties) {
                    $servers[$srv.Name] = $srv.Value
                }
            } else {
                $root[$prop.Name] = $prop.Value
            }
        }
    }
}

$auditPath = Join-Path $configDir "talon_audit.jsonl"
$servers["talon"] = [ordered]@{
    command = $TalonExe
    args    = @("mcp", "--backend", "auto", "--policy", $Policy, "--audit-log", $auditPath)
    env     = [ordered]@{}
}
$root["mcpServers"] = $servers

$jsonOut = $root | ConvertTo-Json -Depth 12
# Verify serialized JSON parses cleanly before modifying the live file
$null = $jsonOut | ConvertFrom-Json

$tmpPath = "$configPath.tmp-$([Guid]::NewGuid().ToString('N').Substring(0, 8))"
try {
    [System.IO.File]::WriteAllText($tmpPath, $jsonOut, (New-Object System.Text.UTF8Encoding($false)))
    Move-Item -Force $tmpPath $configPath
} finally {
    if (Test-Path $tmpPath) { Remove-Item -Force -ErrorAction SilentlyContinue $tmpPath }
}

# Optionally install the TALON Operator Rule into ~/.gemini/config/rules/ when -InstallRule is passed.
$ruleInstalledPath = $null
if ($InstallRule) {
    $ruleCandidates = @(
        (Join-Path $PSScriptRoot "talon-operator-rule.md"),
        (Join-Path $PSScriptRoot "..\assets\talon-operator-rule.md")
    )
    $ruleSrc = $ruleCandidates | Where-Object { Test-Path $_ } | Select-Object -First 1
    if ($ruleSrc) {
        $rulesDir = Join-Path $configDir "rules"
        New-Item -ItemType Directory -Force -Path $rulesDir | Out-Null
        $ruleDst = Join-Path $rulesDir "talon-operator.md"
        Copy-Item -Force $ruleSrc $ruleDst
        $ruleInstalledPath = $ruleDst
    }
}

Write-Host ""
Write-Host "[SUCCESS] TALON is now registered in Antigravity MCP." -ForegroundColor Green
Write-Host "  Config : $configPath" -ForegroundColor White
Write-Host "  Binary : $TalonExe" -ForegroundColor White
Write-Host "  Policy : $Policy (Safety Firewall active)" -ForegroundColor White
Write-Host "  Audit  : $auditPath" -ForegroundColor White
if ($ruleInstalledPath) {
    Write-Host "  Rule   : $ruleInstalledPath" -ForegroundColor White
}
Write-Host ""
Write-Host "Restart Antigravity (or reload 'talon' in MCP Servers) to activate all 25 TALON tools." -ForegroundColor Cyan
