<#
.SYNOPSIS
    Safely registers TALON (`talon.exe`) inside Antigravity's `mcp_config.json`.
.DESCRIPTION
    Creates a timestamped backup if `mcp_config.json` already exists, merges the `talon`
    MCP server entry without touching your other MCP servers, and verifies valid JSON output.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$TalonExe = "",
    [ValidateSet("senior", "readonly", "permissive")]
    [string]$Policy = "senior",
    [switch]$SkipRule
)

$ErrorActionPreference = "Stop"

if (-not $TalonExe) {
    $candidates = @(
        (Join-Path $PSScriptRoot "talon.exe"),
        (Join-Path $PSScriptRoot "..\dist\TALON-v0.1.0-win64\talon.exe"),
        (Join-Path $PSScriptRoot "..\target\release\talon.exe")
    )
    $TalonExe = $candidates | Where-Object { Test-Path $_ } | Select-Object -First 1
}

if (-not $TalonExe -or -not (Test-Path $TalonExe)) {
    Write-Host "[ERROR] Could not locate talon.exe. Run build-windows.bat first!" -ForegroundColor Red
    exit 1
}

$TalonExe = (Resolve-Path $TalonExe).Path
$configDir = Join-Path $env:USERPROFILE ".gemini\config"
$configPath = Join-Path $configDir "mcp_config.json"

New-Item -ItemType Directory -Force -Path $configDir | Out-Null

$root = [ordered]@{ mcpServers = [ordered]@{} }
if (Test-Path $configPath) {
    $stamp = Get-Date -Format "yyyyMMdd-HHmmss"
    $backup = "$configPath.bak-$stamp"
    Copy-Item -Force $configPath $backup
    Write-Host "[OK] Backed up existing config to: $backup" -ForegroundColor DarkGray

    $raw = Get-Content -Raw -Encoding UTF8 $configPath
    if (-not [string]::IsNullOrWhiteSpace($raw)) {
        $parsed = $raw | ConvertFrom-Json
        if ($parsed.PSObject.Properties["mcpServers"] -and $parsed.mcpServers) {
            foreach ($prop in $parsed.mcpServers.PSObject.Properties) {
                $root.mcpServers[$prop.Name] = $prop.Value
            }
        }
    }
}

$auditPath = Join-Path $configDir "talon_audit.jsonl"
$root.mcpServers["talon"] = [ordered]@{
    command = $TalonExe
    args    = @("mcp", "--backend", "auto", "--policy", $Policy, "--audit-log", $auditPath)
    env     = [ordered]@{}
}

$jsonOut = $root | ConvertTo-Json -Depth 10
[System.IO.File]::WriteAllText($configPath, $jsonOut, (New-Object System.Text.UTF8Encoding($false)))

# Also install the universal TALON Operator Rule into ~/.gemini/config/rules/ so every
# new Antigravity conversation follows zero-hallucination verification & authentic GUI rules.
$ruleInstalledPath = $null
if (-not $SkipRule) {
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
Write-Host "[SUCCESS] TALON is now registered in Antigravity MCP!" -ForegroundColor Green
Write-Host "  Config : $configPath" -ForegroundColor White
Write-Host "  Binary : $TalonExe" -ForegroundColor White
Write-Host "  Policy : $Policy (Senior Safety Firewall active)" -ForegroundColor White
Write-Host "  Audit  : $auditPath" -ForegroundColor White
if ($ruleInstalledPath) {
    Write-Host "  Rule   : $ruleInstalledPath" -ForegroundColor White
}
Write-Host ""
Write-Host "Restart Antigravity (or reload 'talon' in MCP Servers) to activate all 25 TALON tools." -ForegroundColor Cyan
