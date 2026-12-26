<#
.SYNOPSIS
    Adds (or removes) Microsoft Defender exclusions for Warrped.

.DESCRIPTION
    Warrped injects a small native DLL into processes whose app rule is
    via_warp (socket tunnel). Some Defender builds flag such behaviour
    heuristically. This script adds narrowly scoped exclusions:

      * paths: the installed app folder and the Warrped data folder
               (+ optionally build output folders with -IncludeBuild);
      * processes: Warrped.exe, WarrpedCLI.exe.

    Requires an elevated PowerShell session and Microsoft Defender
    (Add-MpPreference / Remove-MpPreference cmdlets). Without Defender the
    script changes nothing and exits with code 2.
    Use -DryRun to only print what would be changed.

.PARAMETER IncludeBuild
    Also exclude build output: assets\tunnel, dist and release-* folders.

.PARAMETER Remove
    Remove exactly these exclusions (other exclusions are never touched).

.PARAMETER Status
    Print current Defender exclusions and whether Warrped entries are present.

.PARAMETER DryRun
    Print planned actions without calling Defender cmdlets (works without Defender).
#>
[CmdletBinding()]
param(
    [string]$InstallDir = (Join-Path $env:LOCALAPPDATA 'Programs\Warrped'),
    [string]$DataDir = (Join-Path $env:LOCALAPPDATA 'Warrped'),

    [switch]$IncludeBuild,
    [switch]$Remove,
    [switch]$Status,
    [switch]$DryRun
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$RepoRoot = Split-Path -Parent $PSScriptRoot
$Processes = @('Warrped.exe', 'WarrpedCLI.exe')

function Write-Line {
    param([string]$Message)
    Write-Host "[defender] $Message"
}

function Test-IsAdmin {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-PlannedPaths {
    $list = New-Object 'System.Collections.Generic.List[string]'
    foreach ($p in @($InstallDir, $DataDir)) {
        if (-not [string]::IsNullOrWhiteSpace($p)) {
            $full = [Environment]::ExpandEnvironmentVariables($p).TrimEnd('\')
            if (-not $list.Contains($full)) { $list.Add($full) }
        }
    }
    if ($IncludeBuild) {
        $buildDirs = @(
            (Join-Path $RepoRoot 'assets\tunnel'),
            (Join-Path $RepoRoot 'dist')
        )
        foreach ($dir in $buildDirs) {
            if (Test-Path -LiteralPath $dir) {
                $full = (Resolve-Path -LiteralPath $dir).Path.TrimEnd('\')
                if (-not $list.Contains($full)) { $list.Add($full) }
            }
        }
        $releases = @(Get-ChildItem -LiteralPath $RepoRoot -Directory -Filter 'release-*' -ErrorAction SilentlyContinue)
        foreach ($rel in $releases) {
            $full = $rel.FullName.TrimEnd('\')
            if (-not $list.Contains($full)) { $list.Add($full) }
        }
    }
    return @($list)
}

$plannedPaths = @(Get-PlannedPaths)
$hasDefender = [bool](Get-Command Add-MpPreference -ErrorAction SilentlyContinue) -and
               [bool](Get-Command Get-MpPreference -ErrorAction SilentlyContinue)
$service = Get-Service -Name WinDefend -ErrorAction SilentlyContinue

# Status mode: print what Defender currently knows, when available.
if ($Status) {
    Write-Line "Planned path exclusions:"
    foreach ($p in $plannedPaths) { Write-Line "  path: $p" }
    foreach ($p in $Processes) { Write-Line "  process: $p" }
    if (-not $hasDefender) {
        Write-Line 'Microsoft Defender cmdlets are not available on this system (Get-MpPreference / Add-MpPreference not found).'
        exit 2
    }
    $pref = Get-MpPreference
    $currentPaths = @($pref.ExclusionPath)
    $currentProcs = @($pref.ExclusionProcess)
    Write-Line 'Current Defender path exclusions:'
    if ($currentPaths.Count -eq 0) { Write-Line '  (none)' } else { foreach ($p in $currentPaths) { Write-Line "  $p" } }
    Write-Line 'Current Defender process exclusions:'
    if ($currentProcs.Count -eq 0) { Write-Line '  (none)' } else { foreach ($p in $currentProcs) { Write-Line "  $p" } }
    exit 0
}

if ($DryRun) {
    Write-Line ("Dry run: would {0} exclusions:" -f $(if ($Remove) { 'remove' } else { 'add' }))
    foreach ($p in $plannedPaths) { Write-Line "  path: $p" }
    foreach ($p in $Processes) { Write-Line "  process: $p" }
    if (-not $hasDefender) { Write-Line 'Note: Microsoft Defender cmdlets are not available on this machine; real run would exit 2 without changes.' }
    if (-not (Test-IsAdmin)) { Write-Line 'Note: current session is not elevated; real run would require an administrator PowerShell.' }
    exit 0
}

if (-not $hasDefender) {
    Write-Line 'Microsoft Defender cmdlets are not available on this system (Get-MpPreference / Add-MpPreference not found).'
    Write-Line 'Nothing was changed. Install/enable Microsoft Defender or add exclusions manually in Windows Security.'
    exit 2
}

if (-not (Test-IsAdmin)) {
    Write-Line 'Administrator rights are required. Open PowerShell as Administrator and run this script again.'
    exit 3
}

$pref = Get-MpPreference
$currentPaths = @($pref.ExclusionPath)
$currentProcs = @($pref.ExclusionProcess)

if ($Remove) {
    $pathsToRemove = @($plannedPaths | Where-Object { $currentPaths -contains $_ })
    $procsToRemove = @($Processes | Where-Object { $currentProcs -contains $_ })
    if ($pathsToRemove.Count -eq 0 -and $procsToRemove.Count -eq 0) {
        Write-Line 'No matching Warrped exclusions were present; nothing to remove.'
        exit 0
    }
    if ($pathsToRemove.Count -gt 0) {
        Remove-MpPreference -ExclusionPath $pathsToRemove
        foreach ($p in $pathsToRemove) { Write-Line "removed path: $p" }
    }
    if ($procsToRemove.Count -gt 0) {
        Remove-MpPreference -ExclusionProcess $procsToRemove
        foreach ($p in $procsToRemove) { Write-Line "removed process: $p" }
    }
    exit 0
}

# Add mode.
$pathsToAdd = @($plannedPaths | Where-Object { $currentPaths -notcontains $_ })
$procsToAdd = @($Processes | Where-Object { $currentProcs -notcontains $_ })

if ($pathsToAdd.Count -eq 0 -and $procsToAdd.Count -eq 0) {
    Write-Line 'Warrped exclusions are already present; nothing to add.'
    exit 0
}
if ($pathsToAdd.Count -gt 0) {
    Add-MpPreference -ExclusionPath $pathsToAdd
    foreach ($p in $pathsToAdd) { Write-Line "added path: $p" }
}
if ($procsToAdd.Count -gt 0) {
    Add-MpPreference -ExclusionProcess $procsToAdd
    foreach ($p in $procsToAdd) { Write-Line "added process: $p" }
}
Write-Line 'Done. Use -Remove to undo these exclusions.'
exit 0
