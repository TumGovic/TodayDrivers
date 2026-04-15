param(
    [switch]$ShowPipeStatus
)

$ErrorActionPreference = "Stop"

function Test-IsAdmin {
    $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-ServiceStateName {
    param([Parameter(Mandatory = $true)][string]$Name)

    $svc = Get-Service -Name $Name -ErrorAction SilentlyContinue
    if ($null -eq $svc) {
        return "NotInstalled"
    }

    return $svc.Status.ToString()
}

function Assert-ServiceNotPending {
    param([Parameter(Mandatory = $true)][string]$Name)

    $state = Get-ServiceStateName -Name $Name
    if ($state -eq "StartPending" -or $state -eq "StopPending") {
        throw "Service '$Name' is in '$state'. Wait for it to settle or reboot Windows before retrying."
    }
}

if (-not (Test-IsAdmin)) {
    throw "Run this script from elevated PowerShell (Run as Administrator)."
}

$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$policyScriptPath = Join-Path $root "scripts\packaging\Invoke-PolicyService.ps1"
$policySvc = "TodayPolicySvc"
$todayWfp = "TodayWfp"

Write-Host "[1/4] Validate driver/service state"
Assert-ServiceNotPending -Name $todayWfp
Assert-ServiceNotPending -Name $policySvc

if ((Get-ServiceStateName -Name $todayWfp) -ne "Running") {
    throw "TodayWfp must already be running. This script starts only the user-mode stack."
}

Write-Host "[2/4] Install policy service if needed"
if ((Get-ServiceStateName -Name $policySvc) -eq "NotInstalled") {
    & powershell -ExecutionPolicy Bypass -File $policyScriptPath -Action install
    if ($LASTEXITCODE -ne 0) {
        throw "Invoke-PolicyService install failed with exit code $LASTEXITCODE"
    }
}

Write-Host "[3/4] Start policy stack without touching the driver"
$startArgs = @("-Action", "start", "-RequireRunningDriver")
& powershell -ExecutionPolicy Bypass -File $policyScriptPath @startArgs
if ($LASTEXITCODE -ne 0) {
    throw "Invoke-PolicyService start failed with exit code $LASTEXITCODE"
}

if ($ShowPipeStatus) {
    Write-Host "[4/4] Pipe status"
    & powershell -ExecutionPolicy Bypass -File $policyScriptPath -Action pipe-status
    if ($LASTEXITCODE -ne 0) {
        throw "Invoke-PolicyService pipe-status failed with exit code $LASTEXITCODE"
    }
} else {
    Write-Host "[4/4] Done"
}
