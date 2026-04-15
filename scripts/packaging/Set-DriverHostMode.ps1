param(
    [Parameter(Mandatory = $true)]
    [ValidateSet("status", "enable-no-restart", "restore-no-restart")]
    [string]$Action
)

$ErrorActionPreference = "Stop"

$programDataDir = Join-Path $env:ProgramData "TodayClient"
$statePath = Join-Path $programDataDir "driver-host-mode-state.json"
$features = @(
    "Microsoft-Hyper-V-All"
)
$registrySpecs = @(
    @{
        Path = "HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard"
        Name = "EnableVirtualizationBasedSecurity"
    },
    @{
        Path = "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa"
        Name = "LsaCfgFlags"
    },
    @{
        Path = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeviceGuard"
        Name = "EnableVirtualizationBasedSecurity"
    },
    @{
        Path = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeviceGuard"
        Name = "LsaCfgFlags"
    }
)

function Ensure-Administrator {
    $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw "Driver host mode changes require an elevated PowerShell session."
    }
}

function Invoke-BcdEdit {
    param([string[]]$Arguments)

    & bcdedit @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "bcdedit $($Arguments -join ' ') failed with exit code $LASTEXITCODE"
    }
}

function Ensure-StateDirectory {
    New-Item -ItemType Directory -Force -Path $programDataDir | Out-Null
}

function Try-InvokeBcdEdit {
    param([string[]]$Arguments)

    try {
        Invoke-BcdEdit -Arguments $Arguments
        return $true
    } catch {
        Write-Warning $_.Exception.Message
        return $false
    }
}

function Get-BcdSetting {
    param([string]$Name)

    $output = & bcdedit /enum "{current}" 2>$null
    if ($LASTEXITCODE -ne 0) {
        return $null
    }

    $match = $output | Select-String -Pattern ("^\s*" + [regex]::Escape($Name) + "\s+(.+)$") | Select-Object -First 1
    if (-not $match) {
        return $null
    }

    return $match.Matches[0].Groups[1].Value.Trim()
}

function Get-OptionalFeatureStatus {
    param([string]$FeatureName)

    try {
        $item = Get-WindowsOptionalFeature -Online -FeatureName $FeatureName
        return $item.State.ToString()
    } catch {
        return "Unknown"
    }
}

function Get-DeviceGuardSummary {
    try {
        $item = Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard
        return [pscustomobject]@{
            virtualizationBasedSecurityStatus = $item.VirtualizationBasedSecurityStatus
            codeIntegrityPolicyEnforcementStatus = $item.CodeIntegrityPolicyEnforcementStatus
            usermodeCodeIntegrityPolicyEnforcementStatus = $item.UsermodeCodeIntegrityPolicyEnforcementStatus
        }
    } catch {
        return [pscustomobject]@{
            virtualizationBasedSecurityStatus = $null
            codeIntegrityPolicyEnforcementStatus = $null
            usermodeCodeIntegrityPolicyEnforcementStatus = $null
        }
    }
}

function Get-RegistryValueSnapshot {
    param(
        [string]$Path,
        [string]$Name
    )

    $item = Get-ItemProperty -Path $Path -ErrorAction SilentlyContinue
    if (-not $item) {
        return [pscustomobject]@{
            path = $Path
            name = $Name
            key_exists = $false
            value_exists = $false
            value = $null
        }
    }

    $value = $item.PSObject.Properties[$Name]
    if (-not $value) {
        return [pscustomobject]@{
            path = $Path
            name = $Name
            key_exists = $true
            value_exists = $false
            value = $null
        }
    }

    return [pscustomobject]@{
        path = $Path
        name = $Name
        key_exists = $true
        value_exists = $true
        value = $value.Value
    }
}

function Save-HostModeState {
    Ensure-StateDirectory

    $featureStates = @{}
    foreach ($feature in $features) {
        $featureStates[$feature] = Get-OptionalFeatureStatus -FeatureName $feature
    }

    $registry = @()
    foreach ($spec in $registrySpecs) {
        $registry += Get-RegistryValueSnapshot -Path $spec.Path -Name $spec.Name
    }

    $payload = [pscustomobject]@{
        saved_at = (Get-Date).ToString("o")
        bcd = [pscustomobject]@{
            hypervisorlaunchtype = Get-BcdSetting -Name "hypervisorlaunchtype"
            vsmlaunchtype = Get-BcdSetting -Name "vsmlaunchtype"
            testsigning = Get-BcdSetting -Name "testsigning"
        }
        features = $featureStates
        registry = $registry
    }

    $payload | ConvertTo-Json -Depth 8 | Set-Content -Path $statePath -Encoding UTF8
}

function Load-HostModeState {
    if (-not (Test-Path $statePath)) {
        return $null
    }

    return Get-Content -Path $statePath -Raw | ConvertFrom-Json
}

function Set-RegistryValueDword {
    param(
        [string]$Path,
        [string]$Name,
        [UInt32]$Value
    )

    if (-not (Test-Path $Path)) {
        New-Item -Path $Path -Force | Out-Null
    }
    New-ItemProperty -Path $Path -Name $Name -Value $Value -PropertyType DWord -Force | Out-Null
}

function Restore-RegistryValueFromState {
    param($Entry)

    if (-not $Entry) {
        return
    }

    if (-not $Entry.key_exists) {
        return
    }

    if (-not (Test-Path $Entry.path)) {
        New-Item -Path $Entry.path -Force | Out-Null
    }

    if ($Entry.value_exists) {
        New-ItemProperty -Path $Entry.path -Name $Entry.name -Value ([UInt32]$Entry.value) -PropertyType DWord -Force | Out-Null
    } else {
        Remove-ItemProperty -Path $Entry.path -Name $Entry.name -ErrorAction SilentlyContinue
    }
}

function Get-HostModeStatus {
    $featureStates = @{}
    foreach ($feature in $features) {
        $featureStates[$feature] = Get-OptionalFeatureStatus -FeatureName $feature
    }

    [pscustomobject]@{
        hypervisorlaunchtype = Get-BcdSetting -Name "hypervisorlaunchtype"
        vsmlaunchtype = Get-BcdSetting -Name "vsmlaunchtype"
        testsigning = Get-BcdSetting -Name "testsigning"
        features = $featureStates
        deviceGuard = Get-DeviceGuardSummary
    }
}

function Set-DriverHostMode {
    Ensure-Administrator
    Save-HostModeState

    Invoke-BcdEdit -Arguments @("/set", "{current}", "hypervisorlaunchtype", "off")
    Try-InvokeBcdEdit -Arguments @("/set", "{current}", "vsmlaunchtype", "off") | Out-Null

    Set-RegistryValueDword -Path "HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard" -Name "EnableVirtualizationBasedSecurity" -Value 0
    Set-RegistryValueDword -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -Name "LsaCfgFlags" -Value 0
    Set-RegistryValueDword -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeviceGuard" -Name "EnableVirtualizationBasedSecurity" -Value 0
    Set-RegistryValueDword -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeviceGuard" -Name "LsaCfgFlags" -Value 0

    foreach ($feature in $features) {
        Disable-WindowsOptionalFeature -Online -FeatureName $feature -NoRestart | Out-Null
    }

    Get-HostModeStatus | ConvertTo-Json -Depth 6
}

function Restore-HostDefaults {
    Ensure-Administrator

    $state = Load-HostModeState

    if ($state -and $state.bcd.hypervisorlaunchtype) {
        Invoke-BcdEdit -Arguments @("/set", "{current}", "hypervisorlaunchtype", $state.bcd.hypervisorlaunchtype)
    } else {
        Invoke-BcdEdit -Arguments @("/set", "{current}", "hypervisorlaunchtype", "auto")
    }
    if ($state -and $null -ne $state.bcd.vsmlaunchtype -and $state.bcd.vsmlaunchtype -ne "") {
        Try-InvokeBcdEdit -Arguments @("/set", "{current}", "vsmlaunchtype", $state.bcd.vsmlaunchtype) | Out-Null
    } else {
        Try-InvokeBcdEdit -Arguments @("/deletevalue", "{current}", "vsmlaunchtype") | Out-Null
    }

    foreach ($feature in $features) {
        $desiredState = if ($state) { $state.features.$feature } else { "Enabled" }
        if ($desiredState -eq "Disabled") {
            Disable-WindowsOptionalFeature -Online -FeatureName $feature -NoRestart | Out-Null
        } else {
            Enable-WindowsOptionalFeature -Online -FeatureName $feature -All -NoRestart | Out-Null
        }
    }

    if ($state) {
        foreach ($entry in $state.registry) {
            Restore-RegistryValueFromState -Entry $entry
        }
    }

    Get-HostModeStatus | ConvertTo-Json -Depth 6
}

switch ($Action) {
    "status" {
        Get-HostModeStatus | ConvertTo-Json -Depth 6
    }
    "enable-no-restart" {
        Set-DriverHostMode
    }
    "restore-no-restart" {
        Restore-HostDefaults
    }
}
