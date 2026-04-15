param(
    [Parameter(Mandatory = $true)]
    [ValidateSet("install", "start", "stop", "remove", "status", "pipe-status", "pipe-wfp-status", "pipe-apply-wfp-baseline", "pipe-remove-wfp-baseline", "pipe-get-redir-config", "pipe-apply-redir-config", "pipe-start-redir", "pipe-stop-redir", "pipe-restart-redir", "pipe-reload-redir", "pipe-start-singbox", "pipe-stop-singbox", "pipe-restart-singbox")]
    [string]$Action,

    [ValidateSet("debug", "release")]
    [string]$Configuration = "debug",

    [string]$ConfigListen,
    [string]$ConfigDefaultSocks5,
    [switch]$ClearConfigDefaultSocks5,
    [UInt64]$ConfigConnectTimeoutMs,
    [UInt64]$ConfigHeaderTimeoutMs,
    [switch]$RequireRunningDriver
)

$ErrorActionPreference = "Stop"

$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$manifestPath = Join-Path $root "native\today-policy-svc\Cargo.toml"
$redirManifestPath = Join-Path $root "native\today-redir\Cargo.toml"
$targetDir = Join-Path $root ("native\today-policy-svc\target\" + $Configuration)
$redirTargetDir = Join-Path $root ("native\today-redir\target\" + $Configuration)
$singboxResourcePath = Join-Path $root "src-tauri\resources\sing-box.exe"
$exePath = Join-Path $targetDir "today-policy-svc.exe"
$redirExePath = Join-Path $redirTargetDir "today-redir.exe"
$coLocatedSingboxPath = Join-Path $targetDir "sing-box.exe"
$serviceName = "TodayPolicySvc"
$displayName = "TodayClient Policy Service"

function Ensure-Binary {
    $coLocatedRedirPath = Join-Path $targetDir "today-redir.exe"

    $args = @("build", "--manifest-path", $manifestPath)
    if ($Configuration -eq "release") {
        $args += "--release"
    }
    cargo @args
    if ($LASTEXITCODE -ne 0) {
        throw "cargo build failed"
    }

    $redirArgs = @("build", "--manifest-path", $redirManifestPath)
    if ($Configuration -eq "release") {
        $redirArgs += "--release"
    }
    cargo @redirArgs
    if ($LASTEXITCODE -ne 0) {
        throw "cargo build for today-redir failed"
    }

    Copy-Item -LiteralPath $redirExePath -Destination $coLocatedRedirPath -Force
    if (Test-Path $singboxResourcePath) {
        Copy-Item -LiteralPath $singboxResourcePath -Destination $coLocatedSingboxPath -Force
    }
}

function Ensure-ServiceCliBinary {
    if (-not (Test-Path $exePath)) {
        throw "today-policy-svc.exe not found at $exePath. Run install first."
    }
}

function Invoke-Sc {
    param([string[]]$Arguments)
    & sc.exe @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "sc.exe $($Arguments -join ' ') failed with exit code $LASTEXITCODE"
    }
}

function Test-ServiceExists {
    & sc.exe query $serviceName *> $null
    return $LASTEXITCODE -eq 0
}

function Get-ScServiceState {
    param([string]$Name)

    $raw = & sc.exe query $Name 2>&1
    if ($LASTEXITCODE -ne 0) {
        return [pscustomobject]@{
            Exists = $false
            State = "not_installed"
            Raw = ($raw | Out-String).Trim()
        }
    }

    $text = ($raw | Out-String)
    $match = [regex]::Match($text, "STATE\s+:\s+\d+\s+([A-Z_]+)")
    $state = if ($match.Success) { $match.Groups[1].Value.ToLowerInvariant() } else { "unknown" }

    return [pscustomobject]@{
        Exists = $true
        State = $state
        Raw = $text.Trim()
    }
}

function Wait-ScServiceState {
    param(
        [string]$Name,
        [string]$DesiredState,
        [int]$TimeoutSeconds = 15
    )

    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    do {
        $state = Get-ScServiceState -Name $Name
        if (-not $state.Exists) {
            throw "Service '$Name' is not installed."
        }
        if ($state.State -eq $DesiredState) {
            return $state
        }
        Start-Sleep -Milliseconds 500
    } while ((Get-Date) -lt $deadline)

    throw "Service '$Name' did not reach state '$DesiredState'. Current state: $($state.State)`n$($state.Raw)"
}

function Stop-ScServiceIfRunning {
    param(
        [string]$Name,
        [int]$TimeoutSeconds = 15
    )

    $state = Get-ScServiceState -Name $Name
    if (-not $state.Exists) {
        return
    }
    if ($state.State -eq "stopped") {
        return
    }

    & sc.exe stop $Name *> $null
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to stop service '$Name' with sc.exe exit code $LASTEXITCODE"
    }
    Wait-ScServiceState -Name $Name -DesiredState "stopped" -TimeoutSeconds $TimeoutSeconds | Out-Null
}

function Resolve-FaceitServiceName {
    foreach ($candidate in @("FACEIT", "FACEITService")) {
        $state = Get-ScServiceState -Name $candidate
        if ($state.Exists) {
            return $candidate
        }
    }

    return $null
}

function Get-PolicyServiceLogTail {
    $logPath = Join-Path $env:ProgramData "TodayClient\today-policy-svc.log"
    if (-not (Test-Path $logPath)) {
        return "today-policy-svc.log not found at $logPath"
    }

    return (Get-Content -Path $logPath -Tail 80 | Out-String).Trim()
}

function Invoke-PipeStatusInternal {
    Ensure-ServiceCliBinary
    $output = & $exePath pipe-status 2>&1
    return [pscustomobject]@{
        ExitCode = $LASTEXITCODE
        Output = ($output | Out-String).Trim()
    }
}

function Ensure-TodayWfpReady {
    $driverServiceName = "TodayWfp"
    $faceitServiceName = Resolve-FaceitServiceName

    $faceitState = if ($faceitServiceName) { Get-ScServiceState -Name $faceitServiceName } else { $null }
    if ($null -ne $faceitState -and $faceitState.Exists -and $faceitState.State -eq "running") {
        Write-Host "Stopping FACEIT before TodayWfp startup"
        Stop-ScServiceIfRunning -Name $faceitServiceName -TimeoutSeconds 10
    }

    $driverState = Get-ScServiceState -Name $driverServiceName
    if (-not $driverState.Exists) {
        throw "TodayWfp is not installed. Run Invoke-TodayWfp.ps1 -Action install-dev -InitProfile runtime-only first."
    }

    if ($driverState.State -ne "running") {
        & sc.exe start $driverServiceName *> $null
        if ($LASTEXITCODE -ne 0) {
            $driverState = Get-ScServiceState -Name $driverServiceName
            throw "Failed to start TodayWfp. Current state: $($driverState.State)`n$($driverState.Raw)"
        }
    }

    Wait-ScServiceState -Name $driverServiceName -DesiredState "running" -TimeoutSeconds 10 | Out-Null
}

function Assert-TodayWfpRunning {
    $driverServiceName = "TodayWfp"
    $driverState = Get-ScServiceState -Name $driverServiceName
    if (-not $driverState.Exists) {
        throw "TodayWfp is not installed. Install the driver first."
    }

    if ($driverState.State -eq "start_pending" -or $driverState.State -eq "stop_pending") {
        throw "TodayWfp is in '$($driverState.State)'. Wait for it to settle or reboot Windows before retrying."
    }

    if ($driverState.State -ne "running") {
        throw "TodayWfp is not running. This mode does not start the driver. Current state: $($driverState.State)`n$($driverState.Raw)"
    }
}

function Ensure-PolicyServiceReady {
    $deadline = (Get-Date).AddSeconds(20)
    do {
        $state = Get-ScServiceState -Name $serviceName
        if ($state.Exists -and $state.State -eq "running") {
            $pipeStatus = Invoke-PipeStatusInternal
            if ($pipeStatus.ExitCode -eq 0) {
                return
            }
        } elseif ($state.Exists -and $state.State -eq "stopped") {
            break
        }

        Start-Sleep -Milliseconds 750
    } while ((Get-Date) -lt $deadline)

    $state = Get-ScServiceState -Name $serviceName
    $logTail = Get-PolicyServiceLogTail
    throw "TodayPolicySvc did not become ready. Current state: $($state.State)`n`n$logTail"
}

switch ($Action) {
    "install" {
        Ensure-Binary
        if (Test-ServiceExists) {
            Write-Host "Service already exists, removing it first"
            try { Stop-Service -Name $serviceName -ErrorAction SilentlyContinue } catch {}
            Start-Sleep -Seconds 1
            try { & sc.exe delete $serviceName *> $null } catch {}
            Start-Sleep -Seconds 1
        }

        $binPath = "`"$exePath`" service-run"
        New-Service -Name $serviceName -BinaryPathName $binPath -DisplayName $displayName -StartupType Manual | Out-Null
        try {
            & sc.exe description $serviceName "TodayClient policy mode control-plane service" *> $null
        } catch {}
    }
    "start" {
        if ($RequireRunningDriver) {
            Assert-TodayWfpRunning
        } else {
            Ensure-TodayWfpReady
        }

        $state = Get-ScServiceState -Name $serviceName
        if (-not $state.Exists) {
            throw "TodayPolicySvc is not installed. Run the install action first."
        }
        if ($state.State -eq "running") {
            Ensure-PolicyServiceReady
            break
        }
        if ($state.State -eq "start_pending") {
            throw "TodayPolicySvc is already in START_PENDING. Wait for it to settle or stop/remove it before retrying."
        }

        Start-Service -Name $serviceName
        Ensure-PolicyServiceReady
    }
    "stop" {
        Stop-Service -Name $serviceName
    }
    "remove" {
        if (Test-ServiceExists) {
            try { Stop-Service -Name $serviceName -ErrorAction SilentlyContinue } catch {}
            Start-Sleep -Seconds 1
            Invoke-Sc @("delete", $serviceName)
        } else {
            Write-Host "Service does not exist"
        }
    }
    "status" {
        Get-Service -Name $serviceName | Format-List Name,DisplayName,Status,StartType
    }
    "pipe-status" {
        Ensure-ServiceCliBinary
        & $exePath pipe-status
        if ($LASTEXITCODE -ne 0) {
            throw "pipe-status failed with exit code $LASTEXITCODE"
        }
    }
    "pipe-wfp-status" {
        Ensure-ServiceCliBinary
        & $exePath pipe-wfp-status
        if ($LASTEXITCODE -ne 0) {
            throw "pipe-wfp-status failed with exit code $LASTEXITCODE"
        }
    }
    "pipe-apply-wfp-baseline" {
        Ensure-ServiceCliBinary
        & $exePath pipe-apply-wfp-baseline
        if ($LASTEXITCODE -ne 0) {
            throw "pipe-apply-wfp-baseline failed with exit code $LASTEXITCODE"
        }
    }
    "pipe-remove-wfp-baseline" {
        Ensure-ServiceCliBinary
        & $exePath pipe-remove-wfp-baseline
        if ($LASTEXITCODE -ne 0) {
            throw "pipe-remove-wfp-baseline failed with exit code $LASTEXITCODE"
        }
    }
    "pipe-get-redir-config" {
        Ensure-ServiceCliBinary
        & $exePath pipe-get-redir-config
        if ($LASTEXITCODE -ne 0) {
            throw "pipe-get-redir-config failed with exit code $LASTEXITCODE"
        }
    }
    "pipe-apply-redir-config" {
        Ensure-ServiceCliBinary
        $args = @("pipe-apply-redir-config")
        if ($PSBoundParameters.ContainsKey("ConfigListen")) {
            $args += @("--config-listen", $ConfigListen)
        }
        if ($PSBoundParameters.ContainsKey("ConfigDefaultSocks5")) {
            $args += @("--config-default-socks5", $ConfigDefaultSocks5)
        }
        if ($ClearConfigDefaultSocks5) {
            $args += "--clear-config-default-socks5"
        }
        if ($PSBoundParameters.ContainsKey("ConfigConnectTimeoutMs")) {
            $args += @("--config-connect-timeout-ms", $ConfigConnectTimeoutMs)
        }
        if ($PSBoundParameters.ContainsKey("ConfigHeaderTimeoutMs")) {
            $args += @("--config-header-timeout-ms", $ConfigHeaderTimeoutMs)
        }
        & $exePath @args
        if ($LASTEXITCODE -ne 0) {
            throw "pipe-apply-redir-config failed with exit code $LASTEXITCODE"
        }
    }
    "pipe-start-redir" {
        Ensure-ServiceCliBinary
        & $exePath pipe-start-redir
        if ($LASTEXITCODE -ne 0) {
            throw "pipe-start-redir failed with exit code $LASTEXITCODE"
        }
    }
    "pipe-stop-redir" {
        Ensure-ServiceCliBinary
        & $exePath pipe-stop-redir
        if ($LASTEXITCODE -ne 0) {
            throw "pipe-stop-redir failed with exit code $LASTEXITCODE"
        }
    }
    "pipe-restart-redir" {
        Ensure-ServiceCliBinary
        & $exePath pipe-restart-redir
        if ($LASTEXITCODE -ne 0) {
            throw "pipe-restart-redir failed with exit code $LASTEXITCODE"
        }
    }
    "pipe-reload-redir" {
        Ensure-ServiceCliBinary
        & $exePath pipe-reload-redir-config
        if ($LASTEXITCODE -ne 0) {
            throw "pipe-reload-redir-config failed with exit code $LASTEXITCODE"
        }
    }
    "pipe-start-singbox" {
        Ensure-ServiceCliBinary
        & $exePath pipe-start-singbox
        if ($LASTEXITCODE -ne 0) {
            throw "pipe-start-singbox failed with exit code $LASTEXITCODE"
        }
    }
    "pipe-stop-singbox" {
        Ensure-ServiceCliBinary
        & $exePath pipe-stop-singbox
        if ($LASTEXITCODE -ne 0) {
            throw "pipe-stop-singbox failed with exit code $LASTEXITCODE"
        }
    }
    "pipe-restart-singbox" {
        Ensure-ServiceCliBinary
        & $exePath pipe-restart-singbox
        if ($LASTEXITCODE -ne 0) {
            throw "pipe-restart-singbox failed with exit code $LASTEXITCODE"
        }
    }
}
