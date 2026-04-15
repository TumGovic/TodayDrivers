param(
    [Parameter(Mandatory = $true)]
    [ValidateSet("check-env", "stage-layout", "build", "status", "install-vs-wdk-component", "install-dev", "uninstall-dev", "new-test-cert", "sign", "enable-testsigning", "disable-testsigning")]
    [string]$Action,

    [ValidateSet("debug", "release")]
    [string]$Configuration = "debug",

    [ValidateSet("full", "bare", "minimal", "runtime-only", "subscribe-only")]
    [string]$InitProfile = "runtime-only",

    [string]$CertSubject = "CN=TodayClient Test Driver",
    [string]$PfxPassword = "todayclient"
)

$ErrorActionPreference = "Stop"

$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$driverRoot = Join-Path $root "native\todaywfp"
$driverProjectPath = Join-Path $driverRoot "todaywfp.vcxproj"
$driverMsbuildRoot = Join-Path $driverRoot "msbuild"
$driverCustomToolsetPropsPath = Join-Path $driverMsbuildRoot "Platforms\x64\PlatformToolsets\WindowsKernelModeDriver10.0\Toolset.props"
$driverCustomWdkPropsPath = Join-Path $driverMsbuildRoot "TodayWdkRepo.props"
$driverSourcePath = Join-Path $driverRoot "src\todaywfp.c"
$driverIncludeDir = Join-Path $driverRoot "include"
$driverInfPath = Join-Path $driverRoot "assets\todaywfp.inf"
$driverManifestPath = Join-Path $root "packaging\driver\todaywfp.package.json"
$driverBuildRoot = Join-Path $driverRoot ("build\" + $Configuration + "\x64")
$driverStageRoot = Join-Path $root ("packaging\driver\out\" + $Configuration + "\x64")
$driverCertRoot = Join-Path $root "packaging\driver\certs"
$driverNugetRoot = Join-Path $driverRoot "third_party\nuget"
$driverSysPath = Join-Path $driverBuildRoot "todaywfp.sys"
$driverPdbPath = Join-Path $driverBuildRoot "todaywfp.pdb"
$driverBuildLogPath = Join-Path $driverBuildRoot "todaywfp.msbuild.log"
$driverStagedSysPath = Join-Path $driverStageRoot "todaywfp.sys"
$driverStagedInfPath = Join-Path $driverStageRoot "todaywfp.inf"
$driverStagedManifestPath = Join-Path $driverStageRoot "todaywfp.package.json"
$driverInstalledSysPath = Join-Path $env:windir "System32\\drivers\\todaywfp.sys"
$driverCertCerPath = Join-Path $driverCertRoot "todayclient-test-driver.cer"
$driverCertPfxPath = Join-Path $driverCertRoot "todayclient-test-driver.pfx"

function Get-DriverSignatureInfo {
    param([string]$Path)

    if (-not (Test-Path $Path)) {
        return [pscustomobject]@{
            Exists = $false
            Status = $null
            StatusMessage = $null
            Subject = $null
        }
    }

    try {
        $signature = Get-AuthenticodeSignature -FilePath $Path
        return [pscustomobject]@{
            Exists = $true
            Status = $signature.Status.ToString()
            StatusMessage = $signature.StatusMessage
            Subject = if ($signature.SignerCertificate) { $signature.SignerCertificate.Subject } else { $null }
        }
    } catch {
        return [pscustomobject]@{
            Exists = $true
            Status = "Error"
            StatusMessage = $_.Exception.Message
            Subject = $null
        }
    }
}

function Get-DriverManifest {
    Get-Content -Path $driverManifestPath -Raw | ConvertFrom-Json
}

function Get-KitVersionDirectories {
    param([string]$BasePath)

    if (-not (Test-Path $BasePath)) {
        return @()
    }

    @(Get-ChildItem -Path $BasePath -Directory | Sort-Object Name -Descending)
}

function Resolve-WindowsSdk {
    $sdkRoot = "C:\Program Files (x86)\Windows Kits\10"
    $includeRoot = Join-Path $sdkRoot "Include"
    $libRoot = Join-Path $sdkRoot "Lib"
    $binRoot = Join-Path $sdkRoot "bin"

    foreach ($dir in Get-KitVersionDirectories -BasePath $includeRoot) {
        $shared = Join-Path $dir.FullName "shared"
        $ucrt = Join-Path $dir.FullName "ucrt"
        $um = Join-Path $dir.FullName "um"
        $binX64 = Join-Path $binRoot ($dir.Name + "\x64")
        $umLibX64 = Join-Path $libRoot ($dir.Name + "\um\x64")

        if ((Test-Path $shared) -and (Test-Path $ucrt) -and (Test-Path $um) -and (Test-Path $binX64) -and (Test-Path $umLibX64)) {
            return [pscustomobject]@{
                Root = $sdkRoot
                Version = $dir.Name
                IncludeShared = $shared
                IncludeUcrt = $ucrt
                IncludeUm = $um
                BinX64 = $binX64
                UmLibX64 = $umLibX64
            }
        }
    }

    return $null
}

function Resolve-Wdk {
    $nugetPackages = @(
        Get-ChildItem -Path $driverNugetRoot -Directory -Filter "Microsoft.Windows.WDK.x64.*" -ErrorAction SilentlyContinue |
            Sort-Object Name -Descending
    )

    foreach ($dir in $nugetPackages) {
        $includeRoot = Join-Path $dir.FullName "c\Include"
        $libRoot = Join-Path $dir.FullName "c\Lib"
        $buildRoot = Join-Path $dir.FullName "c\build"

        foreach ($versionDir in Get-KitVersionDirectories -BasePath $includeRoot) {
            $km = Join-Path $versionDir.FullName "km"
            $shared = Join-Path $versionDir.FullName "shared"
            $um = Join-Path $versionDir.FullName "um"
            $kmLibX64 = Join-Path $libRoot ($versionDir.Name + "\km\x64")
            $driverTargets = Join-Path $buildRoot ($versionDir.Name + "\WindowsDriver.Common.targets")

            if ((Test-Path $km) -and (Test-Path $shared) -and (Test-Path $um) -and (Test-Path $kmLibX64)) {
                return [pscustomobject]@{
                    Root = $dir.FullName
                    Version = $versionDir.Name
                    IncludeKm = $km
                    IncludeShared = $shared
                    IncludeUm = $um
                    IncludeUcrt = $null
                    LibKmX64 = $kmLibX64
                    BuildRoot = $buildRoot
                    HasDriverTargets = Test-Path $driverTargets
                    Source = "nuget"
                }
            }
        }
    }

    $sdkRoot = "C:\Program Files (x86)\Windows Kits\10"
    $includeRoot = Join-Path $sdkRoot "Include"
    $libRoot = Join-Path $sdkRoot "Lib"
    $buildRoot = Join-Path $sdkRoot "build"

    foreach ($dir in Get-KitVersionDirectories -BasePath $includeRoot) {
        $km = Join-Path $dir.FullName "km"
        $shared = Join-Path $dir.FullName "shared"
        $ucrt = Join-Path $dir.FullName "ucrt"
        $kmLibX64 = Join-Path $libRoot ($dir.Name + "\km\x64")

        if ((Test-Path $km) -and (Test-Path $shared) -and (Test-Path $ucrt) -and (Test-Path $kmLibX64)) {
            return [pscustomobject]@{
                Root = $sdkRoot
                Version = $dir.Name
                IncludeKm = $km
                IncludeShared = $shared
                IncludeUm = (Join-Path $dir.FullName "um")
                IncludeUcrt = $ucrt
                LibKmX64 = $kmLibX64
                BuildRoot = $buildRoot
                HasDriverTargets = Test-Path (Join-Path $buildRoot "WindowsDriver.common.targets")
                Source = "msi"
            }
        }
    }

    return $null
}

function Resolve-VsDevCmd {
    $candidates = @(
        "C:\Program Files\Microsoft Visual Studio\2022\Community\Common7\Tools\VsDevCmd.bat",
        "C:\Program Files\Microsoft Visual Studio\2022\BuildTools\Common7\Tools\VsDevCmd.bat",
        "C:\Program Files\Microsoft Visual Studio\2022\Professional\Common7\Tools\VsDevCmd.bat",
        "C:\Program Files\Microsoft Visual Studio\2022\Enterprise\Common7\Tools\VsDevCmd.bat"
    )

    foreach ($path in $candidates) {
        if (Test-Path $path) {
            return $path
        }
    }

    return $null
}

function Resolve-VsWhere {
    $path = "C:\Program Files (x86)\Microsoft Visual Studio\Installer\vswhere.exe"
    if (Test-Path $path) {
        return $path
    }

    return $null
}

function Resolve-VisualStudioInstallationPath {
    $instance = Get-VisualStudioInstance
    if ($instance) {
        return $instance.installationPath
    }

    return $null
}

function Get-VisualStudioInstance {
    $vswhere = Resolve-VsWhere
    if (-not $vswhere) {
        return $null
    }

    $json = & $vswhere -nologo -latest -products * -format json 2>$null
    if ($LASTEXITCODE -ne 0) {
        return $null
    }

    if ([string]::IsNullOrWhiteSpace($json)) {
        return $null
    }

    $instances = $json | ConvertFrom-Json
    if ($instances -is [array]) {
        return $instances | Select-Object -First 1
    }

    return $instances
}

function Resolve-MsBuild {
    $candidates = @(
        "C:\Program Files\Microsoft Visual Studio\2022\Community\MSBuild\Current\Bin\MSBuild.exe",
        "C:\Program Files\Microsoft Visual Studio\2022\BuildTools\MSBuild\Current\Bin\MSBuild.exe",
        "C:\Program Files\Microsoft Visual Studio\2022\Professional\MSBuild\Current\Bin\MSBuild.exe",
        "C:\Program Files\Microsoft Visual Studio\2022\Enterprise\MSBuild\Current\Bin\MSBuild.exe"
    )

    foreach ($path in $candidates) {
        if (Test-Path $path) {
            return $path
        }
    }

    return $null
}

function Resolve-WdkToolsetProps {
    if (Test-Path $driverCustomToolsetPropsPath) {
        return [pscustomobject]@{
            Path = $driverCustomToolsetPropsPath
            Source = "repo"
        }
    }

    $installationPath = Resolve-VisualStudioInstallationPath
    if (-not $installationPath) {
        return $null
    }

    $candidate = Join-Path $installationPath "MSBuild\Microsoft\VC\v170\Platforms\x64\PlatformToolsets\WindowsKernelModeDriver10.0\Toolset.props"
    if (Test-Path $candidate) {
        return [pscustomobject]@{
            Path = $candidate
            Source = "visual_studio"
        }
    }

    return $null
}

function Resolve-SignTool {
    $sdk = Resolve-WindowsSdk
    if (-not $sdk) {
        return $null
    }

    $path = Join-Path $sdk.BinX64 "signtool.exe"
    if (Test-Path $path) {
        return $path
    }

    return $null
}

function Test-DriverBinarySigned {
    param([string]$Path)

    $signature = Get-DriverSignatureInfo -Path $Path
    return ($signature.Exists -and $signature.Status -eq "Valid")
}

function Get-TestSigningState {
    $output = & bcdedit /enum "{current}" 2>$null
    if ($LASTEXITCODE -ne 0) {
        return $null
    }

    if ($output | Select-String -Pattern "testsigning\s+Yes" -Quiet) {
        return $true
    }

    return $false
}

function Get-SecureBootState {
    try {
        return [bool](Confirm-SecureBootUEFI)
    } catch {
        return $null
    }
}

function Get-ServiceStatusObject {
    param([string]$ServiceName)

    $service = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
    if (-not $service) {
        return [pscustomobject]@{
            Exists = $false
            Status = $null
        }
    }

    return [pscustomobject]@{
        Exists = $true
        Status = $service.Status.ToString()
    }
}

function Resolve-FaceitServiceName {
    foreach ($candidate in @("FACEIT", "FACEITService")) {
        $state = Get-ScServiceState -ServiceName $candidate
        if ($state.Exists) {
            return $candidate
        }
    }

    return $null
}

function Get-ScServiceState {
    param([string]$ServiceName)

    $output = & sc.exe query $ServiceName 2>$null
    if ($LASTEXITCODE -ne 0 -or -not $output) {
        return [pscustomobject]@{
            Exists = $false
            State = $null
            Raw = $output
        }
    }

    $stateLine = $output | Select-String -Pattern 'STATE\s+:\s+\d+\s+([A-Z_]+)' | Select-Object -First 1
    $state = if ($stateLine) { $stateLine.Matches[0].Groups[1].Value.ToLowerInvariant() } else { $null }

    [pscustomobject]@{
        Exists = $true
        State = $state
        Raw = $output
    }
}

function Wait-ScServiceState {
    param(
        [string]$ServiceName,
        [string]$DesiredState,
        [int]$TimeoutSeconds = 15
    )

    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    do {
        $status = Get-ScServiceState -ServiceName $ServiceName
        if (-not $status.Exists) {
            return $false
        }
        if ($status.State -eq $DesiredState) {
            return $true
        }

        Start-Sleep -Milliseconds 500
    } while ((Get-Date) -lt $deadline)

    return $false
}

function Stop-ScServiceIfRunning {
    param(
        [string]$ServiceName,
        [int]$TimeoutSeconds = 15
    )

    $status = Get-ScServiceState -ServiceName $ServiceName
    if (-not $status.Exists) {
        return
    }

    if ($status.State -eq "running") {
        & sc.exe stop $ServiceName | Out-Null
        Start-Sleep -Milliseconds 500
        if (-not (Wait-ScServiceState -ServiceName $ServiceName -DesiredState "stopped" -TimeoutSeconds $TimeoutSeconds)) {
            throw "Service '$ServiceName' did not reach stopped state within $TimeoutSeconds seconds."
        }
        return
    }

    if ($status.State -eq "start_pending") {
        throw "Service '$ServiceName' is stuck in START_PENDING. Reboot the host before retrying driver install."
    }
}

function Get-DriverEnvironmentStatus {
    $manifest = Get-DriverManifest
    $sdk = Resolve-WindowsSdk
    $wdk = Resolve-Wdk
    $msbuild = Resolve-MsBuild
    $vsDevCmd = Resolve-VsDevCmd
    $vsInstance = Get-VisualStudioInstance
    $wdkToolsetProps = Resolve-WdkToolsetProps
    $signtool = Resolve-SignTool
    $service = Get-ServiceStatusObject -ServiceName $manifest.serviceName
    $builtSignature = Get-DriverSignatureInfo -Path $driverSysPath
    $stagedSignature = Get-DriverSignatureInfo -Path $driverStagedSysPath
    $installedSignature = Get-DriverSignatureInfo -Path $driverInstalledSysPath

    [pscustomobject]@{
        driverRoot = $driverRoot
        projectExists = Test-Path $driverProjectPath
        sourceExists = Test-Path $driverSourcePath
        infExists = Test-Path $driverInfPath
        manifestExists = Test-Path $driverManifestPath
        sdkVersion = if ($sdk) { $sdk.Version } else { $null }
        wdkVersion = if ($wdk) { $wdk.Version } else { $null }
        wdkSource = if ($wdk) { $wdk.Source } else { $null }
        wdkRoot = if ($wdk) { $wdk.Root } else { $null }
        hasWdkKmIncludes = [bool]$wdk
        hasWdkDriverTargets = if ($wdk) { [bool]$wdk.HasDriverTargets } else { $false }
        hasWdkVsToolset = [bool]$wdkToolsetProps
        wdkToolsetSource = if ($wdkToolsetProps) { $wdkToolsetProps.Source } else { $null }
        wdkVsToolsetProps = if ($wdkToolsetProps) { $wdkToolsetProps.Path } else { $null }
        vsInstallationPath = if ($vsInstance) { $vsInstance.installationPath } else { $null }
        vsChannelId = if ($vsInstance) { $vsInstance.channelId } else { $null }
        vsProductId = if ($vsInstance) { $vsInstance.productId } else { $null }
        msbuildPath = $msbuild
        vsDevCmdPath = $vsDevCmd
        signToolPath = $signtool
        initProfile = $InitProfile
        secureBootEnabled = Get-SecureBootState
        testSigningEnabled = Get-TestSigningState
        builtSysExists = Test-Path $driverSysPath
        builtSysSignatureStatus = $builtSignature.Status
        builtSysSignatureSubject = $builtSignature.Subject
        stagedSysExists = Test-Path $driverStagedSysPath
        stagedSysSignatureStatus = $stagedSignature.Status
        stagedSysSignatureSubject = $stagedSignature.Subject
        stagedInfExists = Test-Path $driverStagedInfPath
        installedSysPath = $driverInstalledSysPath
        installedSysExists = Test-Path $driverInstalledSysPath
        installedSysSignatureStatus = $installedSignature.Status
        installedSysSignatureSubject = $installedSignature.Subject
        serviceName = $manifest.serviceName
        serviceExists = $service.Exists
        serviceStatus = $service.Status
        readyToBuild = [bool]($sdk -and $wdk -and $wdkToolsetProps -and $msbuild -and $vsDevCmd -and (Test-Path $driverProjectPath))
    }
}

function Ensure-DriverBuildPrerequisites {
    $status = Get-DriverEnvironmentStatus
    if (-not $status.projectExists) {
        throw "todaywfp MSBuild project not found: $driverProjectPath"
    }
    if (-not $status.sourceExists) {
        throw "todaywfp source file not found: $driverSourcePath"
    }
    if (-not $status.infExists) {
        throw "todaywfp INF not found: $driverInfPath"
    }
    if (-not $status.manifestExists) {
        throw "todaywfp package manifest not found: $driverManifestPath"
    }
    if (-not $status.sdkVersion) {
        throw "Windows SDK not found. Install Windows 10/11 SDK first."
    }
    if (-not $status.wdkVersion) {
        throw "Windows Driver Kit not found. Install WDK with kernel-mode headers/libs before building todaywfp."
    }
    if (-not $status.hasWdkVsToolset) {
        throw "Visual Studio WDK toolset not found. Add the 'Windows Driver Kit' component to Visual Studio 2022 before building todaywfp."
    }
    if (-not $status.msbuildPath) {
        throw "MSBuild.exe not found. Install Visual Studio MSBuild tooling."
    }
    if (-not $status.vsDevCmdPath) {
        throw "Visual Studio Developer Command Prompt not found. Install Visual Studio C++ toolchain."
    }
}

function Join-CmdArguments {
    param([string[]]$Arguments)

    $escaped = foreach ($argument in $Arguments) {
        if ($argument -match '[\s"]') {
            '"' + ($argument -replace '"', '\"') + '"'
        } else {
            $argument
        }
    }

    [string]::Join(' ', $escaped)
}

function Invoke-BatchBuild {
    param(
        [string]$VsDevCmdPath,
        [string[]]$Commands
    )

    $scriptPath = [System.IO.Path]::ChangeExtension([System.IO.Path]::GetTempFileName(), ".cmd")
    $lines = @(
        "@echo off",
        "call `"$VsDevCmdPath`" -arch=x64 -host_arch=x64 >nul",
        "if errorlevel 1 exit /b %errorlevel%"
    ) + $Commands

    Set-Content -Path $scriptPath -Value $lines -Encoding ascii
    try {
        & cmd.exe /d /c $scriptPath
        if ($LASTEXITCODE -ne 0) {
            throw "driver build command failed with exit code $LASTEXITCODE"
        }
    } finally {
        Remove-Item -LiteralPath $scriptPath -Force -ErrorAction SilentlyContinue
    }
}

function Build-TodayWfp {
    Ensure-DriverBuildPrerequisites

    $wdk = Resolve-Wdk
    $msbuild = Resolve-MsBuild
    $configurationName = if ($Configuration -eq "debug") { "Debug" } else { "Release" }
    $wdkNativePropsPath = $driverCustomWdkPropsPath
    $additionalVcTargetsPath = if ($driverMsbuildRoot.EndsWith("\")) { $driverMsbuildRoot } else { $driverMsbuildRoot + "\" }

    if (-not (Test-Path $wdkNativePropsPath)) {
        throw "Custom WDK repo props file not found: $wdkNativePropsPath"
    }

    New-Item -ItemType Directory -Force -Path $driverBuildRoot | Out-Null
    New-Item -ItemType Directory -Force -Path $driverStageRoot | Out-Null
    $msbuildArgs = @(
        $driverProjectPath,
        "/t:Build",
        "/m",
        "/nologo",
        "/verbosity:minimal",
        "/p:Configuration=$configurationName",
        "/p:Platform=x64",
        "/p:TodayWfpInitProfile=$InitProfile",
        "/p:WindowsTargetPlatformVersion=$($wdk.Version)",
        "/p:AdditionalVCTargetsPath=$additionalVcTargetsPath",
        "/fl",
        "/flp:LogFile=$driverBuildLogPath;Verbosity=diagnostic"
    )

    $msbuildArgs += "/p:TodayWdkNativeProps=$wdkNativePropsPath"
    $msbuildArgs += "/p:TodayWdkPackageRoot=$($wdk.Root)"

    & $msbuild @msbuildArgs
    if ($LASTEXITCODE -ne 0) {
        throw "MSBuild failed with exit code $LASTEXITCODE"
    }
}

function Stage-TodayWfpLayout {
    New-Item -ItemType Directory -Force -Path $driverStageRoot | Out-Null
    Copy-Item -LiteralPath $driverInfPath -Destination $driverStagedInfPath -Force
    Copy-Item -LiteralPath $driverManifestPath -Destination $driverStagedManifestPath -Force
    if (Test-Path $driverSysPath) {
        Copy-Item -LiteralPath $driverSysPath -Destination $driverStagedSysPath -Force
    }
}

function Ensure-Administrator {
    $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw "This action must be run from an elevated PowerShell session."
    }
}

function New-TestCertificate {
    Ensure-Administrator

    New-Item -ItemType Directory -Force -Path $driverCertRoot | Out-Null
    $password = ConvertTo-SecureString -String $PfxPassword -AsPlainText -Force
    $certificate = New-SelfSignedCertificate `
        -Type CodeSigningCert `
        -Subject $CertSubject `
        -KeyAlgorithm RSA `
        -KeyLength 2048 `
        -HashAlgorithm SHA256 `
        -KeyExportPolicy Exportable `
        -CertStoreLocation "Cert:\LocalMachine\My" `
        -FriendlyName "TodayClient Test Driver"

    Export-Certificate -Cert $certificate -FilePath $driverCertCerPath -Force | Out-Null
    Export-PfxCertificate -Cert $certificate -FilePath $driverCertPfxPath -Password $password -Force | Out-Null
    Import-Certificate -FilePath $driverCertCerPath -CertStoreLocation "Cert:\LocalMachine\Root" | Out-Null
    Import-Certificate -FilePath $driverCertCerPath -CertStoreLocation "Cert:\LocalMachine\TrustedPublisher" | Out-Null

    [pscustomobject]@{
        subject = $CertSubject
        cerPath = $driverCertCerPath
        pfxPath = $driverCertPfxPath
    } | ConvertTo-Json -Depth 4
}

function Sign-TodayWfp {
    Ensure-Administrator

    $signTool = Resolve-SignTool
    if (-not $signTool) {
        throw "signtool.exe not found in Windows SDK."
    }
    if (-not (Test-Path $driverSysPath)) {
        throw "Driver binary not found: $driverSysPath. Build the driver first."
    }
    if (-not (Test-Path $driverCertPfxPath)) {
        throw "Driver PFX not found: $driverCertPfxPath. Create a test certificate first."
    }

    & $signTool sign /v /fd SHA256 /f $driverCertPfxPath /p $PfxPassword $driverSysPath
    if ($LASTEXITCODE -ne 0) {
        throw "signtool failed with exit code $LASTEXITCODE"
    }

    if (-not (Test-DriverBinarySigned -Path $driverSysPath)) {
        $signature = Get-DriverSignatureInfo -Path $driverSysPath
        throw "Driver binary still isn't validly signed after signtool. Status=$($signature.Status) Message=$($signature.StatusMessage)"
    }

    Stage-TodayWfpLayout
}

function Install-TodayWfpDev {
    Ensure-Administrator

    $manifest = Get-DriverManifest
    $installDir = Split-Path -Parent $driverInstalledSysPath
    if (-not (Test-Path $driverSysPath)) {
        throw "Driver binary not found: $driverSysPath. Build the driver first."
    }
    if (-not (Test-Path $driverCertPfxPath)) {
        throw "Driver PFX not found: $driverCertPfxPath. Create a test certificate first."
    }
    if (-not (Get-TestSigningState)) {
        if (Get-SecureBootState) {
            throw "Test signing is blocked by Secure Boot on this host. Disable Secure Boot for local kernel-driver testing or move driver-load verification to a VM with Secure Boot disabled."
        }
        throw "Test signing is not enabled. Run the explicit enable-testsigning action, reboot, then retry."
    }

    if (-not (Test-DriverBinarySigned -Path $driverSysPath)) {
        Sign-TodayWfp
    } else {
        Stage-TodayWfpLayout
    }

    if (-not (Test-DriverBinarySigned -Path $driverStagedSysPath)) {
        $signature = Get-DriverSignatureInfo -Path $driverStagedSysPath
        throw "Staged driver binary is not validly signed. Status=$($signature.Status) Message=$($signature.StatusMessage)"
    }

    $faceitServiceName = Resolve-FaceitServiceName
    if ($faceitServiceName) {
        Write-Host "[install-dev] Stop conflicting service: $faceitServiceName"
        Stop-ScServiceIfRunning -ServiceName $faceitServiceName -TimeoutSeconds 10
    }

    $todayWfpState = Get-ScServiceState -ServiceName $manifest.serviceName
    if ($todayWfpState.Exists -and $todayWfpState.State -eq "start_pending") {
        throw "Service '$($manifest.serviceName)' is stuck in START_PENDING. Reboot the host before retrying install-dev."
    }

    $service = Get-Service -Name $manifest.serviceName -ErrorAction SilentlyContinue
    if ($service) {
        Write-Host "[install-dev] Stop existing service: $($manifest.serviceName)"
        try {
            Stop-ScServiceIfRunning -ServiceName $manifest.serviceName -TimeoutSeconds 10
        } catch {
            throw
        }
        Write-Host "[install-dev] Delete existing service: $($manifest.serviceName)"
        try { sc.exe delete $manifest.serviceName *> $null } catch {}
        Start-Sleep -Milliseconds 500
    }

    Write-Host "[install-dev] Copy driver binary to $driverInstalledSysPath"
    New-Item -ItemType Directory -Force -Path $installDir | Out-Null
    Copy-Item -LiteralPath $driverStagedSysPath -Destination $driverInstalledSysPath -Force

    if (-not (Test-DriverBinarySigned -Path $driverInstalledSysPath)) {
        $signature = Get-DriverSignatureInfo -Path $driverInstalledSysPath
        throw "Installed driver binary is not validly signed after copy. Status=$($signature.Status) Message=$($signature.StatusMessage)"
    }

    Write-Host "[install-dev] Create service: $($manifest.serviceName)"
    sc.exe create $manifest.serviceName type= kernel start= demand error= normal binPath= "`"$driverInstalledSysPath`"" DisplayName= "`"$($manifest.displayName)`"" | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "sc.exe create failed with exit code $LASTEXITCODE"
    }

    Write-Host "[install-dev] Start service: $($manifest.serviceName)"
    sc.exe start $manifest.serviceName | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "sc.exe start failed with exit code $LASTEXITCODE"
    }

    Write-Host "[install-dev] Service start returned control"
}

function Install-VsWdkComponent {
    Ensure-Administrator

    if (Resolve-WdkToolsetProps) {
        Get-DriverEnvironmentStatus | ConvertTo-Json -Depth 5
        return
    }

    $instance = Get-VisualStudioInstance
    if (-not $instance) {
        throw "Visual Studio 2022 instance not found."
    }

    $setupPath = $instance.properties.setupEngineFilePath
    if (-not $setupPath) {
        $setupPath = "C:\Program Files (x86)\Microsoft Visual Studio\Installer\setup.exe"
    }
    if (-not (Test-Path $setupPath)) {
        throw "Visual Studio Installer setup.exe not found: $setupPath"
    }

    $arguments = @(
        "modify",
        "--installPath", "`"$($instance.installationPath)`"",
        "--channelId", $instance.channelId,
        "--productId", $instance.productId,
        "--add", "Component.Microsoft.Windows.DriverKit",
        "--passive",
        "--norestart"
    ) -join " "

    $process = Start-Process -FilePath $setupPath -ArgumentList $arguments -PassThru -Wait
    if ($process.ExitCode -notin @(0, 3010)) {
        throw "Visual Studio Installer failed with exit code $($process.ExitCode)"
    }
}

function Uninstall-TodayWfpDev {
    Ensure-Administrator

    $manifest = Get-DriverManifest
    $service = Get-Service -Name $manifest.serviceName -ErrorAction SilentlyContinue
    if ($service) {
        try { sc.exe stop $manifest.serviceName *> $null } catch {}
        Start-Sleep -Milliseconds 500
        sc.exe delete $manifest.serviceName | Out-Null
        if ($LASTEXITCODE -ne 0) {
            throw "sc.exe delete failed with exit code $LASTEXITCODE"
        }
        Start-Sleep -Milliseconds 500
    }

    if (Test-Path $driverInstalledSysPath) {
        Remove-Item -LiteralPath $driverInstalledSysPath -Force
    }
}

function Set-TestSigning {
    param([bool]$Enabled)

    Ensure-Administrator
    $value = if ($Enabled) { "on" } else { "off" }
    & bcdedit /set testsigning $value
    if ($LASTEXITCODE -ne 0) {
        if ($Enabled -and (Get-SecureBootState)) {
            throw "bcdedit failed because Secure Boot policy protects the testsigning flag. Disable Secure Boot first or use a dedicated driver-test VM."
        }
        throw "bcdedit failed with exit code $LASTEXITCODE"
    }
}

switch ($Action) {
    "check-env" {
        Get-DriverEnvironmentStatus | ConvertTo-Json -Depth 5
    }
    "stage-layout" {
        Stage-TodayWfpLayout
        Get-DriverEnvironmentStatus | ConvertTo-Json -Depth 5
    }
    "build" {
        Build-TodayWfp
        Stage-TodayWfpLayout
        Get-DriverEnvironmentStatus | ConvertTo-Json -Depth 5
    }
    "status" {
        Get-DriverEnvironmentStatus | ConvertTo-Json -Depth 5
    }
    "install-vs-wdk-component" {
        Install-VsWdkComponent
        Get-DriverEnvironmentStatus | ConvertTo-Json -Depth 5
    }
    "install-dev" {
        Install-TodayWfpDev
        Get-DriverEnvironmentStatus | ConvertTo-Json -Depth 5
    }
    "uninstall-dev" {
        Uninstall-TodayWfpDev
        Get-DriverEnvironmentStatus | ConvertTo-Json -Depth 5
    }
    "new-test-cert" {
        New-TestCertificate
    }
    "sign" {
        Sign-TodayWfp
        Get-DriverEnvironmentStatus | ConvertTo-Json -Depth 5
    }
    "enable-testsigning" {
        Set-TestSigning -Enabled $true
        Get-DriverEnvironmentStatus | ConvertTo-Json -Depth 5
    }
    "disable-testsigning" {
        Set-TestSigning -Enabled $false
        Get-DriverEnvironmentStatus | ConvertTo-Json -Depth 5
    }
}
