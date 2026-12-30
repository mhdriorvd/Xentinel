#Requires -Version 5.1
<#
.SYNOPSIS
    Installs and starts Xentinel Endpoint Service and Helper on Windows 10/11 (Home & Pro).
.DESCRIPTION
    Validates Administrator elevation and HTTPS server URL, optionally imports the
    bundled internal Root CA certificate into LocalMachine\Root and
    LocalMachine\TrustedPublisher, stops any existing XentinelService, copies binaries
    to C:\Program Files\Xentinel, applies a SYSTEM/Administrators-only DACL on
    C:\ProgramData\Xentinel, writes config.json (preserving existing enrolled config
    unless -ForceReenroll is set), registers XentinelService with failure restarts
    (including non-crash exit restart for auto-updates), and starts it immediately.
#>
[CmdletBinding()]
param(
    [string]$ServerUrl = "",
    [string]$EnrollmentToken = "",
    [string]$ConfigFile = "",
    [string]$RootCertPath = "",
    [string]$BinDir = "",
    [switch]$AllowInsecureHttp,
    [switch]$ForceReenroll,
    [switch]$ValidateOnly
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$ServiceName = "XentinelService"
$InstallDir = "C:\Program Files\Xentinel"
$DataDir = "C:\ProgramData\Xentinel"
$ConfigPath = Join-Path $DataDir "config.json"
$ServiceExeName = "xentinel-service.exe"
$HelperExeName = "xentinel-helper.exe"
$DefaultBootstrapName = "bootstrap.json"
$DefaultRootCertName = "xentinel-root-ca.cer"

function Write-Step {
    param([string]$Message)
    Write-Host "[xentinel-install] $Message"
}

function Write-Utf8NoBom {
    param(
        [string]$Path,
        [string]$Content
    )
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($Path, $Content, $utf8NoBom)
}

function Test-IsAdministrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-EffectiveConfig {
    $resolvedUrl = $ServerUrl.Trim()
    $resolvedToken = $EnrollmentToken.Trim()
    $resolvedAllowHttp = [bool]$AllowInsecureHttp

    $bootstrapPath = $ConfigFile.Trim()
    if ([string]::IsNullOrWhiteSpace($bootstrapPath)) {
        $candidate = Join-Path $PSScriptRoot $DefaultBootstrapName
        if (Test-Path -LiteralPath $candidate -PathType Leaf) {
            $bootstrapPath = $candidate
        }
    }

    if (-not [string]::IsNullOrWhiteSpace($bootstrapPath)) {
        if (-not (Test-Path -LiteralPath $bootstrapPath -PathType Leaf)) {
            throw "Bootstrap config file not found: $bootstrapPath"
        }
        $raw = Get-Content -LiteralPath $bootstrapPath -Raw -Encoding UTF8
        $boot = $raw | ConvertFrom-Json
        if ([string]::IsNullOrWhiteSpace($resolvedUrl) -and $boot.PSObject.Properties['server_url']) {
            $resolvedUrl = ([string]$boot.server_url).Trim()
        }
        if ([string]::IsNullOrWhiteSpace($resolvedToken) -and $boot.PSObject.Properties['enrollment_token']) {
            $resolvedToken = ([string]$boot.enrollment_token).Trim()
        }
        if (-not $AllowInsecureHttp -and $boot.PSObject.Properties['allow_insecure_http'] -and [bool]$boot.allow_insecure_http) {
            $resolvedAllowHttp = $true
        }
    }

    if ([string]::IsNullOrWhiteSpace($resolvedUrl)) {
        throw "ServerUrl is required (pass -ServerUrl or bundle bootstrap.json)."
    }

    $uri = $null
    if (-not [System.Uri]::TryCreate($resolvedUrl, [System.UriKind]::Absolute, [ref]$uri)) {
        throw "Invalid ServerUrl '$resolvedUrl': must be an absolute URL."
    }
    if ([string]::IsNullOrWhiteSpace($uri.Host)) {
        throw "Invalid ServerUrl '$resolvedUrl': host is missing."
    }
    if ($uri.Scheme -eq "https") {
        # Allowed by default.
    } elseif ($uri.Scheme -eq "http" -and $resolvedAllowHttp) {
        Write-Warning "Insecure HTTP ServerUrl allowed explicitly (-AllowInsecureHttp). Do not use this in production."
    } else {
        throw "Refusing non-HTTPS ServerUrl '$resolvedUrl'. Use https:// (or pass -AllowInsecureHttp for local dev testing only)."
    }

    return [PSCustomObject]@{
        ServerUrl         = $resolvedUrl.TrimEnd('/')
        EnrollmentToken   = $resolvedToken
        AllowInsecureHttp = $resolvedAllowHttp
    }
}

function Test-ExistingEnrolledConfig {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        return $false
    }
    try {
        $raw = Get-Content -LiteralPath $Path -Raw -Encoding UTF8
        $obj = $raw | ConvertFrom-Json
        if ($obj.PSObject.Properties['device_id'] -and -not [string]::IsNullOrWhiteSpace([string]$obj.device_id)) {
            return $true
        }
    } catch {
        Write-Warning "Existing config.json could not be parsed; it will be replaced."
    }
    return $false
}

function Import-InternalRootCa {
    param([string]$CertPath)
    if ([string]::IsNullOrWhiteSpace($CertPath)) {
        return
    }
    if (-not (Test-Path -LiteralPath $CertPath -PathType Leaf)) {
        throw "Root CA certificate not found: $CertPath"
    }

    $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($CertPath)
    $thumbprint = $cert.Thumbprint
    foreach ($storeName in @("Root", "TrustedPublisher")) {
        $storePath = "Cert:\LocalMachine\$storeName"
        $existing = Get-ChildItem -Path $storePath -ErrorAction Stop | Where-Object { $_.Thumbprint -eq $thumbprint }
        if ($existing) {
            Write-Step "Internal Root CA already trusted in $storePath ($thumbprint)."
        } else {
            Write-Step "Importing internal Root CA into $storePath ($thumbprint)..."
            Import-Certificate -FilePath $CertPath -CertStoreLocation $storePath | Out-Null
        }
    }
}

function Stop-ExistingService {
    param([string]$Name)
    $svc = Get-Service -Name $Name -ErrorAction SilentlyContinue
    if (-not $svc) {
        return $false
    }
    if ($svc.Status -ne [System.ServiceProcess.ServiceControllerStatus]::Stopped) {
        Write-Step "Stopping existing service '$Name'..."
        Stop-Service -Name $Name -Force -ErrorAction Stop
        $svc.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Stopped, [TimeSpan]::FromSeconds(20))
    }
    return $true
}

# 1. Administrator elevation check (skipped only in non-destructive -ValidateOnly mode).
if (-not $ValidateOnly -and -not (Test-IsAdministrator)) {
    throw "Administrator privileges are required. Right-click the installer and choose 'Run as administrator'."
}

# 2. Resolve configuration and validate inputs.
$cfg = Get-EffectiveConfig

$effectiveBinDir = if ([string]::IsNullOrWhiteSpace($BinDir)) { $PSScriptRoot } else { $BinDir }
$serviceSrc = Join-Path $effectiveBinDir $ServiceExeName
$helperSrc = Join-Path $effectiveBinDir $HelperExeName
foreach ($bin in @($serviceSrc, $helperSrc)) {
    if (-not (Test-Path -LiteralPath $bin -PathType Leaf)) {
        throw "Required binary not found: $bin"
    }
}

$effectiveCertPath = $RootCertPath.Trim()
if ([string]::IsNullOrWhiteSpace($effectiveCertPath)) {
    $candidateCert = Join-Path $PSScriptRoot $DefaultRootCertName
    if (Test-Path -LiteralPath $candidateCert -PathType Leaf) {
        $effectiveCertPath = $candidateCert
    }
} elseif (-not (Test-Path -LiteralPath $effectiveCertPath -PathType Leaf)) {
    throw "Root CA certificate not found: $effectiveCertPath"
}

$preserveExistingConfig = (-not $ForceReenroll) -and (Test-ExistingEnrolledConfig -Path $ConfigPath)
if (-not $preserveExistingConfig -and [string]::IsNullOrWhiteSpace($cfg.EnrollmentToken)) {
    throw "EnrollmentToken is required for initial enrollment or -ForceReenroll."
}

if ($ValidateOnly) {
    $serviceBinaryPathName = "`"$(Join-Path $InstallDir $ServiceExeName)`""
    Write-Step "Validation succeeded (ValidateOnly mode: no system changes made)."
    [PSCustomObject]@{
        ServerUrl               = $cfg.ServerUrl
        AllowInsecureHttp       = $cfg.AllowInsecureHttp
        HasEnrollmentToken      = (-not [string]::IsNullOrWhiteSpace($cfg.EnrollmentToken))
        ServiceBinary           = $serviceSrc
        HelperBinary            = $helperSrc
        RootCertPath            = $effectiveCertPath
        PreserveExistingConfig  = $preserveExistingConfig
        InstallDir              = $InstallDir
        ServiceImagePath        = $serviceBinaryPathName
        DataDir                 = $DataDir
    }
    exit 0
}

# 3. Import internal Root CA before registering/starting signed binaries.
if (-not [string]::IsNullOrWhiteSpace($effectiveCertPath)) {
    Import-InternalRootCa -CertPath $effectiveCertPath
} else {
    Write-Warning "No internal Root CA certificate bundled (xentinel-root-ca.cer); skipping trust store import."
}

# 4. Stop existing service if upgrading.
$serviceExists = Stop-ExistingService -Name $ServiceName

# 5. Copy binaries to C:\Program Files\Xentinel.
Write-Step "Installing binaries to $InstallDir..."
New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
Copy-Item -LiteralPath $serviceSrc -Destination (Join-Path $InstallDir $ServiceExeName) -Force
Copy-Item -LiteralPath $helperSrc -Destination (Join-Path $InstallDir $HelperExeName) -Force

function Set-ProtectedAdminOnlyAcl {
    param([string]$Path)
    $acl = New-Object System.Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)

    $inherit = [System.Security.AccessControl.InheritanceFlags]"ContainerInherit, ObjectInherit"
    $propagate = [System.Security.AccessControl.PropagationFlags]::None
    $rights = [System.Security.AccessControl.FileSystemRights]::FullControl
    $allow = [System.Security.AccessControl.AccessControlType]::Allow

    foreach ($sidValue in @("S-1-5-18", "S-1-5-32-544")) {
        $sid = New-Object System.Security.Principal.SecurityIdentifier($sidValue)
        $rule = New-Object System.Security.AccessControl.FileSystemAccessRule($sid, $rights, $inherit, $propagate, $allow)
        $acl.AddAccessRule($rule)
    }

    Set-Acl -LiteralPath $Path -AclObject $acl

    $verifyAcl = Get-Acl -LiteralPath $Path
    $allowedSids = @("S-1-5-18", "S-1-5-32-544")
    $unexpected = @($verifyAcl.Access | Where-Object {
        $sidStr = try {
            $_.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value
        } catch {
            $_.IdentityReference.Value
        }
        $allowedSids -notcontains $sidStr
    })
    if ($unexpected.Count -gt 0) {
        $desc = ($unexpected | ForEach-Object { "$($_.IdentityReference):$($_.FileSystemRights)" }) -join ", "
        throw "Failed to clear unexpected ACEs on $Path. Remaining: $desc"
    }
}

# 6. Create and lock C:\ProgramData\Xentinel to SYSTEM and Administrators only.
#    Replaces the entire DACL via DirectorySecurity so pre-existing explicit
#    non-inherited ACEs cannot survive. Well-known SIDs stay locale-independent:
#    S-1-5-18 = SYSTEM, S-1-5-32-544 = BUILTIN\Administrators.
Write-Step "Securing $DataDir with SYSTEM and Administrators-only ACL..."
New-Item -ItemType Directory -Path $DataDir -Force | Out-Null
Set-ProtectedAdminOnlyAcl -Path $DataDir

# 7. Write config.json atomically (UTF-8 without BOM) unless preserving an enrolled device.
if ($preserveExistingConfig) {
    Write-Step "Existing enrolled config.json found with device_id; preserving it (use -ForceReenroll to replace)."
} else {
    if ($ForceReenroll) {
        $deviceKeyPath = Join-Path $DataDir "device.key"
        if (Test-Path -LiteralPath $deviceKeyPath -PathType Leaf) {
            Write-Step "Removing existing device.key for -ForceReenroll key rotation..."
            Remove-Item -LiteralPath $deviceKeyPath -Force
        }
    }
    Write-Step "Writing initial enrollment config to $ConfigPath..."
    $configObject = [ordered]@{
        server_url       = $cfg.ServerUrl
        enrollment_token = $cfg.EnrollmentToken
    }
    $configJson = $configObject | ConvertTo-Json -Depth 4
    $tmpConfig = "$ConfigPath.$([guid]::NewGuid().ToString('N')).tmp"
    try {
        Write-Utf8NoBom -Path $tmpConfig -Content $configJson
        Move-Item -LiteralPath $tmpConfig -Destination $ConfigPath -Force
    } finally {
        if (Test-Path -LiteralPath $tmpConfig) {
            Remove-Item -LiteralPath $tmpConfig -Force -ErrorAction SilentlyContinue
        }
    }
}

# 8. Register or update XentinelService with a properly quoted ImagePath,
#    auto-start, and failure restarts. New-Service calls CreateServiceW directly
#    so quotes around "C:\Program Files\..." are preserved in the registry
#    (sc.exe invoked from PowerShell 5.1 strips outer quotes).
$serviceExeDest = Join-Path $InstallDir $ServiceExeName
$serviceBinaryPathName = "`"$serviceExeDest`""
$serviceDisplayName = "Xentinel Endpoint Service"
$serviceDescription = "Xentinel remote management, hardware inventory, and signed auto-update service."
if ($serviceExists) {
    Write-Step "Updating Windows Service '$ServiceName'..."
    $serviceRegPath = "HKLM:\SYSTEM\CurrentControlSet\Services\$ServiceName"
    Set-ItemProperty -LiteralPath $serviceRegPath -Name "ImagePath" -Value $serviceBinaryPathName -Type ExpandString
    Set-ItemProperty -LiteralPath $serviceRegPath -Name "DisplayName" -Value $serviceDisplayName -Type String
    Set-Service -Name $ServiceName -StartupType Automatic -Description $serviceDescription
} else {
    Write-Step "Creating Windows Service '$ServiceName'..."
    New-Service -Name $ServiceName `
        -BinaryPathName $serviceBinaryPathName `
        -DisplayName $serviceDisplayName `
        -StartupType Automatic `
        -Description $serviceDescription | Out-Null
}

& sc.exe failure $ServiceName reset= 86400 actions= restart/5000/restart/15000/restart/30000 | Out-Null
if ($LASTEXITCODE -ne 0) {
    throw "sc.exe failure failed for $ServiceName with exit code $LASTEXITCODE."
}

# Ensure non-zero exit codes (used by auto-update/rollback restart) also trigger SCM restart.
& sc.exe failureflag $ServiceName 1 | Out-Null
if ($LASTEXITCODE -ne 0) {
    throw "sc.exe failureflag failed for $ServiceName with exit code $LASTEXITCODE."
}

# 9. Start service immediately without reboot.
Write-Step "Starting '$ServiceName'..."
Start-Service -Name $ServiceName -ErrorAction Stop
$svcAfter = Get-Service -Name $ServiceName -ErrorAction Stop
$svcAfter.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Running, [TimeSpan]::FromSeconds(15))
Write-Step "Installation complete. '$ServiceName' is running."
