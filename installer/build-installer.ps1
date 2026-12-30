#Requires -Version 5.1
<#
.SYNOPSIS
    Builds, signs, and packages the single pre-configured Xentinel Windows installer.
.DESCRIPTION
    Compiles xentinel-service.exe and xentinel-helper.exe in release mode with
    XENTINEL_RELEASE_PUBKEY embedded, creates or reuses an internal Root CA and
    Authenticode code-signing certificate under installer/certs (gitignored), signs
    both binaries, writes bootstrap.json (server_url, enrollment_token), enforces
    the < 15 MB installer budget, and bundles everything into a single self-extracting
    xentinel-setup.exe via IExpress.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$ServerUrl,

    [Parameter(Mandatory = $true)]
    [string]$EnrollmentToken,

    [string]$ReleasePubkeyB64 = "",
    [switch]$AllowInsecureHttp,
    [switch]$SkipBuild,
    [switch]$SkipSigning,
    [switch]$SkipIExpress,
    [string]$OutputDir = "",
    [string]$CertDir = "",
    [string]$RootCaSubject = "CN=Xentinel Internal Root CA",
    [string]$CodeSignSubject = "CN=Xentinel Endpoint Agent",
    [string]$PackageName = "xentinel-setup.exe"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$MaxInstallerBytes = 15 * 1024 * 1024
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$TargetReleaseDir = Join-Path $RepoRoot "target\release"
$ServiceExeName = "xentinel-service.exe"
$HelperExeName = "xentinel-helper.exe"
$InstallScriptSrc = Join-Path $PSScriptRoot "install-xentinel.ps1"
$EffectiveOutputDir = if ([string]::IsNullOrWhiteSpace($OutputDir)) { Join-Path $PSScriptRoot "out" } else { $OutputDir }
$EffectiveCertDir = if ([string]::IsNullOrWhiteSpace($CertDir)) { Join-Path $PSScriptRoot "certs" } else { $CertDir }

function Write-Step {
    param([string]$Message)
    Write-Host "[xentinel-build] $Message"
}

function Write-Utf8NoBom {
    param(
        [string]$Path,
        [string]$Content
    )
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($Path, $Content, $utf8NoBom)
}

function Assert-ServerUrl {
    param(
        [string]$Url,
        [bool]$AllowHttp
    )
    $uri = $null
    if (-not [System.Uri]::TryCreate($Url.Trim(), [System.UriKind]::Absolute, [ref]$uri)) {
        throw "Invalid -ServerUrl '$Url': must be an absolute URL."
    }
    if ([string]::IsNullOrWhiteSpace($uri.Host)) {
        throw "Invalid -ServerUrl '$Url': host is missing."
    }
    if ($uri.Scheme -eq "https") {
        return $Url.Trim().TrimEnd('/')
    }
    if ($uri.Scheme -eq "http" -and $AllowHttp) {
        Write-Warning "Insecure HTTP ServerUrl allowed explicitly (-AllowInsecureHttp). Do not use this in production."
        return $Url.Trim().TrimEnd('/')
    }
    throw "Refusing non-HTTPS -ServerUrl '$Url'. Use https:// (or pass -AllowInsecureHttp for local dev testing only)."
}

function Assert-ReleasePubkey {
    param([string]$RawKey)
    $trimmed = $RawKey.Trim()
    if ([string]::IsNullOrWhiteSpace($trimmed)) {
        throw "Release build requires -ReleasePubkeyB64 or `$env:XENTINEL_RELEASE_PUBKEY (base64 32-byte Ed25519 verifying key)."
    }
    try {
        $bytes = [Convert]::FromBase64String($trimmed)
    } catch {
        throw "XENTINEL_RELEASE_PUBKEY is not valid base64."
    }
    if ($bytes.Length -ne 32) {
        throw "XENTINEL_RELEASE_PUBKEY must decode to exactly 32 bytes (got $($bytes.Length))."
    }
    return $trimmed
}

function Find-SignTool {
    $onPath = Get-Command "signtool.exe" -ErrorAction SilentlyContinue
    if ($onPath) {
        return $onPath.Source
    }
    $kitsRoot = "C:\Program Files (x86)\Windows Kits\10\bin"
    if (Test-Path -LiteralPath $kitsRoot) {
        $found = Get-ChildItem -Path $kitsRoot -Filter "signtool.exe" -Recurse -ErrorAction SilentlyContinue |
            Where-Object { $_.FullName -match '\\x64\\signtool\.exe$' } |
            Sort-Object FullName -Descending |
            Select-Object -First 1
        if ($found) {
            return $found.FullName
        }
    }
    return $null
}

function Get-OrCreatePfxPassword {
    param([string]$PasswordFile)
    if (Test-Path -LiteralPath $PasswordFile -PathType Leaf) {
        $plain = (Get-Content -LiteralPath $PasswordFile -Raw -Encoding UTF8).Trim()
        if (-not [string]::IsNullOrWhiteSpace($plain)) {
            return (ConvertTo-SecureString -String $plain -AsPlainText -Force)
        }
    }
    $bytes = New-Object byte[] 24
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $rng.GetBytes($bytes)
    } finally {
        $rng.Dispose()
    }
    $generated = [Convert]::ToBase64String($bytes)
    Write-Utf8NoBom -Path $PasswordFile -Content $generated
    return (ConvertTo-SecureString -String $generated -AsPlainText -Force)
}

function Set-CertDirRestrictedAcl {
    param([string]$Path)
    $currentSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $sids = @("S-1-5-18", "S-1-5-32-544", $currentSid) | Select-Object -Unique
    $dirGrants = $sids | ForEach-Object { "*${_}:(OI)(CI)F" }
    # Locale-independent well-known SIDs: S-1-5-18 = SYSTEM, S-1-5-32-544 = BUILTIN\Administrators.
    & icacls.exe $Path /inheritance:r /grant:r @dirGrants | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "icacls.exe failed on certificate directory '$Path' with exit code $LASTEXITCODE."
    }

    # Ensure any pre-existing files in the directory also lose inherited read ACEs.
    $fileGrants = $sids | ForEach-Object { "*${_}:F" }
    Get-ChildItem -LiteralPath $Path -File -Force -ErrorAction SilentlyContinue | ForEach-Object {
        & icacls.exe $_.FullName /inheritance:r /grant:r @fileGrants | Out-Null
        if ($LASTEXITCODE -ne 0) {
            throw "icacls.exe failed on certificate file '$($_.FullName)' with exit code $LASTEXITCODE."
        }
    }
}

function Initialize-InternalCertificates {
    param(
        [string]$Dir,
        [string]$CaSubject,
        [string]$LeafSubject
    )
    New-Item -ItemType Directory -Path $Dir -Force | Out-Null
    Set-CertDirRestrictedAcl -Path $Dir

    $rootCerPath = Join-Path $Dir "xentinel-root-ca.cer"
    $rootPfxPath = Join-Path $Dir "xentinel-root-ca.pfx"
    $leafPfxPath = Join-Path $Dir "xentinel-codesign.pfx"
    $pwFile = Join-Path $Dir ".pfx-password"
    $pfxPassword = Get-OrCreatePfxPassword -PasswordFile $pwFile

    $importedThumbs = New-Object System.Collections.Generic.List[string]
    $rootCert = $null
    $leafCert = $null

    if ((Test-Path -LiteralPath $rootPfxPath) -and (Test-Path -LiteralPath $rootCerPath)) {
        Write-Step "Reusing internal Root CA from $rootPfxPath..."
        $rootCert = Import-PfxCertificate -FilePath $rootPfxPath -CertStoreLocation "Cert:\CurrentUser\My" -Password $pfxPassword -Exportable
        $importedThumbs.Add($rootCert.Thumbprint)
    } else {
        Write-Step "Generating internal Root CA ($CaSubject)..."
        $rootCert = New-SelfSignedCertificate `
            -Type Custom `
            -Subject $CaSubject `
            -KeyAlgorithm RSA `
            -KeyLength 3072 `
            -HashAlgorithm SHA256 `
            -KeyUsage CertSign, CRLSign, DigitalSignature `
            -KeyExportPolicy Exportable `
            -NotAfter (Get-Date).AddYears(10) `
            -TextExtension @("2.5.29.19={critical}{text}ca=true&pathlength=0") `
            -CertStoreLocation "Cert:\CurrentUser\My"
        $importedThumbs.Add($rootCert.Thumbprint)
        Export-Certificate -Cert $rootCert -FilePath $rootCerPath | Out-Null
        Export-PfxCertificate -Cert $rootCert -FilePath $rootPfxPath -Password $pfxPassword | Out-Null
    }

    if (Test-Path -LiteralPath $leafPfxPath) {
        Write-Step "Reusing Authenticode certificate from $leafPfxPath..."
        $leafCert = Import-PfxCertificate -FilePath $leafPfxPath -CertStoreLocation "Cert:\CurrentUser\My" -Password $pfxPassword -Exportable
        $importedThumbs.Add($leafCert.Thumbprint)
    } else {
        Write-Step "Generating Authenticode certificate ($LeafSubject) signed by internal Root CA..."
        $leafCert = New-SelfSignedCertificate `
            -Type CodeSigningCert `
            -Subject $LeafSubject `
            -Signer $rootCert `
            -KeyAlgorithm RSA `
            -KeyLength 3072 `
            -HashAlgorithm SHA256 `
            -KeyUsage DigitalSignature `
            -KeyExportPolicy Exportable `
            -NotAfter (Get-Date).AddYears(3) `
            -TextExtension @("2.5.29.37={text}1.3.6.1.5.5.7.3.3") `
            -CertStoreLocation "Cert:\CurrentUser\My"
        $importedThumbs.Add($leafCert.Thumbprint)
        Export-PfxCertificate -Cert $leafCert -FilePath $leafPfxPath -Password $pfxPassword | Out-Null
    }

    Write-Warning "Security: '$Dir' holds the Root CA private key (xentinel-root-ca.pfx), Authenticode key (xentinel-codesign.pfx), and .pfx-password. Access is restricted to current user, SYSTEM, and Administrators. Move xentinel-root-ca.pfx to offline encrypted storage once leaf certificates are issued."

    return [PSCustomObject]@{
        RootCerPath    = $rootCerPath
        LeafCert       = $leafCert
        ImportedThumbs = $importedThumbs
    }
}

function Invoke-CodeSign {
    param(
        [string]$FilePath,
        [System.Security.Cryptography.X509Certificates.X509Certificate2]$Cert,
        [string]$SignToolPath
    )
    if ($SignToolPath) {
        Write-Step "Signing $(Split-Path -Leaf $FilePath) with signtool.exe..."
        & $SignToolPath sign /sha1 $Cert.Thumbprint /s My /fd SHA256 /d "Xentinel Endpoint Agent" $FilePath | Out-Null
        if ($LASTEXITCODE -ne 0) {
            throw "signtool.exe failed on $FilePath with exit code $LASTEXITCODE."
        }
    } else {
        Write-Step "signtool.exe not found; signing $(Split-Path -Leaf $FilePath) with Set-AuthenticodeSignature..."
        $sig = Set-AuthenticodeSignature -FilePath $FilePath -Certificate $Cert -HashAlgorithm SHA256
        if ($sig.Status -eq "NotSigned" -or $sig.Status -eq "HashMismatch") {
            throw "Set-AuthenticodeSignature failed on $FilePath (status=$($sig.Status))."
        }
    }
}

function Build-IExpressPackage {
    param(
        [string]$StagingDir,
        [string]$TargetExe,
        [string[]]$FileNames
    )
    $iexpress = Get-Command "iexpress.exe" -ErrorAction SilentlyContinue
    if (-not $iexpress) {
        throw "iexpress.exe not found on this machine. Re-run with -SkipIExpress to output the staged installer folder."
    }

    $sedFileName = "xentinel-setup.sed"
    $sedPath = Join-Path $EffectiveOutputDir $sedFileName
    $stagingWithSlash = $StagingDir.TrimEnd('\') + '\'

    $fileRefs = New-Object System.Collections.Generic.List[string]
    $fileDefs = New-Object System.Collections.Generic.List[string]
    for ($i = 0; $i -lt $FileNames.Count; $i++) {
        $fileRefs.Add("%FILE$i%=")
        $fileDefs.Add("FILE$i=`"$($FileNames[$i])`"")
    }

    $sedLines = @(
        "[Version]",
        "Class=IEXPRESS",
        "SEDVersion=3",
        "[Options]",
        "PackagePurpose=InstallApp",
        "ShowInstallProgramWindow=0",
        "HideExtractAnimation=0",
        "UseLongFileName=1",
        "InsideCompressed=1",
        "CAB_FixedSize=0",
        "CAB_ResvCodeSigning=0",
        "RebootMode=N",
        "InstallPrompt=%InstallPrompt%",
        "DisplayLicense=%DisplayLicense%",
        "FinishMessage=%FinishMessage%",
        "TargetName=%TargetName%",
        "FriendlyName=%FriendlyName%",
        "AppLaunched=%AppLaunched%",
        "PostInstallCmd=%PostInstallCmd%",
        "AdminQuietInstCmd=%AdminQuietInstCmd%",
        "UserQuietInstCmd=%UserQuietInstCmd%",
        "SourceFiles=SourceFiles",
        "[Strings]",
        "InstallPrompt=",
        "DisplayLicense=",
        "FinishMessage=",
        "TargetName=$TargetExe",
        "FriendlyName=Xentinel Endpoint Setup",
        "AppLaunched=cmd.exe /c run-setup.cmd",
        "PostInstallCmd=<None>",
        "AdminQuietInstCmd=cmd.exe /c run-setup.cmd --quiet",
        "UserQuietInstCmd=cmd.exe /c run-setup.cmd --quiet"
    ) + $fileDefs + @(
        "[SourceFiles]",
        "SourceFiles0=$stagingWithSlash",
        "[SourceFiles0]"
    ) + $fileRefs

    Write-Utf8NoBom -Path $sedPath -Content ($sedLines -join "`r`n")
    Write-Step "Building self-extracting installer via IExpress..."
    # Pass a space-free relative .sed filename via -WorkingDirectory because
    # iexpress.exe fails or hangs on quoted/spaced absolute /N paths, while
    # TargetName and SourceFiles0 inside the .sed accept spaces cleanly.
    $proc = Start-Process -FilePath $iexpress.Source `
        -ArgumentList @("/N", "/Q", $sedFileName) `
        -WorkingDirectory $EffectiveOutputDir `
        -Wait `
        -PassThru `
        -NoNewWindow
    if ($proc.ExitCode -ne 0) {
        throw "iexpress.exe exited with code $($proc.ExitCode)."
    }
    if (-not (Test-Path -LiteralPath $TargetExe -PathType Leaf)) {
        throw "IExpress completed but output file was not created: $TargetExe"
    }
    Remove-Item -LiteralPath $sedPath -Force -ErrorAction SilentlyContinue
}

# 1. Validate inputs.
$normalizedUrl = Assert-ServerUrl -Url $ServerUrl -AllowHttp ([bool]$AllowInsecureHttp)
$normalizedToken = $EnrollmentToken.Trim()
if ([string]::IsNullOrWhiteSpace($normalizedToken)) {
    throw "-EnrollmentToken must not be empty."
}
if (-not (Test-Path -LiteralPath $InstallScriptSrc -PathType Leaf)) {
    throw "Installer script missing: $InstallScriptSrc"
}

# 2. Build release binaries unless -SkipBuild.
if (-not $SkipBuild) {
    $rawPubkey = if ([string]::IsNullOrWhiteSpace($ReleasePubkeyB64)) {
        [string]$env:XENTINEL_RELEASE_PUBKEY
    } else {
        $ReleasePubkeyB64
    }
    $validPubkey = Assert-ReleasePubkey -RawKey $rawPubkey

    $cargoBin = Join-Path $env:USERPROFILE ".cargo\bin"
    if ((Test-Path -LiteralPath $cargoBin) -and ($env:Path -notlike "*$cargoBin*")) {
        $env:Path = "$cargoBin;$env:Path"
    }

    $prevPubkey = $env:XENTINEL_RELEASE_PUBKEY
    Push-Location $RepoRoot
    try {
        $env:XENTINEL_RELEASE_PUBKEY = $validPubkey
        Write-Step "Running cargo build --release -p xentinel-service -p xentinel-helper..."
        & cargo build --release -p xentinel-service -p xentinel-helper
        if ($LASTEXITCODE -ne 0) {
            throw "cargo build failed with exit code $LASTEXITCODE."
        }
    } finally {
        if ($null -eq $prevPubkey) {
            Remove-Item Env:XENTINEL_RELEASE_PUBKEY -ErrorAction SilentlyContinue
        } else {
            $env:XENTINEL_RELEASE_PUBKEY = $prevPubkey
        }
        Pop-Location
    }
}

$serviceExeSrc = Join-Path $TargetReleaseDir $ServiceExeName
$helperExeSrc = Join-Path $TargetReleaseDir $HelperExeName
foreach ($bin in @($serviceExeSrc, $helperExeSrc)) {
    if (-not (Test-Path -LiteralPath $bin -PathType Leaf)) {
        throw "Release binary not found: $bin"
    }
}

$combinedBinBytes = (Get-Item -LiteralPath $serviceExeSrc).Length + (Get-Item -LiteralPath $helperExeSrc).Length
Write-Step ("Binary sizes: {0}={1:N0} B, {2}={3:N0} B, combined={4:N2} MB" -f `
    $ServiceExeName, (Get-Item -LiteralPath $serviceExeSrc).Length, `
    $HelperExeName, (Get-Item -LiteralPath $helperExeSrc).Length, `
    ($combinedBinBytes / 1MB))
if ($combinedBinBytes -ge $MaxInstallerBytes) {
    throw "Combined binaries exceed the 15 MB installer budget ($combinedBinBytes bytes)."
}

# 3. Stage installer payload.
New-Item -ItemType Directory -Path $EffectiveOutputDir -Force | Out-Null
$stagingDir = Join-Path $EffectiveOutputDir "staging"
if (Test-Path -LiteralPath $stagingDir) {
    Remove-Item -LiteralPath $stagingDir -Recurse -Force
}
New-Item -ItemType Directory -Path $stagingDir -Force | Out-Null

$stagedFiles = New-Object System.Collections.Generic.List[string]
Copy-Item -LiteralPath $serviceExeSrc -Destination (Join-Path $stagingDir $ServiceExeName) -Force
$stagedFiles.Add($ServiceExeName)
Copy-Item -LiteralPath $helperExeSrc -Destination (Join-Path $stagingDir $HelperExeName) -Force
$stagedFiles.Add($HelperExeName)
Copy-Item -LiteralPath $InstallScriptSrc -Destination (Join-Path $stagingDir "install-xentinel.ps1") -Force
$stagedFiles.Add("install-xentinel.ps1")

$bootstrapObj = [ordered]@{
    server_url          = $normalizedUrl
    enrollment_token    = $normalizedToken
    allow_insecure_http = [bool]$AllowInsecureHttp
}
Write-Utf8NoBom -Path (Join-Path $stagingDir "bootstrap.json") -Content ($bootstrapObj | ConvertTo-Json -Depth 4)
$stagedFiles.Add("bootstrap.json")

$runCmd = @(
    "@echo off",
    "setlocal",
    "powershell.exe -NoProfile -ExecutionPolicy Bypass -File `"%~dp0install-xentinel.ps1`"",
    "set `"EXITCODE=%ERRORLEVEL%`"",
    "if not `"%EXITCODE%`"==`"0`" (",
    "  echo Xentinel installation failed with exit code %EXITCODE%.",
    "  if not `"%~1`"==`"--quiet`" pause",
    ")",
    "exit /b %EXITCODE%"
) -join "`r`n"
Write-Utf8NoBom -Path (Join-Path $stagingDir "run-setup.cmd") -Content $runCmd
$stagedFiles.Add("run-setup.cmd")

# 4. Generate/reuse internal Root CA and Authenticode sign binaries + final setup exe.
$certBundle = $null
$signTool = $null
try {
    if (-not $SkipSigning) {
        $certBundle = Initialize-InternalCertificates -Dir $EffectiveCertDir -CaSubject $RootCaSubject -LeafSubject $CodeSignSubject
        $signTool = Find-SignTool
        Invoke-CodeSign -FilePath (Join-Path $stagingDir $ServiceExeName) -Cert $certBundle.LeafCert -SignToolPath $signTool
        Invoke-CodeSign -FilePath (Join-Path $stagingDir $HelperExeName) -Cert $certBundle.LeafCert -SignToolPath $signTool
        Copy-Item -LiteralPath $certBundle.RootCerPath -Destination (Join-Path $stagingDir "xentinel-root-ca.cer") -Force
        $stagedFiles.Add("xentinel-root-ca.cer")
    } else {
        Write-Warning "Skipping Authenticode signing and Root CA generation (-SkipSigning)."
    }

    if ($SkipIExpress) {
        Write-Step "Staged bundle ready at $stagingDir (-SkipIExpress)."
        return
    }

    $targetExe = Join-Path $EffectiveOutputDir $PackageName
    if (Test-Path -LiteralPath $targetExe) {
        Remove-Item -LiteralPath $targetExe -Force
    }
    Build-IExpressPackage -StagingDir $stagingDir -TargetExe $targetExe -FileNames $stagedFiles.ToArray()

    if (-not $SkipSigning) {
        Invoke-CodeSign -FilePath $targetExe -Cert $certBundle.LeafCert -SignToolPath $signTool
    }

    $exeBytes = (Get-Item -LiteralPath $targetExe).Length
    Write-Step ("Packaged installer: {0} ({1:N0} bytes / {2:N2} MB)" -f $targetExe, $exeBytes, ($exeBytes / 1MB))
    if ($exeBytes -ge $MaxInstallerBytes) {
        throw "Installer exceeds the 15 MB budget ($exeBytes bytes)."
    }
} finally {
    if ($certBundle -and $certBundle.ImportedThumbs) {
        foreach ($thumb in $certBundle.ImportedThumbs) {
            Remove-Item -Path "Cert:\CurrentUser\My\$thumb" -Force -ErrorAction SilentlyContinue
        }
    }
    if (-not $SkipIExpress -and (Test-Path -LiteralPath $stagingDir)) {
        Remove-Item -LiteralPath $stagingDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
