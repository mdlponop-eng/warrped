<#
.SYNOPSIS
    Signs Warrped binaries with a local self-signed code-signing certificate.

.DESCRIPTION
    Creates (on first run) a self-signed code-signing certificate in
    Cert:\CurrentUser\My and signs the requested PE files with signtool.exe
    (SHA-256).

    The certificate is NOT added to any trust store unless -Trust is passed
    (Windows shows a Security Warning confirmation for CurrentUser\Root).
    Signing itself works without trusting the root.

    The private key stays in the current user's certificate store. A backup PFX
    and its DPAPI-protected password are written outside the repository to
    %LOCALAPPDATA%\Warrped\signing (never commit them).

.PARAMETER Path
    Files, folders or wildcards to sign. Folders are scanned recursively for
    Warrped.exe, WarrpedCLI.exe and warrped_tunnel_*.dll.
    With no -Path and no -Root, assets\tunnel DLLs are signed.

.PARAMETER Root
    Application folder (e.g. release-XXXX\app\Warrped) to scan recursively for
    Warrped-owned PE files.

.PARAMETER NewCert
    Force creation of a new certificate even if a valid one already exists.

.PARAMETER Trust
    Add the certificate to CurrentUser\Root and CurrentUser\TrustedPublisher.
    Adding to Root shows a Windows Security Warning confirmation dialog
    (this is a Windows security boundary, not a bug of this script).
    Without -Trust the certificate is only used for signing.

.PARAMETER SkipVerify
    Do not run "signtool verify /pa /v" after signing.

.PARAMETER TimestampUrl
    Optional RFC 3161 timestamp server (e.g. http://timestamp.digicert.com).
    Offline builds leave signatures untimestamped.

.PARAMETER CertDir
    Folder for the certificate backup (PFX, CER, thumbprint, DPAPI password).
#>
[CmdletBinding(PositionalBinding = $false)]
param(
    [Parameter(Position = 0, ValueFromRemainingArguments = $true)]
    [string[]]$Path,

    [string]$Root,

    [string]$Description = 'Warrped',

    [switch]$NewCert,
    [switch]$Trust,
    [switch]$SkipVerify,

    [string]$TimestampUrl = '',

    [string]$CertDir = (Join-Path $env:LOCALAPPDATA 'Warrped\signing'),

    [string]$Subject = 'CN=Warrped Development, O=Warrped'
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$RepoRoot = Split-Path -Parent $PSScriptRoot
$TargetNames = @('Warrped.exe', 'WarrpedCLI.exe', 'warrped_tunnel_x64.dll', 'warrped_tunnel_x86.dll')

function Write-Step {
    param([string]$Message)
    Write-Host "[sign] $Message"
}

function Find-SignTool {
    $bases = @()
    if (${env:ProgramFiles(x86)}) { $bases += (Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10\bin') }
    if ($env:ProgramFiles) { $bases += (Join-Path $env:ProgramFiles 'Windows Kits\10\bin') }
    foreach ($base in $bases) {
        if (-not (Test-Path -LiteralPath $base)) { continue }
        $versions = @(Get-ChildItem -LiteralPath $base -Directory | Sort-Object Name -Descending)
        foreach ($v in $versions) {
            $candidate = Join-Path $v.FullName 'x64\signtool.exe'
            if (Test-Path -LiteralPath $candidate) { return $candidate }
        }
    }
    $cmd = Get-Command signtool.exe -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    throw 'signtool.exe not found. Install the Windows SDK Signing Tools (Windows Kits 10 bin\x64).'
}

function Invoke-SignTool {
    param([string[]]$Arguments)
    $old = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $lines = @(& $script:SignTool @Arguments 2>&1 | ForEach-Object { $_.ToString() })
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $old
    }
    [pscustomobject]@{ ExitCode = $code; Output = $lines }
}

function Test-CertTrusted {
    param([string]$Thumbprint)
    foreach ($storePath in @('Cert:\CurrentUser\Root', 'Cert:\LocalMachine\Root')) {
        $hit = @(Get-ChildItem -Path $storePath -ErrorAction SilentlyContinue | Where-Object { $_.Thumbprint -eq $Thumbprint })
        if ($hit.Count -gt 0) { return $true }
    }
    return $false
}

function Add-CertToUserStore {
    param([string]$CerFile, [string]$StoreName)
    $certObj = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($CerFile)
    $store = New-Object System.Security.Cryptography.X509Certificates.X509Store(
        $StoreName,
        [System.Security.Cryptography.X509Certificates.StoreLocation]::CurrentUser
    )
    $store.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
    try {
        $found = $store.Certificates.Find(
            [System.Security.Cryptography.X509Certificates.X509FindType]::FindByThumbprint,
            $certObj.Thumbprint,
            $false
        )
        if ($found.Count -eq 0) { $store.Add($certObj) }
    } finally {
        $store.Close()
    }
}

# --------------------------------------------------------------------------
# 1. Resolve files to sign
# --------------------------------------------------------------------------
$collected = New-Object 'System.Collections.Generic.List[string]'

function Add-TargetPath {
    param([string]$InputPath)
    if ([string]::IsNullOrWhiteSpace($InputPath)) { return }
    if ($InputPath -match '[\*\?]') {
        $matched = @(Get-ChildItem -Path $InputPath -File -ErrorAction SilentlyContinue)
        if ($matched.Count -eq 0) { throw "No files match: $InputPath" }
        foreach ($f in $matched) { $collected.Add($f.FullName) }
        return
    }
    if (Test-Path -LiteralPath $InputPath -PathType Container) {
        $dir = (Resolve-Path -LiteralPath $InputPath).Path
        $found = @(Get-ChildItem -LiteralPath $dir -Recurse -File | Where-Object { $TargetNames -contains $_.Name })
        if ($found.Count -eq 0) { throw "No Warrped binaries found under: $dir" }
        foreach ($f in $found) { $collected.Add($f.FullName) }
        return
    }
    if (Test-Path -LiteralPath $InputPath -PathType Leaf) {
        $collected.Add((Resolve-Path -LiteralPath $InputPath).Path)
        return
    }
    throw "File not found: $InputPath"
}

if ($Path) {
    foreach ($p in $Path) { Add-TargetPath -InputPath $p }
}
if ($Root) { Add-TargetPath -InputPath $Root }
if ($collected.Count -eq 0) {
    $defaultDir = Join-Path $RepoRoot 'assets\tunnel'
    $found = @(Get-ChildItem -LiteralPath $defaultDir -File -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -like 'warrped_tunnel_*.dll' })
    if ($found.Count -eq 0) { throw "No files to sign. Pass -Path <file> or -Root <app folder>." }
    foreach ($f in $found) { $collected.Add($f.FullName) }
}

$files = @($collected | Select-Object -Unique)
foreach ($f in $files) {
    if (-not (Test-Path -LiteralPath $f -PathType Leaf)) { throw "File not found: $f" }
}

# --------------------------------------------------------------------------
# 2. Find or create the self-signed code-signing certificate
# --------------------------------------------------------------------------
$now = Get-Date
$existing = @(Get-ChildItem -Path 'Cert:\CurrentUser\My' -CodeSigningCert -ErrorAction SilentlyContinue | Where-Object {
    $_.Subject -like '*CN=Warrped Development*' -and
    $_.Subject -like '*O=Warrped*' -and
    $_.HasPrivateKey -and
    $_.NotAfter -gt $now -and
    $_.NotBefore -le $now
} | Sort-Object NotAfter -Descending)

$cert = $null
$created = $false
if (-not $NewCert -and $existing.Count -gt 0) {
    $cert = $existing[0]
    Write-Step "Using existing certificate: $($cert.Subject) [$($cert.Thumbprint)]"
} else {
    if ($NewCert) { Write-Step 'Creating a new self-signed certificate (-NewCert).' }
    else { Write-Step 'No valid Warrped code-signing certificate found; creating one.' }
    $cert = New-SelfSignedCertificate `
        -Type CodeSigningCert `
        -Subject $Subject `
        -FriendlyName 'Warrped Development Code Signing' `
        -KeyAlgorithm RSA `
        -KeyLength 4096 `
        -HashAlgorithm SHA256 `
        -CertStoreLocation 'Cert:\CurrentUser\My' `
        -NotAfter ((Get-Date).AddYears(10)) `
        -KeyExportPolicy Exportable
    $created = $true
    Write-Step "Created certificate: $($cert.Subject) [$($cert.Thumbprint)]"
}

# --------------------------------------------------------------------------
# 3. Export backups outside the repository + trust for the current user
# --------------------------------------------------------------------------
if (-not (Test-Path -LiteralPath $CertDir)) {
    New-Item -ItemType Directory -Path $CertDir -Force | Out-Null
}
$CertDir = (Resolve-Path -LiteralPath $CertDir).Path
$cerPath = Join-Path $CertDir 'warrped-codesign.cer'
$pfxPath = Join-Path $CertDir 'warrped-codesign.pfx'
$passPath = Join-Path $CertDir 'warrped-codesign.pass'
$thumbPath = Join-Path $CertDir 'thumbprint.txt'

Export-Certificate -Cert $cert -FilePath $cerPath -Force | Out-Null
Set-Content -LiteralPath $thumbPath -Value $cert.Thumbprint -Encoding ASCII

if ($created -or -not (Test-Path -LiteralPath $pfxPath) -or -not (Test-Path -LiteralPath $passPath)) {
    try {
        $bytes = New-Object byte[] 24
        $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
        try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
        $plain = [Convert]::ToBase64String($bytes) -replace '[^A-Za-z0-9]', ''
        $secure = ConvertTo-SecureString -String $plain -AsPlainText -Force
        Export-PfxCertificate -Cert $cert -FilePath $pfxPath -Password $secure -Force | Out-Null
        ConvertFrom-SecureString -SecureString $secure | Set-Content -LiteralPath $passPath -Encoding ASCII
        Write-Step "Backup exported: $pfxPath"
    } catch {
        Write-Warning "[sign] Could not export PFX backup: $($_.Exception.Message)"
    }
}

$trusted = Test-CertTrusted -Thumbprint $cert.Thumbprint
if ($Trust) {
    if (-not $trusted) {
        Write-Step 'Installing certificate into CurrentUser\Root (confirm the Windows Security Warning dialog)...'
        try {
            Add-CertToUserStore -CerFile $cerPath -StoreName 'Root'
        } catch {
            Write-Warning "[sign] Could not add certificate to CurrentUser\Root: $($_.Exception.Message)"
        }
    }
    try {
        Add-CertToUserStore -CerFile $cerPath -StoreName 'TrustedPublisher'
    } catch {
        Write-Warning "[sign] Could not add certificate to CurrentUser\TrustedPublisher: $($_.Exception.Message)"
    }
    $trusted = Test-CertTrusted -Thumbprint $cert.Thumbprint
    if ($trusted) { Write-Step 'Certificate is trusted for CurrentUser (Root + TrustedPublisher).' }
    else { Write-Warning '[sign] Certificate is not trusted in CurrentUser\Root.' }
} else {
    if ($trusted) { Write-Step 'Certificate is already trusted for CurrentUser.' }
    else { Write-Step 'Certificate is not trusted for CurrentUser; pass -Trust once to add it (Windows will ask for confirmation).' }
}

# --------------------------------------------------------------------------
# 4. Sign and verify
# --------------------------------------------------------------------------
$script:SignTool = Find-SignTool
Write-Step "signtool: $($script:SignTool)"
Write-Step "Certificate valid until $($cert.NotAfter.ToString('yyyy-MM-dd'))"

foreach ($file in $files) {
    $signArgs = @('sign', '/fd', 'SHA256', '/sha1', $cert.Thumbprint, '/d', $Description)
    if ($TimestampUrl) { $signArgs += @('/tr', $TimestampUrl, '/td', 'SHA256') }
    $signArgs += $file
    $result = Invoke-SignTool -Arguments $signArgs
    if ($result.ExitCode -ne 0) {
        foreach ($line in $result.Output) { Write-Host "  $line" }
        throw "signtool sign failed for $file (exit $($result.ExitCode))."
    }
    Write-Step "signed: $file"
}

if (-not $SkipVerify) {
    if ($trusted) {
        foreach ($file in $files) {
            $result = Invoke-SignTool -Arguments @('verify', '/pa', '/v', $file)
            if ($result.ExitCode -ne 0) {
                foreach ($line in $result.Output) { Write-Host "  $line" }
                throw "signtool verify failed for $file (exit $($result.ExitCode))."
            }
            Write-Step "verified: $file"
        }
    } else {
        # Root is not trusted for this user: check that the signature exists,
        # matches our certificate and the file hash is intact.
        foreach ($file in $files) {
            $sig = Get-AuthenticodeSignature -LiteralPath $file
            if ($null -eq $sig.SignerCertificate) { throw "No Authenticode signature found on $file." }
            if ($sig.SignerCertificate.Thumbprint -ne $cert.Thumbprint) {
                throw "Unexpected signer on $file`: $($sig.SignerCertificate.Thumbprint)"
            }
            if ($sig.Status -eq 'HashMismatch') { throw "Signature hash mismatch on $file." }
            Write-Step "signed file OK (root untrusted, status=$($sig.Status)): $file"
        }
    }
}

Write-Step "Done: $($files.Count) file(s) signed. Certificate thumbprint: $($cert.Thumbprint)"
exit 0
