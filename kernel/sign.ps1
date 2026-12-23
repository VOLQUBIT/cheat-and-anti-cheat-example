# Copyright VOLQUBIT Inc.
# For educational use only. Do not misuse.
# VOLQUBIT Inc. assumes no responsibility for any damages arising from the use of this code.

param([Parameter(Mandatory)] [string] $Path)
$ErrorActionPreference = 'Stop'
$subject = 'CN=AcDemo Test Signing (educational)'

function Find-Cert([string] $store) {
    Get-ChildItem "Cert:\$store\My" -CodeSigningCert -ErrorAction SilentlyContinue |
        Where-Object Subject -eq $subject | Select-Object -First 1
}

$store = 'CurrentUser'
$cert = Find-Cert $store
if (-not $cert) { $store = 'LocalMachine'; $cert = Find-Cert $store }
if (-not $cert) {
    $params = @{ Type = 'CodeSigningCert'; Subject = $subject; KeyAlgorithm = 'RSA'; KeyLength = 2048
                 HashAlgorithm = 'SHA256'; NotAfter = (Get-Date).AddYears(3) }
    try {
        $store = 'CurrentUser'
        $cert = New-SelfSignedCertificate @params -CertStoreLocation Cert:\CurrentUser\My
    } catch {
        $store = 'LocalMachine'
        $cert = New-SelfSignedCertificate @params -CertStoreLocation Cert:\LocalMachine\My
    }
    Write-Host "created test certificate $($cert.Thumbprint) in $store\My"
}

$signArgs = @('sign', '/q', '/fd', 'SHA256', '/sha1', $cert.Thumbprint)
if ($store -eq 'LocalMachine') { $signArgs += '/sm' }
& signtool.exe @signArgs $Path
if ($LASTEXITCODE -ne 0) { throw "signtool failed ($LASTEXITCODE)" }
Write-Host "signed $Path with $($cert.Thumbprint) ($store\My)"
