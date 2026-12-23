# Copyright VOLQUBIT Inc.
# For educational use only. Do not misuse.
# VOLQUBIT Inc. assumes no responsibility for any damages arising from the use of this code.

param(
    [string]$KeyContainerName = 'AcDemoMachineAIK',
    [string]$OutputDirectory = 'C:\ProgramData\AcDemo'
)

$ErrorActionPreference = 'Stop'
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $identity.IsSystem) {
    throw 'AIK provisioning must run as NT AUTHORITY\SYSTEM so the TPM key is usable by ACRA.'
}
if ([string]::IsNullOrWhiteSpace($KeyContainerName) -or
    $KeyContainerName -notmatch '^[A-Za-z0-9._-]+$') {
    throw 'KeyContainerName must contain only letters, digits, dot, underscore, or hyphen.'
}

New-Item -ItemType Directory -Force -Path $OutputDirectory | Out-Null

$stdoutPath = [IO.Path]::GetTempFileName()
$stderrPath = [IO.Path]::GetTempFileName()
try {
    $arguments = '-enrollaik -machine -config "" "' + $KeyContainerName + '"'
    $process = Start-Process -FilePath 'certreq.exe' `
        -ArgumentList $arguments `
        -NoNewWindow -Wait -PassThru `
        -RedirectStandardOutput $stdoutPath `
        -RedirectStandardError $stderrPath
    $stdout = [IO.File]::ReadAllText($stdoutPath)
    $stderr = [IO.File]::ReadAllText($stderrPath)
} finally {
    Remove-Item -LiteralPath $stdoutPath, $stderrPath -Force -ErrorAction SilentlyContinue
}
$output = $stdout + "`n" + $stderr
$nteKeyExists = -2146893809
if ($process.ExitCode -ne 0 -and $process.ExitCode -ne $nteKeyExists) {
    throw "Microsoft AIK enrollment failed (exit=$($process.ExitCode)):`n$output"
}
if ($process.ExitCode -ne $nteKeyExists -and
    $output -notmatch 'EnrollStatus\(1\): Enrolled') {
    throw "Microsoft AIK enrollment did not report success:`n$output"
}

$keyPath = Join-Path $OutputDirectory 'aik-key.txt'
[IO.File]::WriteAllText(
    $keyPath, $KeyContainerName + "`n", [Text.UTF8Encoding]::new($false))
Write-Output 'AIK machine key ready'
Write-Output "key=$KeyContainerName"

$certificateMatch = [regex]::Match(
    $output,
    '(?s)-----BEGIN CERTIFICATE-----\s*(.*?)\s*-----END CERTIFICATE-----')
if ($certificateMatch.Success) {
    $der = [Convert]::FromBase64String(
        ($certificateMatch.Groups[1].Value -replace '\s', ''))
    $certPath = Join-Path $OutputDirectory 'aik.cer'
    [IO.File]::WriteAllBytes($certPath, $der)
    $cert = [Security.Cryptography.X509Certificates.X509Certificate2]::new($der)
    Write-Output "thumbprint=$($cert.Thumbprint)"
    Write-Output "certificate=$certPath"
} else {
    Write-Output 'certificate output not present; the attestation SDK retrieves the AIK certificate from Windows'
}
