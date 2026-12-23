# Copyright VOLQUBIT Inc.
# For educational use only. Do not misuse.
# VOLQUBIT Inc. assumes no responsibility for any damages arising from the use of this code.

param(
    [string] $AcraPath = 'C:\Users\agent\ac-strict-build\bin\acra.exe',
    [string] $RaBaseUrl = 'http://100.110.5.125:18080',
    [string] $DeviceId = 'company-pc',
    [Parameter(Mandatory)] [string] $TokenFile,
    [string] $TaskName = 'AcRaEnrollOnce'
)
$ErrorActionPreference = 'Stop'

if (-not ([Security.Principal.WindowsPrincipal] `
        [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
            [Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'run this script from an elevated PowerShell'
}

$token = (Get-Content -Path $TokenFile -Raw).Trim()
if ($token -notmatch '^[0-9a-fA-F]{32,}$') {
    throw 'enrollment token is malformed'
}
$logPath = Join-Path $env:TEMP 'host-enroll.log'
$runnerPath = Join-Path $env:TEMP 'acra-enroll-run.cmd'
$runner = @(
    '@echo off'
    ('"' + $AcraPath + '" enroll "' + $RaBaseUrl + '" "' + $DeviceId +
        '" "' + $token + '" > "' + $logPath + '" 2>&1')
) -join "`r`n"
Set-Content -Path $runnerPath -Value $runner -Encoding Ascii
& icacls.exe $runnerPath /inheritance:r /grant:r `
    '*S-1-5-32-544:F' '*S-1-5-18:F' | Out-Null

Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false `
    -ErrorAction SilentlyContinue
$action = New-ScheduledTaskAction -Execute 'cmd.exe' `
    -Argument ('/c "' + $runnerPath + '"')
$principal = New-ScheduledTaskPrincipal -UserId SYSTEM `
    -LogonType ServiceAccount -RunLevel Highest
Register-ScheduledTask -TaskName $TaskName -Action $action `
    -Principal $principal | Out-Null
Start-ScheduledTask -TaskName $TaskName
for ($attempt = 0; $attempt -lt 90; $attempt++) {
    Start-Sleep -Seconds 1
    $task = Get-ScheduledTask -TaskName $TaskName
    if ($task.State -eq 'Ready') { break }
}
$info = Get-ScheduledTaskInfo -TaskName $TaskName
Write-Output ('LastTaskResult=' + $info.LastTaskResult)
if (Test-Path $logPath) { Get-Content $logPath }
Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
Remove-Item $runnerPath -Force -ErrorAction SilentlyContinue
Remove-Item $TokenFile -Force -ErrorAction SilentlyContinue
if ($info.LastTaskResult -ne 0) { exit $info.LastTaskResult }
