# Copyright VOLQUBIT Inc.
# For educational use only. Do not misuse.
# VOLQUBIT Inc. assumes no responsibility for any damages arising from the use of this code.

param(
    [string] $HostForgePath = 'C:\Users\agent\ra-repo\ra\attacker\host-forge.exe',
    [string] $WorkerUrl = 'https://anti-cheat-ra-volqubit.volt-ra.workers.dev',
    [string] $DeviceId = 'company-pc',
    [Parameter(Mandatory)] [string] $Nonce,
    [string] $TaskName = 'AcHostForgeOnce'
)
$ErrorActionPreference = 'Stop'

if ($Nonce -notmatch '^[0-9a-fA-F]{64}$') {
    throw 'nonce is malformed'
}
if (-not ([Security.Principal.WindowsPrincipal] `
        [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
            [Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'run this script from an elevated PowerShell'
}

$logPath = Join-Path $env:TEMP 'host-forge.log'
$runnerPath = Join-Path $env:TEMP 'host-forge-run.cmd'
$runner = @(
    '@echo off'
    ('"' + $HostForgePath + '" "' + $WorkerUrl + '" "' + $DeviceId +
        '" "' + $Nonce + '" > "' + $logPath + '" 2>&1')
) -join "`r`n"
Set-Content -Path $runnerPath -Value $runner -Encoding Ascii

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
if ($info.LastTaskResult -ne 0) { exit $info.LastTaskResult }
