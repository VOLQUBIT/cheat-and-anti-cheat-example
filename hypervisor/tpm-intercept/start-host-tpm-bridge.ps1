# Copyright VOLQUBIT Inc.
# For educational use only. Do not misuse.
# VOLQUBIT Inc. assumes no responsibility for any damages arising from the use of this code.

param(
    [string] $ExePath = (Join-Path $PSScriptRoot 'host-tpm-bridge.exe'),
    [string] $ListenAddress = '127.0.0.1:2323',
    [string] $TaskName = 'AcDemoHostTpmBridge'
)
$ErrorActionPreference = 'Stop'

if (-not ([Security.Principal.WindowsPrincipal] `
        [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
            [Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'run this script from an elevated PowerShell'
}
if (-not (Test-Path -LiteralPath $ExePath)) {
    throw "host TPM bridge executable was not found at $ExePath"
}

Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false `
    -ErrorAction SilentlyContinue
Get-Process -Name 'host-tpm-bridge' -ErrorAction SilentlyContinue |
    Stop-Process -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 300

$arguments = '--listen ' + $ListenAddress
$action = New-ScheduledTaskAction -Execute $ExePath -Argument $arguments
$principal = New-ScheduledTaskPrincipal -UserId SYSTEM `
    -LogonType ServiceAccount -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet `
    -AllowStartIfOnBatteries `
    -DontStopIfGoingOnBatteries `
    -ExecutionTimeLimit ([TimeSpan]::Zero) `
    -RestartCount 3 `
    -RestartInterval (New-TimeSpan -Minutes 1)
Register-ScheduledTask -TaskName $TaskName -Action $action `
    -Principal $principal -Settings $settings | Out-Null
Start-ScheduledTask -TaskName $TaskName
Start-Sleep -Seconds 1

$process = Get-Process -Name 'host-tpm-bridge' -ErrorAction SilentlyContinue |
    Select-Object -First 1
if (-not $process) {
    $info = Get-ScheduledTaskInfo -TaskName $TaskName
    throw "host TPM bridge did not start (LastTaskResult=$($info.LastTaskResult))"
}

$hostName, $portText = $ListenAddress -split ':', 2
$port = [int] $portText
if (-not (Test-NetConnection $hostName -Port $port).TcpTestSucceeded) {
    throw "host TPM bridge port is not listening: $ListenAddress"
}

Write-Output ('pid=' + $process.Id)
Write-Output ('listen=' + $ListenAddress)
Write-Output ('task=' + $TaskName)
