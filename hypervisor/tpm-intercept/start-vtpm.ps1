# Copyright VOLQUBIT Inc.
# For educational use only. Do not misuse.
# VOLQUBIT Inc. assumes no responsibility for any damages arising from the use of this code.

param(
    [string] $ExePath = (Join-Path $PSScriptRoot 'acdemo-vtpm.exe'),
    [string] $StateDir = 'C:\acdemo-vtpm\state',
    [string] $LogFile = 'C:\acdemo-vtpm\tpm-traffic.jsonl',
    [string] $ListenAddress = '127.0.0.1:2321',
    [string] $HostTPMBridge = '127.0.0.1:2323',
    [string] $TaskName = 'AcDemoVtpm'
)
$ErrorActionPreference = 'Stop'

if (-not ([Security.Principal.WindowsPrincipal] `
        [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
            [Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'run this script from an elevated PowerShell'
}
if (-not (Test-Path -LiteralPath $ExePath)) {
    throw "vTPM executable was not found at $ExePath"
}
$logDir = Split-Path -Parent $LogFile
New-Item -ItemType Directory -Force -Path $StateDir, $logDir | Out-Null

Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false `
    -ErrorAction SilentlyContinue
Get-Process -Name 'acdemo-vtpm' -ErrorAction SilentlyContinue |
    Stop-Process -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 300

$arguments = '-listen ' + $ListenAddress +
    ' -state-dir "' + $StateDir + '"' +
    ' -log-file "' + $LogFile + '"'
if (-not [string]::IsNullOrWhiteSpace($HostTPMBridge)) {
    $arguments += ' -host-tpm-bridge ' + $HostTPMBridge
}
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
Start-Sleep -Seconds 2

$process = Get-Process -Name 'acdemo-vtpm' -ErrorAction SilentlyContinue |
    Select-Object -First 1
if (-not $process) {
    $info = Get-ScheduledTaskInfo -TaskName $TaskName
    throw "vTPM process did not start (LastTaskResult=$($info.LastTaskResult))"
}

$hostName, $portText = $ListenAddress -split ':', 2
$controlPort = [int] $portText
$dataPort = $controlPort + 1
$controlListening = (Test-NetConnection $hostName -Port $controlPort).TcpTestSucceeded
$dataListening = (Test-NetConnection $hostName -Port $dataPort).TcpTestSucceeded
if (-not $controlListening -or -not $dataListening) {
    throw "vTPM ports are not listening: control=$controlListening data=$dataListening"
}

Write-Output ('pid=' + $process.Id)
Write-Output ('control=' + $ListenAddress)
Write-Output ('data=' + $hostName + ':' + $dataPort)
Write-Output ('state=' + $StateDir)
Write-Output ('log=' + $LogFile)
Write-Output ('task=' + $TaskName)
