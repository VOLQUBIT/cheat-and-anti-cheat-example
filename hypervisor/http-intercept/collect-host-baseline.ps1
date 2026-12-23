# Copyright VOLQUBIT Inc.
# For educational use only. Do not misuse.
# VOLQUBIT Inc. assumes no responsibility for any damages arising from the use of this code.

param(
    [string] $AcraPath = 'C:\Users\agent\ac-strict-build\bin\acra.exe',
    [string] $OutputPath = 'C:\Windows\Temp\host-baseline.json',
    [string] $TaskName = 'AcRaBaselineOnce'
)
$ErrorActionPreference = 'Stop'

if (-not ([Security.Principal.WindowsPrincipal] `
        [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
            [Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'run this script from an elevated PowerShell'
}

$logPath = [IO.Path]::ChangeExtension($OutputPath, '.log')
$runnerPath = Join-Path $env:TEMP 'acra-baseline-run.cmd'
$runner = @(
    '@echo off'
    ('"' + $AcraPath + '" baseline "' + $OutputPath + '" > "' +
        $logPath + '" 2>&1')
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
for ($attempt = 0; $attempt -lt 60; $attempt++) {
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
