# Copyright VOLQUBIT Inc.
# For educational use only. Do not misuse.
# VOLQUBIT Inc. assumes no responsibility for any damages arising from the use of this code.

param(
    [string] $TaskName = 'AcHttpInterceptor',
    [string] $NodePath = 'C:\Program Files\nodejs\node.exe',
    [string] $ScriptPath = 'C:\Users\agent\ac-http-intercept\host-interceptor.mjs',
    [int] $Port = 19080,
    [switch] $Remove
)
$ErrorActionPreference = 'Stop'

if (-not ([Security.Principal.WindowsPrincipal] `
        [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
            [Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'run this script from an elevated PowerShell'
}

Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
$existing = Get-NetTCPConnection -LocalPort $Port -State Listen `
    -ErrorAction SilentlyContinue | Select-Object -First 1
if ($existing) {
    Stop-Process -Id $existing.OwningProcess -Force `
        -ErrorAction SilentlyContinue
}
Start-Sleep -Milliseconds 500
Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false `
    -ErrorAction SilentlyContinue
if ($Remove) {
    Write-Output 'HTTP interceptor task removed.'
    exit 0
}

if (-not (Test-Path $NodePath)) { throw "node.exe not found: $NodePath" }
if (-not (Test-Path $ScriptPath)) { throw "script not found: $ScriptPath" }

$action = New-ScheduledTaskAction -Execute $NodePath `
    -Argument ('"' + $ScriptPath + '"') `
    -WorkingDirectory (Split-Path $ScriptPath -Parent)
$principal = New-ScheduledTaskPrincipal -UserId SYSTEM `
    -LogonType ServiceAccount -RunLevel Highest
Register-ScheduledTask -TaskName $TaskName -Action $action `
    -Principal $principal | Out-Null
Start-ScheduledTask -TaskName $TaskName
for ($attempt = 0; $attempt -lt 30; $attempt++) {
    Start-Sleep -Milliseconds 500
    $connection = Get-NetTCPConnection -LocalPort $Port -State Listen `
        -ErrorAction SilentlyContinue
    if ($connection) {
        $connection | Select-Object LocalAddress, LocalPort, OwningProcess
        exit 0
    }
}
throw "HTTP interceptor did not listen on port $Port"
