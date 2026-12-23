# Copyright VOLQUBIT Inc.
# For educational use only. Do not misuse.
# VOLQUBIT Inc. assumes no responsibility for any damages arising from the use of this code.

param(
    [ValidateSet('Status', 'Prepare', 'Restore')]
    [string] $Action = 'Status',
    [switch] $Apply
)
$ErrorActionPreference = 'Stop'

if (-not ([Security.Principal.WindowsPrincipal] `
        [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
            [Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'run this script from an elevated PowerShell'
}

function Get-LabStatus {
    $sb = $null
    try { $sb = Confirm-SecureBootUEFI } catch { $sb = $_.Exception.Message }
    $dg = Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard `
        -ClassName Win32_DeviceGuard |
        Select-Object VirtualizationBasedSecurityStatus,
            SecurityServicesConfigured, SecurityServicesRunning,
            CodeIntegrityPolicyEnforcementStatus
    $cs = Get-CimInstance Win32_ComputerSystem |
        Select-Object HypervisorPresent
    $bcd = & bcdedit.exe /enum '{current}' 2>&1 |
        Select-String -Pattern 'hypervisorlaunchtype|vsmlaunchtype|testsigning'
    $deviceGuard = Get-ItemProperty `
        'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard' `
        -ErrorAction SilentlyContinue
    $hvci = Get-ItemProperty `
        'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity' `
        -ErrorAction SilentlyContinue
    $hello = Get-ItemProperty `
        'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\WindowsHello' `
        -ErrorAction SilentlyContinue
    [pscustomobject]@{
        secureBoot = $sb
        hypervisorPresent = $cs.HypervisorPresent
        deviceGuard = $dg
        hypervisorPlatform = (Get-WindowsOptionalFeature -Online `
            -FeatureName HypervisorPlatform).State
        enableVbs = $deviceGuard.EnableVirtualizationBasedSecurity
        vbsOptout = $deviceGuard.HyperVVirtualizationBasedSecurityOptout
        hvci = $hvci.Enabled
        windowsHello = $hello.Enabled
        bcd = $bcd
    }
}

function Invoke-Bcd([string] $value, [string] $setting) {
    & bcdedit.exe /set '{current}' $setting $value | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "bcdedit failed for $setting=$value"
    }
}

if ($Action -eq 'Status') {
    Get-LabStatus | ConvertTo-Json -Depth 6
    exit 0
}

if (-not $Apply) {
    Write-Output "dry-run: pass -Apply to perform $Action"
    Get-LabStatus | ConvertTo-Json -Depth 6
    exit 0
}

$dgPath = 'HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard'
$hvciPath = "$dgPath\Scenarios\HypervisorEnforcedCodeIntegrity"
$helloPath = "$dgPath\Scenarios\WindowsHello"

if ($Action -eq 'Prepare') {
    & reg.exe add $dgPath /v EnableVirtualizationBasedSecurity /t REG_DWORD /d 0 /f | Out-Null
    & reg.exe add $dgPath /v HyperVVirtualizationBasedSecurityOptout /t REG_DWORD /d 1 /f | Out-Null
    & reg.exe add $hvciPath /v Enabled /t REG_DWORD /d 0 /f | Out-Null
    & reg.exe add $helloPath /v Enabled /t REG_DWORD /d 0 /f | Out-Null
    Disable-WindowsOptionalFeature -Online -FeatureName HypervisorPlatform -NoRestart | Out-Null
    Invoke-Bcd 'Auto' 'hypervisorlaunchtype'
    Invoke-Bcd 'Off' 'vsmlaunchtype'
    Write-Output 'VBS/HVCI/Windows Hello disabled; HypervisorPlatform disabled; Hyper-V Auto; VSM Off.'
    Write-Output 'Reboot, capture the new TPM baseline, then run the RA and game rewrite.'
} elseif ($Action -eq 'Restore') {
    & reg.exe add $dgPath /v EnableVirtualizationBasedSecurity /t REG_DWORD /d 1 /f | Out-Null
    & reg.exe add $dgPath /v HyperVVirtualizationBasedSecurityOptout /t REG_DWORD /d 0 /f | Out-Null
    & reg.exe add $hvciPath /v Enabled /t REG_DWORD /d 1 /f | Out-Null
    & reg.exe add $helloPath /v Enabled /t REG_DWORD /d 1 /f | Out-Null
    Enable-WindowsOptionalFeature -Online -FeatureName HypervisorPlatform -NoRestart | Out-Null
    Invoke-Bcd 'Auto' 'hypervisorlaunchtype'
    Invoke-Bcd 'Auto' 'vsmlaunchtype'
    Write-Output 'VBS/HVCI/Windows Hello restored; HypervisorPlatform enabled.'
    Write-Output 'Reboot to restore the original measured-boot baseline.'
}
