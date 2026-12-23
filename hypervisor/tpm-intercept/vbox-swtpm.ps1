# Copyright VOLQUBIT Inc.
# For educational use only. Do not misuse.
# VOLQUBIT Inc. assumes no responsibility for any damages arising from the use of this code.

param(
    [Parameter(Mandatory)]
    [ValidateSet('prepare', 'start', 'stop', 'status', 'restore')]
    [string] $Action,
    [string] $VmName = 'acdemo-vbox-tpm',
    [string] $TpmLocation = '127.0.0.1:2321',
    [string] $SnapshotName = 'pre-host-vtpm-20261222',
    [switch] $ForcePowerOff
)
$ErrorActionPreference = 'Stop'

$vboxManage = Join-Path $env:ProgramFiles 'Oracle\VirtualBox\VBoxManage.exe'
if (-not (Test-Path -LiteralPath $vboxManage)) {
    throw "VBoxManage was not found at $vboxManage"
}

function Invoke-VBox {
    param([Parameter(ValueFromRemainingArguments = $true)][string[]] $Arguments)
    $previousPreference = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $output = & $vboxManage @Arguments 2>&1 |
            ForEach-Object { $_.ToString() }
    } finally {
        $ErrorActionPreference = $previousPreference
    }
    if ($LASTEXITCODE -ne 0) {
        throw "VBoxManage $($Arguments -join ' ') failed ($LASTEXITCODE):`n$($output -join "`n")"
    }
    return $output
}

function Get-VmState {
    $info = Invoke-VBox showvminfo $VmName '--machinereadable'
    $line = $info | Where-Object { $_ -match '^VMState=' } | Select-Object -First 1
    if (-not $line) { throw 'VMState was not reported by VBoxManage' }
    return ($line -replace '^VMState="', '' -replace '"$', '')
}

function Stop-VmGracefully {
    if ((Get-VmState) -eq 'poweroff') { return }
    if ($ForcePowerOff) {
        Invoke-VBox controlvm $VmName poweroff | Out-Null
        for ($attempt = 0; $attempt -lt 30; $attempt++) {
            Start-Sleep -Seconds 1
            if ((Get-VmState) -eq 'poweroff') { return }
        }
        throw "VM $VmName did not power off after forced poweroff"
    }
    Invoke-VBox controlvm $VmName acpipowerbutton | Out-Null
    for ($attempt = 0; $attempt -lt 120; $attempt++) {
        Start-Sleep -Seconds 1
        if ((Get-VmState) -eq 'poweroff') { return }
    }
    throw "VM $VmName did not power off within 120 seconds"
}

function Get-TpmConfiguration {
    $info = Invoke-VBox showvminfo $VmName '--machinereadable'
    $cfgLine = $info | Where-Object { $_ -match '^CfgFile=' } | Select-Object -First 1
    if (-not $cfgLine) { throw 'CfgFile was not reported by VBoxManage' }
    $cfgPath = ($cfgLine -replace '^CfgFile="', '' -replace '"$', '') -replace '\\\\', '\'
    [xml] $xml = Get-Content -LiteralPath $cfgPath -Raw
    $tpm = $xml.VirtualBox.Machine.Hardware.TrustedPlatformModule
    if (-not $tpm) { return 'none' }
    return "type=$($tpm.type) location=$($tpm.location)"
}

switch ($Action) {
    'prepare' {
        Stop-VmGracefully
        $snapshots = Invoke-VBox snapshot $VmName list '--machinereadable'
        $hasSnapshot = $snapshots | Where-Object {
            $_ -eq ('SnapshotName="' + $SnapshotName + '"')
        }
        if (-not $hasSnapshot) {
            Invoke-VBox snapshot $VmName take $SnapshotName | Out-Null
        }
        Invoke-VBox modifyvm $VmName `
            '--tpm-type=swtpm' `
            ('--tpm-location=' + $TpmLocation) | Out-Null
        Write-Output ('state=' + (Get-VmState))
        Write-Output ('snapshot=' + $SnapshotName)
        Write-Output ('tpm=' + (Get-TpmConfiguration))
    }
    'start' {
        if ((Get-VmState) -ne 'poweroff') {
            throw "VM $VmName must be powered off before start"
        }
        Invoke-VBox startvm $VmName '--type=headless' | Out-Null
        Write-Output ('state=' + (Get-VmState))
        Write-Output ('tpm=' + (Get-TpmConfiguration))
    }
    'stop' {
        Stop-VmGracefully
        Write-Output ('state=' + (Get-VmState))
    }
    'status' {
        Write-Output ('state=' + (Get-VmState))
        Write-Output ('tpm=' + (Get-TpmConfiguration))
        $snapshots = Invoke-VBox snapshot $VmName list '--machinereadable'
        $snapshots | Where-Object { $_ -match '^SnapshotName=' }
    }
    'restore' {
        Stop-VmGracefully
        Invoke-VBox snapshot $VmName restore $SnapshotName | Out-Null
        Write-Output ('state=' + (Get-VmState))
        Write-Output ('tpm=' + (Get-TpmConfiguration))
    }
}
