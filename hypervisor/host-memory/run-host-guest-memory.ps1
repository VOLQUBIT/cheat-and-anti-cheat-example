# Copyright VOLQUBIT Inc.
# For educational use only. Do not misuse.
# VOLQUBIT Inc. assumes no responsibility for any damages arising from the use of this code.

param(
    [Parameter(Mandatory)]
    [string] $PlayerVirtualAddress,
    [string] $VmName = 'acdemo-vbox-tpm',
    [string] $VBoxManage = 'C:\Program Files\Oracle\VirtualBox\VBoxManage.exe',
    [int] $GdbPort = 2159,
    [int] $WriteValue = 9999,
    [string] $WorkDirectory = 'C:\Users\Public'
)
$ErrorActionPreference = 'Stop'

$findCr3 = Join-Path $PSScriptRoot 'find-cr3.mjs'
$gdbClient = Join-Path $PSScriptRoot 'vbox-gdb.mjs'
if (-not (Test-Path -LiteralPath $findCr3)) {
    throw "find-cr3.mjs was not found at $findCr3"
}
if (-not (Test-Path -LiteralPath $gdbClient)) {
    throw "vbox-gdb.mjs was not found at $gdbClient"
}

$stateLine = & $VBoxManage showvminfo $VmName --machinereadable |
    Where-Object { $_ -match '^VMState=' } |
    Select-Object -First 1
if ($stateLine -ne 'VMState="running"') {
    throw "VM must be running (current: $stateLine)"
}

$corePath = Join-Path $WorkDirectory (
    'acdemo-hostmem-' + [guid]::NewGuid().ToString('N') + '.core')
$paused = $false
try {
    & $VBoxManage controlvm $VmName pause | Out-Null
    $paused = $true
    & $VBoxManage debugvm $VmName dumpvmcore `
        "--filename=$corePath" | Out-Null

    $jsonLines = & node $findCr3 $corePath $PlayerVirtualAddress
    if ($LASTEXITCODE -ne 0) {
        throw 'Player VA mapping was not found in the core dump'
    }
    $candidates = @()
    foreach ($line in $jsonLines) {
        if ($line -notmatch '^\{') { continue }
        try { $candidates += ($line | ConvertFrom-Json) } catch {}
    }
    if ($candidates.Count -eq 0) {
        throw 'Player VA mapping was not found in the core dump'
    }
    $selected = $candidates |
        Where-Object { $_.level -eq '4k' } |
        Select-Object -First 1
    if (-not $selected) { $selected = $candidates[0] }

    $physicalText = ([string] $selected.mappedPhysical) -replace '^0x', ''
    $playerPhysical = [Convert]::ToUInt64($physicalText, 16)
    $hpPhysical = $playerPhysical + 0x10
    Write-Output ('player_physical=0x{0:x}' -f $playerPhysical)
    Write-Output ('hp_physical=0x{0:x}' -f $hpPhysical)
    Write-Output ('hp_before=' + $selected.hp)
} finally {
    if ($paused) {
        & $VBoxManage controlvm $VmName resume | Out-Null
    }
    Remove-Item -LiteralPath $corePath -Force `
        -ErrorAction SilentlyContinue
}

& node $gdbClient $GdbPort write-phys ('0x{0:x}' -f $hpPhysical) $WriteValue
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
