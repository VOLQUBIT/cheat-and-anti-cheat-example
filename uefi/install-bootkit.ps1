# Copyright VOLQUBIT Inc.
# For educational use only. Do not misuse.
# VOLQUBIT Inc. assumes no responsibility for any damages arising from the use of this code.

param(
    [string] $EfiPath = (Join-Path $PSScriptRoot '..\bin\bootkit.efi'),
    [string] $HostLogPath = (Join-Path $PSScriptRoot '..\bin\host-srtm.bin'),
    [switch] $Remove
)
$ErrorActionPreference = 'Stop'
$description = 'AcDemo bootkit'

function Get-BootEntries {
    $text = (& bcdedit.exe /enum all) -join "`n"
    foreach ($block in ($text -split "`n\s*`n")) {
        if ($block -match [regex]::Escape($description)) {
            $m = [regex]::Match($block, '\{[0-9a-fA-F-]{36}\}')
            if ($m.Success) { $m.Value }
        }
    }
}

if (-not (Test-Path -LiteralPath $EfiPath)) {
    throw "bootkit.efi was not found at $EfiPath"
}
if (-not $Remove -and -not (Test-Path -LiteralPath $HostLogPath)) {
    throw "host-srtm.bin was not found at $HostLogPath"
}

$used = (Get-PSDrive -PSProvider FileSystem).Name
$letter = [char[]](83..90) + [char[]](70..82) |
    Where-Object { $used -notcontains [string]$_ } |
    Select-Object -First 1
& mountvol.exe "${letter}:" /s
try {
    $dir = "${letter}:\EFI\acdemo"
    foreach ($id in Get-BootEntries) { & bcdedit.exe /delete $id | Out-Null }
    if ($Remove) {
        Remove-Item $dir -Recurse -Force -ErrorAction SilentlyContinue
        Write-Host 'removed bootkit.efi, host-srtm.bin, and its boot entry'
        return
    }
    New-Item -ItemType Directory -Force $dir | Out-Null
    Copy-Item -LiteralPath $EfiPath -Destination "$dir\bootkit.efi" -Force
    Copy-Item -LiteralPath $HostLogPath -Destination "$dir\host-srtm.bin" -Force

    $out = & bcdedit.exe /copy '{bootmgr}' /d $description
    $id = [regex]::Match(($out -join ' '), '\{[0-9a-fA-F-]{36}\}').Value
    if (-not $id) { throw "bcdedit /copy failed: $out" }
    & bcdedit.exe /set $id path '\EFI\acdemo\bootkit.efi' | Out-Null
    & bcdedit.exe /set '{fwbootmgr}' bootsequence $id | Out-Null
    Write-Host "next boot: $description $id -> \EFI\acdemo\bootkit.efi (reboot now)"
} finally {
    & mountvol.exe "${letter}:" /d
}
