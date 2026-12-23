# Copyright VOLQUBIT Inc.
# For educational use only. Do not misuse.
# VOLQUBIT Inc. assumes no responsibility for any damages arising from the use of this code.

param(
    [Parameter(Mandatory)] [string] $IsoPath,
    [string] $Name = 'acdemo-vm',
    [string] $VmRoot = 'C:\VMs',
    [int]    $MemoryMB = 4096,
    [int]    $Cpu = 4,
    [int]    $DiskGB = 80,
    [string] $UserName = 'demo',
    [int]    $TimeoutMinutes = 120
)
$ErrorActionPreference = 'Continue'
$vbm = Join-Path $env:ProgramFiles 'Oracle\VirtualBox\VBoxManage.exe'
function VBM {
    & $vbm @args
    if ($LASTEXITCODE -ne 0) { throw "VBoxManage $($args -join ' ') failed ($LASTEXITCODE)" }
}

$dir = Join-Path $VmRoot $Name
if ((& $vbm list vms) -match "`"$Name`"") { throw "VM '$Name' already exists" }
New-Item -ItemType Directory -Force $dir | Out-Null

$password = -join ((48..57) + (65..90) + (97..122) | Get-Random -Count 20 | ForEach-Object { [char]$_ })
$credFile = Join-Path $dir 'credential.txt'
Set-Content $credFile "user: $UserName`r`npassword: $password"
& icacls.exe $credFile /inheritance:r /grant:r '*S-1-5-32-544:F' '*S-1-5-18:F' | Out-Null

VBM createvm --name $Name --ostype Windows11_64 --basefolder $VmRoot --register
VBM modifyvm $Name --memory $MemoryMB --cpus $Cpu --firmware efi --tpm-type 2.0 `
    --graphicscontroller vboxsvga --vram 128 --nic1 nat --audio-driver none --clipboard-mode disabled
VBM modifynvram $Name inituefivarstore
VBM modifynvram $Name secureboot --disable
$disk = Join-Path $dir "$Name.vdi"
VBM createmedium disk --filename $disk --size ($DiskGB * 1024) --format VDI
VBM storagectl $Name --name SATA --add sata --controller IntelAhci --portcount 2
VBM storageattach $Name --storagectl SATA --port 0 --device 0 --type hdd --medium $disk

VBM unattended install $Name --iso=$IsoPath --image-index=1 `
    --user=$UserName --password=$password --full-user-name=$UserName `
    --locale=en_US --country=JP --time-zone='Tokyo Standard Time' --hostname='acdemo-vm.local' `
    --install-additions --start-vm=headless

function GuestRun([string] $command) {
    & $vbm guestcontrol $Name run --username $UserName --password $password --exe 'C:\Windows\System32\cmd.exe' `
        -- cmd.exe /c $command 2>&1 | ForEach-Object { "$_" } | Where-Object { $_ -notmatch 'stdout handle|stderr handle' }
}
function Wait-Guest {
    $deadline = (Get-Date).AddMinutes($TimeoutMinutes)
    do {
        if ((GuestRun 'echo GUEST_OK') -match '^GUEST_OK') { return }
        Start-Sleep 15
    } until ((Get-Date) -gt $deadline)
    throw "guest did not come up within $TimeoutMinutes minutes"
}
function Wait-PowerOff {
    do { Start-Sleep 5 } until ((& $vbm showvminfo $Name --machinereadable) -match 'VMState="poweroff"')
}
Write-Host "installing Windows in the guest (this takes a while)..."
Wait-Guest

Start-Sleep 60
$setup = Join-Path $dir 'setup-elevated.cmd'
Set-Content $setup -Encoding Ascii @(
    '@echo off'
    'reg add HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System /v EnableLUA /t REG_DWORD /d 0 /f'
    'bcdedit /set {current} testsigning on'
    'powercfg /change monitor-timeout-ac 0'
    'powercfg /change standby-timeout-ac 0'
)
VBM guestcontrol $Name copyto --username $UserName --password $password --target-directory 'C:\Users\Public\' $setup
VBM controlvm $Name keyboardputscancode e0 5b 13 93 e0 db
Start-Sleep 3
VBM controlvm $Name keyboardputstring 'C:\Users\Public\setup-elevated.cmd'
Start-Sleep 1
VBM controlvm $Name keyboardputscancode 1d 2a 1c 9c aa 9d
Start-Sleep 6
VBM controlvm $Name keyboardputscancode 38 15 95 b8
Start-Sleep 15
GuestRun 'shutdown /r /t 0' | Out-Null
Start-Sleep 60
Wait-Guest

$level = GuestRun 'whoami /groups | findstr /c:"Mandatory Label"'
if ($level -notmatch 'High Mandatory') { throw "guest commands are still not elevated: $level (approve UAC by hand and rerun the setup)" }
GuestRun 'bcdedit /enum {current} | findstr /i testsigning'
GuestRun 'powershell -NoProfile -Command Confirm-SecureBootUEFI'

GuestRun 'shutdown /s /t 0' | Out-Null
Wait-PowerOff
VBM snapshot $Name take 'clean (testsigning on, UAC off)'
VBM startvm $Name --type headless
Write-Host "ready. credentials: $credFile"
