# Copyright VOLQUBIT Inc.
# For educational use only. Do not misuse.
# VOLQUBIT Inc. assumes no responsibility for any damages arising from the use of this code.

param(
    [Parameter(Mandatory)] [string] $IsoPath,
    [string] $Name = 'acdemo-vm',
    [string] $VmRoot = 'C:\VMs',
    [int]    $MemoryGB = 4,
    [int]    $Cpu = 4,
    [int]    $DiskGB = 80,
    [string] $UserName = 'demo'
)
$ErrorActionPreference = 'Stop'

$dir = Join-Path $VmRoot $Name
$vhd = Join-Path $dir "$Name.vhdx"
if (Get-VM -Name $Name -ErrorAction SilentlyContinue) { throw "VM '$Name' already exists" }
if (Test-Path $vhd) { throw "$vhd already exists" }
New-Item -ItemType Directory -Force $dir | Out-Null

$password = -join ((48..57) + (65..90) + (97..122) | Get-Random -Count 20 | ForEach-Object { [char]$_ })
$credFile = Join-Path $dir 'credential.txt'
Set-Content $credFile "user: $UserName`r`npassword: $password"
& icacls.exe $credFile /inheritance:r /grant:r '*S-1-5-32-544:F' '*S-1-5-18:F' | Out-Null

$used = (Get-PSDrive -PSProvider FileSystem).Name
$free = [char[]](70..89) | Where-Object { $used -notcontains [string]$_ }
$sysLetter, $winLetter = $free[0], $free[1]

$iso = Mount-DiskImage -ImagePath $IsoPath -PassThru
try {
    $isoDrive = ($iso | Get-Volume).DriveLetter + ':'
    $wim = "$isoDrive\sources\install.wim"
    if (-not (Test-Path $wim)) { $wim = "$isoDrive\sources\install.esd" }
    $image = Get-WindowsImage -ImagePath $wim | Where-Object ImageName -match 'Enterprise|Pro' | Select-Object -First 1
    if (-not $image) { $image = Get-WindowsImage -ImagePath $wim | Select-Object -First 1 }
    Write-Host "image: [$($image.ImageIndex)] $($image.ImageName)"

    $dp = @"
create vdisk file="$vhd" maximum=$($DiskGB * 1024) type=expandable
select vdisk file="$vhd"
attach vdisk
convert gpt
create partition efi size=300
format quick fs=fat32 label="System"
assign letter=$sysLetter
create partition msr size=16
create partition primary
format quick fs=ntfs label="Windows"
assign letter=$winLetter
"@
    $dpFile = Join-Path $dir 'diskpart-create.txt'
    Set-Content $dpFile $dp -Encoding ASCII
    & diskpart.exe /s $dpFile | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "diskpart failed ($LASTEXITCODE)" }

    try {
        Write-Host "applying image to ${winLetter}: (takes a few minutes)..."
        & dism.exe /Apply-Image /ImageFile:$wim /Index:$($image.ImageIndex) /ApplyDir:"${winLetter}:\" /Quiet
        if ($LASTEXITCODE -ne 0) { throw "dism /Apply-Image failed ($LASTEXITCODE)" }
        & bcdboot.exe "${winLetter}:\Windows" /s "${sysLetter}:" /f UEFI | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "bcdboot failed ($LASTEXITCODE)" }
        & bcdedit.exe /store "${sysLetter}:\EFI\Microsoft\Boot\BCD" /set '{default}' testsigning on | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "bcdedit testsigning failed ($LASTEXITCODE)" }

        $unattend = @"
<?xml version="1.0" encoding="utf-8"?>
<unattend xmlns="urn:schemas-microsoft-com:unattend" xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State">
  <settings pass="specialize">
    <component name="Microsoft-Windows-Shell-Setup" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
      <ComputerName>ACDEMO-VM</ComputerName>
      <TimeZone>Tokyo Standard Time</TimeZone>
    </component>
  </settings>
  <settings pass="oobeSystem">
    <component name="Microsoft-Windows-International-Core" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
      <InputLocale>en-US</InputLocale>
      <SystemLocale>en-US</SystemLocale>
      <UILanguage>en-US</UILanguage>
      <UserLocale>en-US</UserLocale>
    </component>
    <component name="Microsoft-Windows-Shell-Setup" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
      <OOBE>
        <HideEULAPage>true</HideEULAPage>
        <HideOEMRegistrationScreen>true</HideOEMRegistrationScreen>
        <HideOnlineAccountScreens>true</HideOnlineAccountScreens>
        <HideWirelessSetupInOOBE>true</HideWirelessSetupInOOBE>
        <HideLocalAccountScreen>true</HideLocalAccountScreen>
        <ProtectYourPC>3</ProtectYourPC>
      </OOBE>
      <UserAccounts>
        <LocalAccounts>
          <LocalAccount wcm:action="add">
            <Name>$UserName</Name>
            <Group>Administrators</Group>
            <Password><Value>$password</Value><PlainText>true</PlainText></Password>
          </LocalAccount>
        </LocalAccounts>
      </UserAccounts>
      <AutoLogon>
        <Enabled>true</Enabled>
        <Username>$UserName</Username>
        <Password><Value>$password</Value><PlainText>true</PlainText></Password>
        <LogonCount>9999</LogonCount>
      </AutoLogon>
    </component>
  </settings>
</unattend>
"@
        New-Item -ItemType Directory -Force "${winLetter}:\Windows\Panther" | Out-Null
        Set-Content "${winLetter}:\Windows\Panther\unattend.xml" $unattend -Encoding UTF8
    } finally {
        $dpFile2 = Join-Path $dir 'diskpart-detach.txt'
        Set-Content $dpFile2 "select vdisk file=`"$vhd`"`r`ndetach vdisk" -Encoding ASCII
        & diskpart.exe /s $dpFile2 | Out-Null
    }
} finally {
    Dismount-DiskImage -ImagePath $IsoPath | Out-Null
}

$switch = Get-VMSwitch -Name 'Default Switch' -ErrorAction SilentlyContinue
$vmArgs = @{ Name = $Name; Generation = 2; MemoryStartupBytes = $MemoryGB * 1GB; VHDPath = $vhd; Path = $VmRoot }
if ($switch) { $vmArgs.SwitchName = $switch.Name }
New-VM @vmArgs | Out-Null
Set-VMProcessor -VMName $Name -Count $Cpu
Set-VMFirmware -VMName $Name -EnableSecureBoot Off
Set-VM -Name $Name -AutomaticCheckpointsEnabled $false -CheckpointType Standard
Start-VM -Name $Name

$cred = New-Object PSCredential($UserName, (ConvertTo-SecureString $password -AsPlainText -Force))
$deadline = (Get-Date).AddMinutes(30)
Write-Host "waiting for the guest to finish OOBE..."
do {
    Start-Sleep 15
    $ok = $false
    try { $ok = Invoke-Command -VMName $Name -Credential $cred -ScriptBlock { $true } -ErrorAction Stop } catch { }
} until ($ok -or (Get-Date) -gt $deadline)
if (-not $ok) { throw "guest did not come up within 30 minutes" }

Invoke-Command -VMName $Name -Credential $cred -ScriptBlock {
    "computer   : $env:COMPUTERNAME"
    "build      : " + (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').CurrentBuild
    "secureboot : " + $(try { Confirm-SecureBootUEFI } catch { "n/a ($_)" })
    "testsigning: " + ((bcdedit /enum '{current}' | Select-String testsigning) -replace '\s+', ' ')
}
Checkpoint-VM -Name $Name -SnapshotName 'clean (testsigning on)'
Write-Host "ready. credentials: $credFile"
