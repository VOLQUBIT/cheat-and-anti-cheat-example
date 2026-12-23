# Copyright VOLQUBIT Inc.
# For educational use only. Do not misuse.
# VOLQUBIT Inc. assumes no responsibility for any damages arising from the use of this code.

param(
    [Parameter(Mandatory)]
    [ValidateSet('run', 'start', 'copyto', 'copyfrom', 'stat', 'mkdir', 'list')]
    [string] $Action,
    [string] $VmName = 'acdemo-vbox-tpm',
    [string] $CredentialFile = 'C:\VMs\acdemo-vm\credential.txt',
    [string] $Exe = '',
    [string[]] $GuestArguments = @(),
    [string] $Source = '',
    [string] $TargetDirectory = '',
    [int] $TimeoutMilliseconds = 120000
)
$ErrorActionPreference = 'Stop'

$vboxManage = Join-Path $env:ProgramFiles 'Oracle\VirtualBox\VBoxManage.exe'
if (-not (Test-Path -LiteralPath $vboxManage)) {
    throw "VBoxManage was not found at $vboxManage"
}
if (-not (Test-Path -LiteralPath $CredentialFile)) {
    throw "guest credential file was not found at $CredentialFile"
}

$credentialLines = Get-Content -LiteralPath $CredentialFile
$userLine = $credentialLines | Where-Object { $_ -match '^user:\s*(.+)$' } |
    Select-Object -First 1
$passwordLine = $credentialLines | Where-Object { $_ -match '^password:\s*(.+)$' } |
    Select-Object -First 1
if (-not $userLine -or -not $passwordLine) {
    throw 'credential file does not contain user and password lines'
}
$guestUser = ([regex]::Match($userLine, '^user:\s*(.+)$')).Groups[1].Value.Trim()
$guestPassword = ([regex]::Match($passwordLine, '^password:\s*(.+)$')).Groups[1].Value.Trim()

$common = @(
    ('--username=' + $guestUser),
    ('--password=' + $guestPassword)
)

$vboxArguments = switch ($Action) {
    'run' {
        if (-not $Exe) { throw 'run requires -Exe' }
        @('guestcontrol', $VmName, 'run') + $common + @(
            ('--exe=' + $Exe),
            '--wait-stdout',
            '--wait-stderr',
            ('--timeout=' + [string]$TimeoutMilliseconds),
            '--'
        ) + $GuestArguments
    }
    'start' {
        if (-not $Exe) { throw 'start requires -Exe' }
        @('guestcontrol', $VmName, 'start') + $common + @(
            ('--exe=' + $Exe),
            '--'
        ) + $GuestArguments
    }
    'copyto' {
        if (-not $Source -or -not $TargetDirectory) {
            throw 'copyto requires -Source and -TargetDirectory'
        }
        @('guestcontrol', $VmName, 'copyto') + $common + @(
            ('--target-directory=' + $TargetDirectory),
            $Source
        )
    }
    'copyfrom' {
        if (-not $Source -or -not $TargetDirectory) {
            throw 'copyfrom requires -Source and -TargetDirectory'
        }
        @('guestcontrol', $VmName, 'copyfrom') + $common + @(
            ('--target-directory=' + $TargetDirectory),
            $Source
        )
    }
    'stat' {
        if (-not $Source) { throw 'stat requires -Source' }
        @('guestcontrol', $VmName, 'stat') + $common + @($Source)
    }
    'mkdir' {
        if (-not $TargetDirectory) { throw 'mkdir requires -TargetDirectory' }
        @('guestcontrol', $VmName, 'mkdir') + $common + @(
            '--parents',
            $TargetDirectory
        )
    }
    'list' {
        @('guestcontrol', $VmName, 'list', 'all')
    }
}

$previousPreference = $ErrorActionPreference
$ErrorActionPreference = 'Continue'
try {
    $output = & $vboxManage @vboxArguments 2>&1 |
        ForEach-Object { $_.ToString() }
} finally {
    $ErrorActionPreference = $previousPreference
}
$output | ForEach-Object { Write-Output $_ }
exit $LASTEXITCODE
