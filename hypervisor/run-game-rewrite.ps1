# Copyright VOLQUBIT Inc.
# For educational use only. Do not misuse.
# VOLQUBIT Inc. assumes no responsibility for any damages arising from the use of this code.

param(
    [string] $BinDirectory = 'C:\Users\agent\ac-strict-build\bin',
    [int]    $WriteValue = 1000
)
$ErrorActionPreference = 'Stop'

if ($WriteValue -le 7) {
    throw 'WriteValue must be greater than 7 so the next enemy tick can be observed'
}

$gamePath = Join-Path $BinDirectory 'game.exe'
$scannerPath = Join-Path $BinDirectory 'scanner.exe'
if (-not (Test-Path $gamePath)) { throw "missing $gamePath" }
if (-not (Test-Path $scannerPath)) { throw "missing $scannerPath" }

$workDir = Join-Path $env:TEMP ('acdemo-hypervisor-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force $workDir | Out-Null
$gameOutPath = Join-Path $workDir 'game.out.log'
$gameErrPath = Join-Path $workDir 'game.err.log'

$game = $null
$scanner = $null
try {
    $game = Start-Process -FilePath $gamePath `
        -RedirectStandardOutput $gameOutPath `
        -RedirectStandardError $gameErrPath `
        -PassThru

    Start-Sleep -Milliseconds 200

    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $scannerPath
    $psi.Arguments = 'game.exe'
    $psi.UseShellExecute = $false
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $scanner = [System.Diagnostics.Process]::Start($psi)

    $scanner.StandardInput.WriteLine('first 100')
    Start-Sleep -Milliseconds 3300
    $scanner.StandardInput.WriteLine('next dec')
    Start-Sleep -Milliseconds 3300
    $scanner.StandardInput.WriteLine('next dec')
    Start-Sleep -Milliseconds 500
    $scanner.StandardInput.WriteLine('write ' + $WriteValue)
    Start-Sleep -Milliseconds 3500
    $scanner.StandardInput.WriteLine('list')
    $scanner.StandardInput.WriteLine('quit')

    if (-not $scanner.WaitForExit(15000)) {
        $scanner.Kill()
        throw 'scanner timed out'
    }
    $scannerOutput = $scanner.StandardOutput.ReadToEnd()
    $scannerError = $scanner.StandardError.ReadToEnd()
    $gameOutput = [string](Get-Content $gameOutPath -Raw -ErrorAction SilentlyContinue)
    $gameError = [string](Get-Content $gameErrPath -Raw -ErrorAction SilentlyContinue)

    $expectedHp = $WriteValue - 7
    $rewritten =
        ($scannerOutput -match ('wrote ' + $WriteValue + ' to')) -and
        ($scannerOutput -match 'NtWriteVirtualMemory x[1-9]') -and
        ($gameOutput -match ('HP=' + $expectedHp + ' '))

    [pscustomobject]@{
        success = $rewritten
        gamePid = $game.Id
        writeValue = $WriteValue
        expectedNextHp = $expectedHp
        scannerOutput = $scannerOutput
        scannerError = $scannerError
        gameOutput = $gameOutput
        gameError = $gameError
    } | ConvertTo-Json -Depth 5

    if (-not $rewritten) { exit 1 }
} finally {
    if ($scanner -and -not $scanner.HasExited) {
        try { $scanner.Kill() } catch {}
    }
    if ($game) {
        Stop-Process -Id $game.Id -Force -ErrorAction SilentlyContinue
    }
    Remove-Item $workDir -Recurse -Force -ErrorAction SilentlyContinue
}
