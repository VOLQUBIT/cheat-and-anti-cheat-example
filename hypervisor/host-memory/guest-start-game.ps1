# Copyright VOLQUBIT Inc.
# For educational use only. Do not misuse.
# VOLQUBIT Inc. assumes no responsibility for any damages arising from the use of this code.

$ErrorActionPreference = 'Stop'
$dir = 'C:\Users\Public\acdemo-current'
$log = Join-Path $dir 'host-memory-game.log'
$err = Join-Path $dir 'host-memory-game.err.log'
$pidFile = Join-Path $dir 'host-memory-game.pid'

Remove-Item $log, $err, $pidFile -Force -ErrorAction SilentlyContinue
$game = Start-Process -FilePath (Join-Path $dir 'game.exe') `
    -RedirectStandardOutput $log `
    -RedirectStandardError $err `
    -PassThru
$game.Id | Set-Content -Path $pidFile -Encoding Ascii
Write-Output ('pid=' + $game.Id)
