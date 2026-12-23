# Copyright VOLQUBIT Inc.
# For educational use only. Do not misuse.
# VOLQUBIT Inc. assumes no responsibility for any damages arising from the use of this code.

param(
    [Parameter(Mandatory)][string]$Destination,
    [Parameter(Mandatory)][string]$BinDir
)

$ErrorActionPreference = 'Stop'
$version = '2.2.163624962'
$sha256 = '0c22892cfa10b78b09ca06e7f3420bca58c6ca505a783c861ad247ff8f3b0f80'
$url = "https://api.nuget.org/v3-flatcontainer/microsoft.attestation.client/$version/" +
       "microsoft.attestation.client.$version.nupkg"

New-Item -ItemType Directory -Force -Path $Destination | Out-Null
New-Item -ItemType Directory -Force -Path $BinDir | Out-Null

$package = Join-Path $Destination 'package.nupkg'
$valid = (Test-Path -LiteralPath $package) -and
         ((Get-FileHash -LiteralPath $package -Algorithm SHA256).Hash.ToLowerInvariant() -eq $sha256)
if (-not $valid) {
    $download = Join-Path $Destination 'package.download.nupkg'
    Invoke-WebRequest -Uri $url -OutFile $download
    $actual = (Get-FileHash -LiteralPath $download -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -ne $sha256) {
        throw "Microsoft.Attestation.Client package hash mismatch: $actual"
    }
    Move-Item -LiteralPath $download -Destination $package -Force
}

$expanded = Join-Path $Destination 'expanded'
if (-not (Test-Path -LiteralPath (Join-Path $expanded 'inc\att_manager.h'))) {
    if (Test-Path -LiteralPath $expanded) {
        Remove-Item -LiteralPath $expanded -Recurse -Force
    }
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    [IO.Compression.ZipFile]::ExtractToDirectory($package, $expanded)
}

Get-ChildItem -LiteralPath (Join-Path $expanded 'bin\amd64') -Filter *.dll |
    Copy-Item -Destination $BinDir -Force
Get-ChildItem -LiteralPath (Join-Path $expanded 'deps\amd64') -Filter *.dll |
    Copy-Item -Destination $BinDir -Force
Copy-Item -LiteralPath (Join-Path $expanded 'deps\amd64\THIRD_PARTY_NOTICES.txt') `
    -Destination (Join-Path $BinDir 'MICROSOFT_ATTESTATION_THIRD_PARTY_NOTICES.txt') -Force
