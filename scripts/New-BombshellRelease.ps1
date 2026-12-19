#requires -Version 5.1
<#
.SYNOPSIS
    Build a versioned BOMbshell zip from the module manifest.
#>
[CmdletBinding()]
param(
    [string]$Destination = (Join-Path (Split-Path -Parent $PSScriptRoot) 'dist')
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$manifest = Import-PowerShellDataFile -LiteralPath (Join-Path $root 'BOMbshell\BOMbshell.psd1')
$version = [string]$manifest.ModuleVersion
New-Item -ItemType Directory -Path $Destination -Force | Out-Null
$stage = Join-Path $Destination ("BOMbshell-" + $version)
if (Test-Path -LiteralPath $stage) { Remove-Item -LiteralPath $stage -Recurse -Force }
New-Item -ItemType Directory -Path $stage | Out-Null
Copy-Item -LiteralPath (Join-Path $root 'BOMbshell') -Destination (Join-Path $stage 'BOMbshell') -Recurse
Copy-Item -LiteralPath (Join-Path $root 'Invoke-BOMbshell.ps1') -Destination $stage
Copy-Item -LiteralPath (Join-Path $root 'README.md') -Destination $stage
Copy-Item -LiteralPath (Join-Path $root 'LICENSE') -Destination $stage
$zip = Join-Path $Destination ("BOMbshell-" + $version + ".zip")
if (Test-Path -LiteralPath $zip) { Remove-Item -LiteralPath $zip -Force }
Compress-Archive -Path (Join-Path $stage '*') -DestinationPath $zip
Write-Host "Wrote $zip"
