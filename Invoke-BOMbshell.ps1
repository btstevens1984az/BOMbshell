#requires -Version 5.1
<#
.SYNOPSIS
    Run the BOMbshell local cryptographic inventory.

.EXAMPLE
    .\Invoke-BOMbshell.ps1

.EXAMPLE
    .\Invoke-BOMbshell.ps1 -IncludeCurrentUser -OutputRoot C:\Temp
#>
[CmdletBinding()]
param(
    [string]$OutputRoot,
    [switch]$IncludeCurrentUser,
    [switch]$IncludeServiceStores,
    [string[]]$CertificatePath
)

$module = Join-Path $PSScriptRoot 'BOMbshell\BOMbshell.psd1'
Import-Module -Name $module -Force

$params = @{
    PassThru = $true
}
if ($OutputRoot) { $params['OutputRoot'] = $OutputRoot }
if ($IncludeCurrentUser) { $params['IncludeCurrentUser'] = $true }
if ($IncludeServiceStores) { $params['IncludeServiceStores'] = $true }
if ($CertificatePath) { $params['CertificatePath'] = $CertificatePath }

Invoke-BombshellInventory @params
