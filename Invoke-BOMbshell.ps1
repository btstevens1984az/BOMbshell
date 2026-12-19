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
    [string[]]$ComputerName,
    [switch]$IncludeCurrentUser,
    [switch]$IncludeServiceStores,
    [string[]]$CertificatePath,
    [switch]$Quiet,
    [string]$MinimumSeverity,
    [switch]$Redact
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
if ($ComputerName) { $params['ComputerName'] = $ComputerName }
if ($Quiet) { $params['Quiet'] = $true }
if ($MinimumSeverity) { $params['MinimumSeverity'] = $MinimumSeverity }
if ($Redact) { $params['Redact'] = $true }

$result = Invoke-BombshellInventory @params
if ($result -and $result.ExitCode) { exit [int]$result.ExitCode }
exit 0
