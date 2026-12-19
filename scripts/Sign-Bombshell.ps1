#requires -Version 5.1
<#
.SYNOPSIS
    Sign the BOMbshell module files with a code-signing certificate.

.PARAMETER Thumbprint
    Thumbprint of a code-signing certificate in Cert:\CurrentUser\My.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Thumbprint
)

$ErrorActionPreference = 'Stop'
$cert = Get-ChildItem -Path Cert:\CurrentUser\My -CodeSigningCert | Where-Object { $_.Thumbprint -eq $Thumbprint } | Select-Object -First 1
if (-not $cert) { throw "No code-signing certificate with thumbprint $Thumbprint was found in Cert:\CurrentUser\My." }

$root = Split-Path -Parent $PSScriptRoot
$files = @(Get-ChildItem -LiteralPath (Join-Path $root 'BOMbshell') -Recurse -Include *.ps1, *.psd1, *.psm1)
foreach ($file in $files) {
    $signature = Set-AuthenticodeSignature -LiteralPath $file.FullName -Certificate $cert -TimestampServer 'http://timestamp.digicert.com'
    if ($signature.Status -ne 'Valid') {
        throw "Signing failed for $($file.FullName): $($signature.Status) $($signature.StatusMessage)"
    }
    Write-Host "Signed $($file.Name)"
}
