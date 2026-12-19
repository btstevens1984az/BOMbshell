#requires -Version 5.1
<#
.SYNOPSIS
    Create disposable lab certificates so a BOMbshell demo has something to inventory.
.DESCRIPTION
    Adds short-lived certificates to LocalMachine\My when the session is elevated.
    If the machine store denies access, the certificates are created in
    CurrentUser\My instead. Matching certificate files are written under
    C:\Temp\BOMbshell-Lab. Does not change TLS policy.
#>
[CmdletBinding()]
param(
    [string]$LabRoot = 'C:\Temp\BOMbshell-Lab'
)

if ($env:OS -ne 'Windows_NT') {
    throw 'New-BombshellLab.ps1 is for Windows.'
}

New-Item -ItemType Directory -Path $LabRoot -Force | Out-Null
New-Item -ItemType Directory -Path 'C:\Temp' -Force | Out-Null

$specs = @(
    @{ Name = 'bombshell-web'; Dns = 'bombshell-web.lab'; Days = 20; Key = 2048 },
    @{ Name = 'bombshell-api'; Dns = 'bombshell-api.lab'; Days = 400; Key = 2048 },
    @{ Name = 'bombshell-expiring'; Dns = 'bombshell-expiring.lab'; Days = 12; Key = 2048 }
)

$store = 'Cert:\LocalMachine\My'
try {
    $probe = New-SelfSignedCertificate -DnsName 'bombshell-store-probe.lab' -CertStoreLocation $store -FriendlyName 'bombshell-store-probe' -KeyLength 2048 -HashAlgorithm SHA256 -NotAfter (Get-Date).AddDays(1) -KeyExportPolicy Exportable
    Get-ChildItem -Path $store | Where-Object { $_.Thumbprint -eq $probe.Thumbprint } | Remove-Item
}
catch {
    Write-Warning 'LocalMachine\My is not writable in this session. Lab certificates will be created in CurrentUser\My. Pass -IncludeCurrentUser when you run the inventory.'
    $store = 'Cert:\CurrentUser\My'
}

foreach ($spec in $specs) {
    $cert = New-SelfSignedCertificate -DnsName $spec.Dns -CertStoreLocation $store -FriendlyName $spec.Name -KeyLength $spec.Key -HashAlgorithm SHA256 -NotAfter (Get-Date).AddDays($spec.Days) -KeyExportPolicy Exportable
    $cer = Join-Path $LabRoot ($spec.Name + '.cer')
    Export-Certificate -Cert $cert -FilePath $cer | Out-Null
    Write-Host "Created $($spec.Name) in $store thumbprint $($cert.Thumbprint) expires $($cert.NotAfter.ToString('u'))"
}

Write-Host "Lab certificates are in $store and $LabRoot"
