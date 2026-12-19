#requires -Version 5.1
<#
.SYNOPSIS
    Install IIS and create a local Hi website for a BOMbshell inventory.

.DESCRIPTION
    Installs the IIS web role, creates the site BOMbshell Hi, writes a page that
    says hi, and places a certificate in the local computer store. On Windows 11
    the function enables optional features. On Windows Server it installs the
    Web-Server role.

    Run this from an elevated Windows PowerShell prompt, then inventory with:
    Invoke-BombshellInventory -OutputRoot "C:\Temp\Bombshell"

.EXAMPLE
    .\Testing\Install-BombshellIisLab.ps1

.EXAMPLE
    . .\Testing\Install-BombshellIisLab.ps1
    Install-BombshellIisLab
#>
[CmdletBinding()]
param(
    [string]$SiteName = 'BOMbshell Hi',
    [string]$HostHeader = 'hi.local',
    [string]$SitePath = 'C:\inetpub\bombshell-hi',
    [int]$HttpPort = 80,
    [int]$HttpsPort = 443
)

function Test-BombshellLabAdministrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Install-BombshellIisFeatures {
    if (Get-Command Install-WindowsFeature -ErrorAction SilentlyContinue) {
        $result = Install-WindowsFeature -Name Web-Server, Web-Mgmt-Console, Web-Scripting-Tools -IncludeManagementTools
        if (-not $result.Success) {
            throw 'Install-WindowsFeature did not install the IIS web role.'
        }
        return
    }

    $features = @(
        'IIS-WebServerRole',
        'IIS-WebServer',
        'IIS-CommonHttpFeatures',
        'IIS-DefaultDocument',
        'IIS-StaticContent',
        'IIS-HttpErrors',
        'IIS-HttpLogging',
        'IIS-Security',
        'IIS-RequestFiltering',
        'IIS-Performance',
        'IIS-HttpCompressionStatic',
        'IIS-WebServerManagementTools',
        'IIS-ManagementConsole',
        'IIS-ManagementScriptingTools',
        'WAS-WindowsActivationService',
        'WAS-ProcessModel',
        'WAS-ConfigurationAPI'
    )
    foreach ($feature in $features) {
        Enable-WindowsOptionalFeature -Online -FeatureName $feature -All -NoRestart | Out-Null
    }
}

function Install-BombshellIisLab {
    [CmdletBinding()]
    param(
        [string]$SiteName = 'BOMbshell Hi',
        [string]$HostHeader = 'hi.local',
        [string]$SitePath = 'C:\inetpub\bombshell-hi',
        [int]$HttpPort = 80,
        [int]$HttpsPort = 443
    )

    if (-not (Test-BombshellLabAdministrator)) {
        throw 'Run Install-BombshellIisLab from an elevated Windows PowerShell prompt.'
    }

    Install-BombshellIisFeatures

    New-Item -ItemType Directory -Force -Path $SitePath | Out-Null
    Set-Content -LiteralPath (Join-Path $SitePath 'index.html') -Value '<!DOCTYPE html><html><body>hi</body></html>' -Encoding UTF8

    $cert = Get-ChildItem Cert:\LocalMachine\My | Where-Object { $_.FriendlyName -eq 'BOMbshell IIS Lab' } | Select-Object -First 1
    if (-not $cert) {
        $cert = New-SelfSignedCertificate -DnsName $HostHeader, 'localhost', $env:COMPUTERNAME -CertStoreLocation 'Cert:\LocalMachine\My' -FriendlyName 'BOMbshell IIS Lab' -NotAfter (Get-Date).AddYears(1) -KeyAlgorithm RSA -KeyLength 2048 -HashAlgorithm SHA256
    }

    $root = New-Object System.Security.Cryptography.X509Certificates.X509Store('Root', 'LocalMachine')
    $root.Open('ReadWrite')
    try { $root.Add($cert) } finally { $root.Close() }

    $hosts = Join-Path $env:windir 'System32\drivers\etc\hosts'
    $hostPattern = '^\s*127\.0\.0\.1\s+' + [regex]::Escape($HostHeader) + '\s*$'
    if (-not (Select-String -LiteralPath $hosts -Pattern $hostPattern -Quiet)) {
        Add-Content -LiteralPath $hosts -Value ("127.0.0.1 " + $HostHeader)
    }

    Import-Module WebAdministration -ErrorAction Stop
    if (Test-Path -LiteralPath "IIS:\Sites\$SiteName") {
        Remove-Website -Name $SiteName
    }

    New-Website -Name $SiteName -PhysicalPath $SitePath -HostHeader $HostHeader -Port $HttpPort | Out-Null
    New-WebBinding -Name $SiteName -Protocol https -Port $HttpsPort -HostHeader $HostHeader -SslFlags 1
    $https = Get-WebBinding -Name $SiteName -Protocol https -HostHeader $HostHeader
    $https.AddSslCertificate($cert.Thumbprint, 'My')

    Start-Website -Name $SiteName
    Start-Service W3SVC

    [pscustomobject]@{
        SiteName    = $SiteName
        Url         = "https://$HostHeader`:$HttpsPort/"
        Thumbprint  = $cert.Thumbprint
        Store       = 'LocalMachine\My'
        SitePath    = $SitePath
    }
}

if ($MyInvocation.InvocationName -ne '.') {
    Install-BombshellIisLab -SiteName $SiteName -HostHeader $HostHeader -SitePath $SitePath -HttpPort $HttpPort -HttpsPort $HttpsPort
}
