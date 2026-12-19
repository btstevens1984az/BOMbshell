#requires -Version 5.1
<#
.SYNOPSIS
    Remove the BOMbshell IIS Hi lab, its certificate, and the IIS features.

.DESCRIPTION
    Stops and removes the BOMbshell Hi website, deletes the BOMbshell IIS Lab
    certificate from the local computer stores, removes the hi.local hosts entry,
    and uninstalls the IIS features the lab enabled. On Windows 11 the function
    disables optional features. On Windows Server it uninstalls the Web-Server role.

    Run this from an elevated Windows PowerShell prompt.

.EXAMPLE
    .\Testing\Uninstall-BombshellIisLab.ps1

.EXAMPLE
    . .\Testing\Uninstall-BombshellIisLab.ps1
    Uninstall-BombshellIisLab
#>
[CmdletBinding()]
param(
    [string]$SiteName = 'BOMbshell Hi',
    [string]$HostHeader = 'hi.local',
    [string]$SitePath = 'C:\inetpub\bombshell-hi',
    [int]$HttpsPort = 443
)

function Test-BombshellLabAdministrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Uninstall-BombshellIisFeatures {
    if (Get-Command Uninstall-WindowsFeature -ErrorAction SilentlyContinue) {
        Uninstall-WindowsFeature -Name Web-Server, Web-Mgmt-Console, Web-Scripting-Tools | Out-Null
        return
    }

    $features = @(
        'IIS-ManagementScriptingTools',
        'IIS-ManagementConsole',
        'IIS-WebServerManagementTools',
        'IIS-HttpCompressionStatic',
        'IIS-Performance',
        'IIS-RequestFiltering',
        'IIS-Security',
        'IIS-HttpLogging',
        'IIS-HttpErrors',
        'IIS-StaticContent',
        'IIS-DefaultDocument',
        'IIS-CommonHttpFeatures',
        'IIS-WebServer',
        'IIS-WebServerRole',
        'WAS-ConfigurationAPI',
        'WAS-ProcessModel',
        'WAS-WindowsActivationService'
    )
    foreach ($feature in $features) {
        Disable-WindowsOptionalFeature -Online -FeatureName $feature -NoRestart -ErrorAction SilentlyContinue | Out-Null
    }
}

function Uninstall-BombshellIisLab {
    [CmdletBinding()]
    param(
        [string]$SiteName = 'BOMbshell Hi',
        [string]$HostHeader = 'hi.local',
        [string]$SitePath = 'C:\inetpub\bombshell-hi',
        [int]$HttpsPort = 443
    )

    if (-not (Test-BombshellLabAdministrator)) {
        throw 'Run Uninstall-BombshellIisLab from an elevated Windows PowerShell prompt.'
    }

    if (Get-Module -ListAvailable WebAdministration) {
        Import-Module WebAdministration -ErrorAction SilentlyContinue
        if (Test-Path -LiteralPath "IIS:\Sites\$SiteName") {
            Stop-Website -Name $SiteName -ErrorAction SilentlyContinue
            Remove-Website -Name $SiteName
        }
        if (Test-Path -LiteralPath "IIS:\AppPools\$SiteName") {
            Remove-WebAppPool -Name $SiteName
        }
    }

    $sslTarget = '{0}:{1}' -f $HostHeader, $HttpsPort
    netsh http delete sslcert hostnameport=$sslTarget | Out-Null

    foreach ($storeName in @('My', 'Root')) {
        Get-ChildItem "Cert:\LocalMachine\$storeName" -ErrorAction SilentlyContinue |
            Where-Object { $_.FriendlyName -eq 'BOMbshell IIS Lab' -or $_.Subject -like ('*' + $HostHeader + '*') } |
            ForEach-Object { Remove-Item -LiteralPath $_.PSPath -Force }
    }

    if (Test-Path -LiteralPath $SitePath) {
        Remove-Item -LiteralPath $SitePath -Recurse -Force
    }

    $hosts = Join-Path $env:windir 'System32\drivers\etc\hosts'
    if (Test-Path -LiteralPath $hosts) {
        $pattern = '^\s*127\.0\.0\.1\s+' + [regex]::Escape($HostHeader) + '\s*$'
        $kept = @(Get-Content -LiteralPath $hosts | Where-Object { $_ -notmatch $pattern })
        Set-Content -LiteralPath $hosts -Value $kept -Encoding ASCII
    }

    Uninstall-BombshellIisFeatures
    Write-Host 'BOMbshell IIS lab removed.'
}

if ($MyInvocation.InvocationName -ne '.') {
    Uninstall-BombshellIisLab -SiteName $SiteName -HostHeader $HostHeader -SitePath $SitePath -HttpsPort $HttpsPort
}
