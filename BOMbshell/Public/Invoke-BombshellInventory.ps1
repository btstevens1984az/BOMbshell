function Invoke-BombshellInventory {
    <#
    .SYNOPSIS
        Collect a local cryptographic bill of materials and write an operations BOM folder.

    .DESCRIPTION
        BOMbshell inventories the cryptographic assets a CBOM describes:
        algorithms, certificates, protocols, and related key material. On Windows it
        reads certificate stores, Schannel protocol and cipher configuration, SMB, RDP,
        WinRM, HTTP.sys bindings, IIS sites and HTTPS bindings, BitLocker, TPM,
        CNG providers, .NET TLS policy, Kerberos encryption types, OpenSSH host
        keys, and certificate files.

        The Windows collectors target Windows Server 2016, Windows Server 2019,
        Windows Server 2022, and Windows Server 2025. On a Microsoft IIS server
        the inventory also includes site bindings, HTTPS certificates, SSL
        requirements, and FTP SSL policy.

        The scan is read-only. Private key bytes, passwords, recovery keys, and
        credential secrets are never exported.

        Output is written under the output root, C:\Temp on Windows, in a folder named
        ServerName-yyyyMMdd-HHmmss-OBOM.

    .PARAMETER OutputRoot
        Folder that receives the inventory directory. Defaults to C:\Temp on Windows.

    .PARAMETER IncludeCurrentUser
        Also read the current user's certificate stores.

    .PARAMETER IncludeServiceStores
        Also read service-account certificate stores from the registry.

    .PARAMETER ScanFiles
        Search common certificate and key locations. Defaults to true.

    .PARAMETER CertificatePath
        Extra files or folders to scan for certificates and key containers.

    .PARAMETER PassThru
        Return the export result object.

    .EXAMPLE
        Invoke-BombshellInventory

    .EXAMPLE
        Invoke-BombshellInventory -IncludeCurrentUser -IncludeServiceStores -PassThru
    #>
    [CmdletBinding()]
    param(
        [string]$OutputRoot,
        [switch]$IncludeCurrentUser,
        [switch]$IncludeServiceStores,
        [bool]$ScanFiles = $true,
        [string[]]$CertificatePath,
        [switch]$PassThru
    )

    Initialize-BombshellState

    if ([string]::IsNullOrWhiteSpace($OutputRoot)) {
        $OutputRoot = Get-BombshellDefaultOutputRoot
    }

    Write-Host "BOMbshell inventory starting on $(Get-BombshellHostName)"
    Invoke-BombshellSafe -Name 'host' -Action { Add-BombshellHostComponent } | Out-Null

    if (Test-BombshellWindows) {
        Invoke-BombshellSafe -Name 'certificate-stores' -Action {
            Invoke-BombshellCertificateStoreCollector -IncludeCurrentUser:$IncludeCurrentUser -IncludeServiceStores:$IncludeServiceStores
        } | Out-Null
        Invoke-BombshellSafe -Name 'schannel' -Action { Invoke-BombshellSchannelCollector } | Out-Null
        Invoke-BombshellSafe -Name 'policy' -Action { Invoke-BombshellPolicyCollector } | Out-Null
        Invoke-BombshellSafe -Name 'endpoints' -Action { Invoke-BombshellEndpointCollector } | Out-Null
        Invoke-BombshellSafe -Name 'iis' -Action { Invoke-BombshellIisCollector } | Out-Null
        Invoke-BombshellSafe -Name 'platform' -Action { Invoke-BombshellPlatformCollector } | Out-Null
    }
    else {
        Add-BombshellCollectorResult -Name 'windows-collectors' -Status 'skipped' -Detail 'Windows certificate stores, Schannel, BitLocker, and TPM collectors run on Windows.'
    }

    if ($ScanFiles -or ($CertificatePath -and $CertificatePath.Count -gt 0)) {
        Invoke-BombshellSafe -Name 'certificate-files' -Action {
            Invoke-BombshellCertificateFileScan -Path $CertificatePath
        } | Out-Null
    }

    Invoke-BombshellSafe -Name 'ssh' -Action { Invoke-BombshellSshCollector } | Out-Null
    Invoke-BombshellSafe -Name 'openssl' -Action { Invoke-BombshellOpenSslCollector } | Out-Null

    $result = Export-BombshellInventory -OutputRoot $OutputRoot

    Write-Host ""
    Write-Host "Wrote $($result.Folder)"
    Write-Host "  CBOM     $($result.CbomPath)"
    Write-Host "  Report   $($result.ReportPath)"
    Write-Host "  Findings $($result.FindingsPath)"
    Write-Host "  Assets   $($result.Summary.componentCount)   Findings $($result.Summary.findingCount)"

    if ($PassThru) { return $result }
}

Set-Alias -Name Invoke-OBOM -Value Invoke-BombshellInventory
