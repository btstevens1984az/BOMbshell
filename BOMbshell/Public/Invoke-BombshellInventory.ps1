function Invoke-BombshellInventory {
    <#
    .SYNOPSIS
        Collect a local cryptographic bill of materials and write an operations BOM folder.

    .DESCRIPTION
        BOMbshell inventories algorithms, certificates, protocols, and related key
        material. On Windows it reads certificate stores, Schannel, SMB, RDP, WinRM,
        HTTP.sys, IIS, BitLocker, TPM, directory services, certificate services, SQL
        Server, IPsec, and related roles when they are installed.

        The scan is read-only. Private key bytes, passwords, recovery keys, and
        credential secrets are never exported.

        The default output root is C:\ProgramData\BOMbshell on Windows.

    .PARAMETER ComputerName
        One or more servers. The local server runs directly. Other servers run
        through PowerShell remoting and must already have this module installed.

    .PARAMETER Credential
        Credential used for PowerShell remoting.

    .PARAMETER OutputRoot
        Folder that receives the inventory directory.

    .PARAMETER Quiet
        Suppress the progress text.

    .PARAMETER MinimumSeverity
        When set, the result exit code is 1 if any finding is at this severity or higher.

    .PARAMETER SkipFileScan
        Do not search common certificate and key locations.

    .PARAMETER Redact
        Replace the host name and certificate subject and issuer before writing files.

    .PARAMETER ExpiryWarningDays
        High finding window for certificates that expire soon. Defaults to 30.

    .PARAMETER ExpiryNoticeDays
        Medium finding window for certificates that expire later. Defaults to 90.

    .PARAMETER PassThru
        Return the export result object.
    #>
    [CmdletBinding()]
    param(
        [string[]]$ComputerName,
        [pscredential]$Credential,
        [int]$ThrottleLimit = 4,
        [string]$OutputRoot,
        [switch]$IncludeCurrentUser,
        [switch]$IncludeServiceStores,
        [bool]$ScanFiles = $true,
        [switch]$SkipFileScan,
        [string[]]$CertificatePath,
        [switch]$Quiet,
        [ValidateSet('Critical', 'High', 'Medium', 'Low', 'Info')]
        [string]$MinimumSeverity,
        [switch]$Redact,
        [int]$ExpiryWarningDays = 30,
        [int]$ExpiryNoticeDays = 90,
        [int]$LongLivedDays = 398,
        [switch]$PassThru
    )

    if ($SkipFileScan) { $ScanFiles = $false }
    if ([string]::IsNullOrWhiteSpace($OutputRoot)) {
        $OutputRoot = Get-BombshellDefaultOutputRoot
    }

    $localName = Get-BombshellHostName
    $targets = @($ComputerName | Where-Object { $_ })
    $remote = @($targets | Where-Object { $_ -and $_.ToUpperInvariant() -ne $localName.ToUpperInvariant() -and $_ -ne 'localhost' -and $_ -ne '.' })
    if ($remote.Count -gt 0) {
        $results = New-Object System.Collections.Generic.List[object]
        if ($targets.Count -ne $remote.Count) {
            $local = Invoke-BombshellInventory -OutputRoot $OutputRoot -IncludeCurrentUser:$IncludeCurrentUser -IncludeServiceStores:$IncludeServiceStores -ScanFiles:$ScanFiles -CertificatePath $CertificatePath -Quiet:$Quiet -MinimumSeverity $MinimumSeverity -Redact:$Redact -ExpiryWarningDays $ExpiryWarningDays -ExpiryNoticeDays $ExpiryNoticeDays -LongLivedDays $LongLivedDays -PassThru
            $results.Add($local) | Out-Null
        }
        foreach ($computer in $remote) {
            $sessionParams = @{ ComputerName = $computer; ErrorAction = 'Stop' }
            if ($Credential) { $sessionParams['Credential'] = $Credential }
            try {
                $session = New-PSSession @sessionParams
                try {
                    $remoteRoot = Invoke-Command -Session $session -ScriptBlock {
                        param($IncludeCurrentUser, $IncludeServiceStores, $ScanFiles, $CertificatePath, $Redact, $ExpiryWarningDays, $ExpiryNoticeDays, $LongLivedDays)
                        Import-Module BOMbshell -ErrorAction Stop
                        $run = Invoke-BombshellInventory -IncludeCurrentUser:$IncludeCurrentUser -IncludeServiceStores:$IncludeServiceStores -ScanFiles:$ScanFiles -CertificatePath $CertificatePath -Quiet -Redact:$Redact -ExpiryWarningDays $ExpiryWarningDays -ExpiryNoticeDays $ExpiryNoticeDays -LongLivedDays $LongLivedDays -PassThru
                        return $run.Folder
                    } -ArgumentList $IncludeCurrentUser, $IncludeServiceStores, $ScanFiles, $CertificatePath, $Redact, $ExpiryWarningDays, $ExpiryNoticeDays, $LongLivedDays
                    $leaf = Split-Path -Leaf $remoteRoot
                    $destination = Join-Path $OutputRoot $leaf
                    Initialize-BombshellOutputRoot -Path $OutputRoot
                    Copy-Item -FromSession $session -LiteralPath $remoteRoot -Destination $OutputRoot -Recurse -Force
                    $copied = [pscustomobject]@{
                        ComputerName = $computer
                        Folder       = $destination
                        BaseName     = $leaf
                    }
                    $results.Add($copied) | Out-Null
                    if (-not $Quiet) { Write-Host "Copied $computer inventory to $destination" }
                }
                finally {
                    Remove-PSSession -Session $session
                }
            }
            catch {
                Write-Warning "BOMbshell could not inventory $computer. $($_.Exception.Message)"
                $results.Add([pscustomobject]@{ ComputerName = $computer; Folder = ''; Error = $_.Exception.Message }) | Out-Null
            }
        }
        if ($PassThru) { return $results.ToArray() }
        return
    }

    Initialize-BombshellState
    $script:Bombshell.Quiet = [bool]$Quiet
    $script:Bombshell.Redact = [bool]$Redact
    $script:Bombshell.ExpiryWarningDays = $ExpiryWarningDays
    $script:Bombshell.ExpiryNoticeDays = $ExpiryNoticeDays
    $script:Bombshell.LongLivedDays = $LongLivedDays

    if (-not $Quiet) { Write-Host "BOMbshell inventory starting on $(Get-BombshellHostName)" }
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
        Invoke-BombshellSafe -Name 'directory' -Action { Invoke-BombshellDirectoryCollector } | Out-Null
        Invoke-BombshellSafe -Name 'adcs' -Action { Invoke-BombshellAdcsCollector } | Out-Null
        Invoke-BombshellSafe -Name 'sql' -Action { Invoke-BombshellSqlCollector } | Out-Null
        Invoke-BombshellSafe -Name 'rdp' -Action { Invoke-BombshellRdpCollector } | Out-Null
        Invoke-BombshellSafe -Name 'ipsec' -Action { Invoke-BombshellIpsecCollector } | Out-Null
        Invoke-BombshellSafe -Name 'optional-roles' -Action { Invoke-BombshellOptionalRoleCollector } | Out-Null
    }
    else {
        Add-BombshellCollectorResult -Name 'windows-collectors' -Status 'skipped' -Detail 'Windows certificate stores, Schannel, BitLocker, and TPM collectors run on Windows.'
    }

    if ($ScanFiles -or ($CertificatePath -and $CertificatePath.Count -gt 0)) {
        Invoke-BombshellSafe -Name 'certificate-files' -Action {
            Invoke-BombshellCertificateFileScan -Path $CertificatePath
        } | Out-Null
    }
    else {
        Add-BombshellCollectorResult -Name 'certificate-files' -Status 'skipped' -Detail 'File scan was skipped.'
    }

    Invoke-BombshellSafe -Name 'ssh' -Action { Invoke-BombshellSshCollector } | Out-Null
    Invoke-BombshellSafe -Name 'openssl' -Action { Invoke-BombshellOpenSslCollector } | Out-Null

    $result = Export-BombshellInventory -OutputRoot $OutputRoot
    $exitCode = Get-BombshellExitCode -Summary $result.Summary -MinimumSeverity $MinimumSeverity
    $result | Add-Member -NotePropertyName ExitCode -NotePropertyValue $exitCode -Force
    $global:LASTEXITCODE = $exitCode

    if (-not $Quiet) {
        Write-Host ""
        Write-Host "Wrote $($result.Folder)"
        Write-Host "  CBOM     $($result.CbomPath)"
        Write-Host "  Report   $($result.ReportPath)"
        Write-Host "  Findings $($result.FindingsPath)"
        Write-Host "  Assets   $($result.Summary.componentCount)   Findings $($result.Summary.findingCount)"
    }

    if ($PassThru) { return $result }
}

function Get-BombshellExitCode {
    param($Summary, [string]$MinimumSeverity)
    $failed = @($Summary.collectors | Where-Object { $_.status -eq 'failed' })
    if ($failed.Count -gt 0) { return 2 }
    if ([string]::IsNullOrWhiteSpace($MinimumSeverity)) { return 0 }
    $rank = @{ Critical = 0; High = 1; Medium = 2; Low = 3; Info = 4 }
    $limit = $rank[$MinimumSeverity]
    foreach ($name in @($rank.Keys)) {
        if ($rank[$name] -le $limit -and [int]$Summary.findingsBySeverity[$name] -gt 0) { return 1 }
    }
    return 0
}

Set-Alias -Name Invoke-OBOM -Value Invoke-BombshellInventory
