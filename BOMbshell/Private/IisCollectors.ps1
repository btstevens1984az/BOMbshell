#requires -Version 5.1

function Get-BombshellIisConfigPath {
    if (-not $env:windir) { return $null }
    $candidates = New-Object System.Collections.Generic.List[string]
    $is64BitOs = $false
    $is64BitProcess = $true
    try { $is64BitOs = [Environment]::Is64BitOperatingSystem } catch { $is64BitOs = $false }
    try { $is64BitProcess = [Environment]::Is64BitProcess } catch { $is64BitProcess = $true }
    # 32-bit Windows PowerShell on a 64-bit server is redirected away from System32.
    if ($is64BitOs -and -not $is64BitProcess) {
        $candidates.Add((Join-Path $env:windir 'Sysnative\inetsrv\config\applicationHost.config')) | Out-Null
    }
    $candidates.Add((Join-Path $env:windir 'System32\inetsrv\config\applicationHost.config')) | Out-Null
    foreach ($path in $candidates) {
        if (Test-Path -LiteralPath $path) { return $path }
    }
    return $null
}

function Get-BombshellIisVersion {
    $version = [string](Get-BombshellRegistryValue -Path 'HKLM:\SOFTWARE\Microsoft\InetStp' -Name 'VersionString')
    if ($version) { return $version }
    $major = Get-BombshellRegistryValue -Path 'HKLM:\SOFTWARE\Microsoft\InetStp' -Name 'MajorVersion'
    $minor = Get-BombshellRegistryValue -Path 'HKLM:\SOFTWARE\Microsoft\InetStp' -Name 'MinorVersion'
    if ($null -ne $major) {
        return ('{0}.{1}' -f (ConvertTo-BombshellInt -Value $major), (ConvertTo-BombshellInt -Value $minor))
    }
    return ''
}

function Get-BombshellIisSiteAccessNode {
    param(
        $Xml,
        [string]$SiteName
    )
    $escapedSite = $SiteName.Replace("'", "&apos;")
    $location = $Xml.SelectSingleNode("/configuration/location[@path='$escapedSite']")
    if ($null -ne $location) {
        $sslNode = $location.SelectSingleNode('system.webServer/security/access')
        if ($null -ne $sslNode) { return $sslNode }
    }
    foreach ($locationNode in @($Xml.SelectNodes('/configuration/location'))) {
        $path = Get-BombshellXmlAttribute -Node $locationNode -Name 'path'
        if ([string]::IsNullOrWhiteSpace($path)) { continue }
        if ($path -eq $SiteName -or $path.StartsWith($SiteName + '/')) {
            $sslNode = $locationNode.SelectSingleNode('system.webServer/security/access')
            if ($null -ne $sslNode) { return $sslNode }
        }
    }
    return $Xml.SelectSingleNode('/configuration/system.webServer/security/access')
}

function ConvertFrom-BombshellIisBindingInformation {
    param([string]$BindingInformation)
    $result = [ordered]@{
        address = ''
        port    = ''
        host    = ''
    }
    if ([string]::IsNullOrWhiteSpace($BindingInformation)) { return $result }
    $parts = $BindingInformation.Split(':')
    if ($parts.Count -ge 1) { $result.address = $parts[0] }
    if ($parts.Count -ge 2) { $result.port = $parts[1] }
    if ($parts.Count -ge 3) { $result.host = ($parts[2..($parts.Count - 1)] -join ':') }
    return $result
}

function Get-BombshellIisSslFlagNames {
    param([int]$Flags)
    $names = New-Object System.Collections.Generic.List[string]
    if (($Flags -band 1) -ne 0) { $names.Add('Sni') | Out-Null }
    if (($Flags -band 2) -ne 0) { $names.Add('CentralCertificateStore') | Out-Null }
    if (($Flags -band 4) -ne 0) { $names.Add('DisableHttp2') | Out-Null }
    if (($Flags -band 8) -ne 0) { $names.Add('DisableOcspStapling') | Out-Null }
    if (($Flags -band 16) -ne 0) { $names.Add('DisableQuic') | Out-Null }
    if (($Flags -band 32) -ne 0) { $names.Add('DisableTls13OverTcp') | Out-Null }
    if (($Flags -band 64) -ne 0) { $names.Add('DisableLegacyTls') | Out-Null }
    if ($names.Count -eq 0) { return 'None' }
    return ($names -join ',')
}

function Get-BombshellXmlAttribute {
    param(
        $Node,
        [string]$Name
    )
    if ($null -eq $Node -or $null -eq $Node.Attributes) { return $null }
    $attr = $Node.Attributes[$Name]
    if ($null -eq $attr) { return $null }
    return [string]$attr.Value
}

function Add-BombshellIisBinding {
    param(
        [string]$SiteName,
        [string]$SiteId,
        $Binding
    )

    $protocol = Get-BombshellXmlAttribute -Node $Binding -Name 'protocol'
    if ([string]::IsNullOrWhiteSpace($protocol)) { $protocol = 'http' }
    $infoText = Get-BombshellXmlAttribute -Node $Binding -Name 'bindingInformation'
    $info = ConvertFrom-BombshellIisBindingInformation -BindingInformation $infoText
    $hash = Get-BombshellXmlAttribute -Node $Binding -Name 'certificateHash'
    if ($hash) { $hash = ($hash -replace '[^0-9A-Fa-f]', '').ToUpperInvariant() }
    $store = Get-BombshellXmlAttribute -Node $Binding -Name 'certificateStoreName'
    $sslFlagsText = Get-BombshellXmlAttribute -Node $Binding -Name 'sslFlags'
    $sslFlags = 0
    if ($sslFlagsText) { [void][int]::TryParse($sslFlagsText, [ref]$sslFlags) }

    $safeSite = ($SiteName -replace '[^A-Za-z0-9._-]', '-')
    $ref = 'service/iis/' + $safeSite + '/' + ($protocol.ToLowerInvariant()) + '/' + $info.port + '/' + (($info.host -replace '[^A-Za-z0-9._-]', '-'))
    if ([string]::IsNullOrWhiteSpace($info.host)) { $ref = $ref.TrimEnd('/') + 'default' }

    $labelHost = if ($info.host) { $info.host } else { $info.address }
    $component = [ordered]@{
        name        = "IIS $SiteName $protocol $($info.port) $labelHost".Trim()
        'bom-ref'   = $ref
        description = 'IIS site binding.'
    }
    Add-BombshellProperty -Component $component -Name 'bombshell:iisSite' -Value $SiteName
    Add-BombshellProperty -Component $component -Name 'bombshell:iisSiteId' -Value $SiteId
    Add-BombshellProperty -Component $component -Name 'bombshell:protocol' -Value $protocol
    Add-BombshellProperty -Component $component -Name 'bombshell:binding' -Value $infoText
    Add-BombshellProperty -Component $component -Name 'bombshell:port' -Value $info.port
    Add-BombshellProperty -Component $component -Name 'bombshell:hostHeader' -Value $info.host
    if ($protocol -match '^(https|ftp)$' -or $hash) {
        Add-BombshellProperty -Component $component -Name 'bombshell:certificateThumbprint' -Value $hash
        Add-BombshellProperty -Component $component -Name 'bombshell:certificateStore' -Value $store
        Add-BombshellProperty -Component $component -Name 'bombshell:sslFlags' -Value (Get-BombshellIisSslFlagNames -Flags $sslFlags)
    }
    Add-BombshellComponent -Component $component | Out-Null
    Add-BombshellDependsOn -Ref $script:Bombshell.HostRef -DependsOn $ref

    if ($hash) {
        $certRef = "certificate/$hash"
        if ($script:Bombshell.Refs.ContainsKey($certRef)) {
            Add-BombshellDependsOn -Ref $ref -DependsOn $certRef
        }
        else {
            Add-BombshellFinding -Severity 'Medium' -Category 'IIS' -Title "IIS binding certificate was not found in a readable store" -Detail "Site $SiteName binding $infoText references thumbprint $hash in store $store." -Asset $SiteName -Reference $ref
        }
    }

    if ($protocol -eq 'https' -and -not $hash -and (($sslFlags -band 2) -eq 0)) {
        Add-BombshellFinding -Severity 'High' -Category 'IIS' -Title "IIS HTTPS binding has no certificate" -Detail "Site $SiteName binding $infoText has no certificate hash and is not using the central certificate store." -Asset $SiteName -Reference $ref
    }

    return $protocol
}

function Read-BombshellIisConfiguration {
    param(
        [Parameter(Mandatory = $true)][string]$Path
    )

    $xml = New-Object System.Xml.XmlDocument
    $xml.PreserveWhitespace = $false
    $xml.Load($Path)

    $count = 0
    $sitesNode = $xml.SelectSingleNode('/configuration/system.applicationHost/sites')
    if ($null -eq $sitesNode) { return 0 }

    $central = $xml.SelectSingleNode('/configuration/system.webServer/security/authentication/centralCertProvider')
    if ($null -ne $central) {
        $enabled = Get-BombshellXmlAttribute -Node $central -Name 'enabled'
        $storePath = Get-BombshellXmlAttribute -Node $central -Name 'path'
        $ref = 'service/iis/central-certificate-store'
        $component = [ordered]@{
            name        = 'IIS central certificate store'
            'bom-ref'   = $ref
            description = 'Central certificate store path only. Certificate files and passwords are not opened.'
        }
        Add-BombshellProperty -Component $component -Name 'bombshell:enabled' -Value $enabled
        Add-BombshellProperty -Component $component -Name 'bombshell:path' -Value $storePath
        Add-BombshellComponent -Component $component | Out-Null
        Add-BombshellDependsOn -Ref $script:Bombshell.HostRef -DependsOn $ref
        $count++
        if ($enabled -eq 'true' -and $storePath) {
            try {
                if (Test-Path -LiteralPath $storePath) {
                    $containers = @(Get-ChildItem -LiteralPath $storePath -File -ErrorAction SilentlyContinue | Where-Object { $_.Extension -match '^\.p(fx|12)$' })
                    foreach ($container in $containers) {
                        $fileRef = 'file/iis-ccs/' + ($container.FullName -replace '[^A-Za-z0-9._-]', '-')
                        $fileComponent = [ordered]@{
                            type        = 'file'
                            name        = $container.Name
                            'bom-ref'   = $fileRef
                            description = 'IIS central certificate store container. The file was not opened and no password was requested.'
                        }
                        Add-BombshellProperty -Component $fileComponent -Name 'bombshell:path' -Value $container.FullName
                        Add-BombshellProperty -Component $fileComponent -Name 'bombshell:length' -Value $container.Length
                        Add-BombshellComponent -Component $fileComponent | Out-Null
                        Add-BombshellDependsOn -Ref $ref -DependsOn $fileRef
                        $count++
                    }
                }
            }
            catch { }
        }
    }

    foreach ($site in @($sitesNode.SelectNodes('site'))) {
        $siteName = Get-BombshellXmlAttribute -Node $site -Name 'name'
        $siteId = Get-BombshellXmlAttribute -Node $site -Name 'id'
        if ([string]::IsNullOrWhiteSpace($siteName)) { $siteName = "site-$siteId" }

        $protocols = New-Object System.Collections.Generic.List[string]
        foreach ($binding in @($site.SelectNodes('bindings/binding'))) {
            $protocol = Add-BombshellIisBinding -SiteName $siteName -SiteId $siteId -Binding $binding
            if ($protocol) { $protocols.Add($protocol.ToLowerInvariant()) | Out-Null }
            $count++
        }

        $hasHttps = $protocols -contains 'https'
        $hasHttp = $protocols -contains 'http'
        if ($hasHttp -and -not $hasHttps) {
            Add-BombshellFinding -Severity 'Medium' -Category 'IIS' -Title "IIS site has no HTTPS binding" -Detail "Site $siteName is bound for HTTP and has no HTTPS binding." -Asset $siteName
        }

        $sslNode = Get-BombshellIisSiteAccessNode -Xml $xml -SiteName $siteName
        if ($null -ne $sslNode -and $hasHttps) {
            $accessFlags = Get-BombshellXmlAttribute -Node $sslNode -Name 'sslFlags'
            $tokens = @()
            if ($accessFlags) { $tokens = @($accessFlags -split '\s*,\s*' | Where-Object { $_ }) }
            if ($tokens -notcontains 'Ssl') {
                Add-BombshellFinding -Severity 'Medium' -Category 'IIS' -Title "IIS site does not require SSL" -Detail "Site $siteName has an HTTPS binding, but access sslFlags is '$accessFlags'." -Asset $siteName
            }
            elseif ($tokens -notcontains 'Ssl128') {
                Add-BombshellFinding -Severity 'Low' -Category 'IIS' -Title "IIS site does not require 128-bit SSL" -Detail "Site $siteName requires SSL without Ssl128." -Asset $siteName
            }
        }
    }

    foreach ($ftpSsl in @($xml.SelectNodes('//ftpServer/security/ssl'))) {
        $control = Get-BombshellXmlAttribute -Node $ftpSsl -Name 'controlChannelPolicy'
        $data = Get-BombshellXmlAttribute -Node $ftpSsl -Name 'dataChannelPolicy'
        $ref = 'protocol/iis-ftps'
        if (-not $script:Bombshell.Refs.ContainsKey($ref)) {
            $component = [ordered]@{
                type             = 'cryptographic-asset'
                name             = 'IIS FTPS'
                'bom-ref'        = $ref
                cryptoProperties = [ordered]@{
                    assetType          = 'protocol'
                    protocolProperties = [ordered]@{
                        type    = 'tls'
                        version = 'ftps'
                    }
                }
            }
            Add-BombshellProperty -Component $component -Name 'bombshell:controlChannelPolicy' -Value $control
            Add-BombshellProperty -Component $component -Name 'bombshell:dataChannelPolicy' -Value $data
            Add-BombshellComponent -Component $component | Out-Null
            Add-BombshellDependsOn -Ref $script:Bombshell.HostRef -DependsOn $ref
            if ($control -eq 'SslAllow' -or $data -eq 'SslAllow') {
                Add-BombshellFinding -Severity 'Medium' -Category 'IIS' -Title 'IIS FTP allows unencrypted channels' -Detail "controlChannelPolicy=$control; dataChannelPolicy=$data." -Asset 'IIS FTPS' -Reference $ref
            }
            $count++
        }
    }

    return $count
}

function Invoke-BombshellIisCollector {
    $config = Get-BombshellIisConfigPath
    $service = $null
    try { $service = Get-Service -Name W3SVC -ErrorAction SilentlyContinue } catch { $service = $null }

    if (-not $config -and -not $service) {
        Add-BombshellFinding -Severity 'Info' -Category 'IIS' -Title 'IIS is not installed' -Detail 'W3SVC and applicationHost.config were not found. IIS site bindings were not inventoried.' -Asset 'IIS'
        return 0
    }

    $version = Get-BombshellIisVersion
    $ref = 'service/iis'
    $component = [ordered]@{
        name        = 'Microsoft IIS'
        version     = [string]$version
        'bom-ref'   = $ref
        description = 'Internet Information Services on the local server.'
    }
    Add-BombshellProperty -Component $component -Name 'bombshell:iisConfigReadable' -Value $(if ($config) { 'true' } else { 'false' })
    if ($service) {
        Add-BombshellProperty -Component $component -Name 'bombshell:w3svcStatus' -Value ([string]$service.Status)
    }
    Add-BombshellProperty -Component $component -Name 'bombshell:configPath' -Value $config
    Add-BombshellComponent -Component $component | Out-Null
    Add-BombshellDependsOn -Ref $script:Bombshell.HostRef -DependsOn $ref

    if (-not $config) {
        Add-BombshellFinding -Severity 'Medium' -Category 'IIS' -Title 'IIS configuration could not be read' -Detail 'W3SVC is present, but applicationHost.config was not found or is not readable.' -Asset 'IIS' -Reference $ref
        return 1
    }

    try {
        $bindings = Read-BombshellIisConfiguration -Path $config
        return (1 + [int]$bindings)
    }
    catch {
        Add-BombshellFinding -Severity 'Medium' -Category 'IIS' -Title 'IIS configuration could not be read' -Detail $_.Exception.Message -Asset 'IIS' -Reference $ref
        return 1
    }
}
