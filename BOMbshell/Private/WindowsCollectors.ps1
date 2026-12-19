#requires -Version 5.1

function Invoke-BombshellCertificateStoreCollector {
    param(
        [switch]$IncludeCurrentUser,
        [switch]$IncludeServiceStores
    )

    $locations = New-Object System.Collections.Generic.List[string]
    $locations.Add('Cert:\LocalMachine') | Out-Null
    if ($IncludeCurrentUser) { $locations.Add('Cert:\CurrentUser') | Out-Null }

    $count = 0
    foreach ($location in $locations) {
        if (-not (Test-Path -LiteralPath $location)) { continue }
        $stores = @(Get-ChildItem -LiteralPath $location -ErrorAction SilentlyContinue)
        foreach ($store in $stores) {
            $certs = @()
            try {
                $storePath = Join-Path $location $store.PSChildName
                $certs = @(Get-ChildItem -LiteralPath $storePath -ErrorAction Stop)
            }
            catch {
                Add-BombshellCollectorResult -Name "store:$($store.Name)" -Status 'skipped' -Detail $_.Exception.Message
                continue
            }
            foreach ($cert in $certs) {
                if ($cert -isnot [System.Security.Cryptography.X509Certificates.X509Certificate2]) { continue }
                Add-BombshellCertificate -Certificate $cert -Location "$location\$($store.Name)" -Source 'certificate-store' | Out-Null
                $count++
            }
        }
    }

    if ($IncludeServiceStores -and (Test-Path 'HKLM:\SOFTWARE\Microsoft\Cryptography\Services')) {
        $services = @(Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Cryptography\Services' -ErrorAction SilentlyContinue)
        foreach ($svc in $services) {
            $sys = Join-Path $svc.PSPath 'SystemCertificates'
            if (-not (Test-Path -LiteralPath $sys)) { continue }
            foreach ($storeName in @('My', 'Root', 'CA', 'Trust', 'TrustedPeople')) {
                $path = "Cert:\LocalMachine\$storeName"
                # Service stores are not always mounted on Cert:. Read the registry blobs instead.
                $blobPath = Join-Path $sys "$storeName\Certificates"
                if (-not (Test-Path -LiteralPath $blobPath)) { continue }
                $blobs = @(Get-ChildItem -LiteralPath $blobPath -ErrorAction SilentlyContinue)
                foreach ($blob in $blobs) {
                    try {
                        $prop = Get-ItemProperty -LiteralPath $blob.PSPath -Name Blob -ErrorAction Stop
                        if (-not $prop.Blob) { continue }
                        Import-BombshellCertificateBytes -Bytes $prop.Blob -Location "Service\$($svc.PSChildName)\$storeName" -Source 'service-certificate-store' | Out-Null
                        $count++
                    }
                    catch { }
                }
            }
        }
    }
    return $count
}

function Get-BombshellProtocolEnabledState {
    param(
        [string]$Protocol,
        [string]$Role
    )
    $base = "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\$Protocol\$Role"
    $enabled = Get-BombshellRegistryValue -Path $base -Name 'Enabled'
    $disabledByDefault = Get-BombshellRegistryValue -Path $base -Name 'DisabledByDefault'
    $enabledNumber = 0
    if ($null -ne $enabled -and [int]::TryParse([string](@($enabled)[0]), [ref]$enabledNumber)) {
        if ($enabledNumber -eq 0) { return 'disabled' }
        if ($enabledNumber -eq 1) { return 'enabled' }
    }
    $disabledNumber = 0
    if ($null -ne $disabledByDefault -and [int]::TryParse([string](@($disabledByDefault)[0]), [ref]$disabledNumber) -and $disabledNumber -eq 1) {
        return 'disabled-by-default'
    }
    return 'os-default'
}

function Test-BombshellWeakProtocolDefaultEnabled {
    param([string]$Protocol)
    $build = Get-BombshellWindowsBuild
    # Windows Server 2022 (20348) and later disable TLS 1.0/1.1 and SSL by default.
    if ($build -ge 20348) { return $false }
    if ($Protocol -in @('SSL 2.0', 'SSL 3.0', 'TLS 1.0', 'TLS 1.1', 'PCT 1.0')) { return $true }
    return $false
}

function Invoke-BombshellSchannelCollector {
    $count = 0
    $protocols = @(
        @{ Name = 'SSL 2.0'; Version = '2.0'; Weak = $true },
        @{ Name = 'SSL 3.0'; Version = '3.0'; Weak = $true },
        @{ Name = 'TLS 1.0'; Version = '1.0'; Weak = $true },
        @{ Name = 'TLS 1.1'; Version = '1.1'; Weak = $true },
        @{ Name = 'TLS 1.2'; Version = '1.2'; Weak = $false },
        @{ Name = 'TLS 1.3'; Version = '1.3'; Weak = $false },
        @{ Name = 'DTLS 1.0'; Version = '1.0'; Weak = $true },
        @{ Name = 'DTLS 1.2'; Version = '1.2'; Weak = $false }
    )
    $build = Get-BombshellWindowsBuild
    $tls13Key = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.3'
    if ($build -gt 0 -and $build -lt 20348 -and -not (Test-Path -LiteralPath $tls13Key)) {
        $protocols = @($protocols | Where-Object { $_.Name -ne 'TLS 1.3' })
        Add-BombshellFinding -Severity 'Info' -Category 'Protocol' -Title 'TLS 1.3 is not provided by this Windows build' -Detail 'Schannel TLS 1.3 is inventoried on Windows Server 2022 and Windows Server 2025. This build predates that protocol.' -Asset 'TLS 1.3'
    }

    $cipherSuites = @()
    try {
        if (Get-Command Get-TlsCipherSuite -ErrorAction SilentlyContinue) {
            $cipherSuites = @(Get-TlsCipherSuite)
        }
    }
    catch { }

    if ($cipherSuites.Count -eq 0) {
        $order = Get-BombshellRegistryValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Cryptography\Configuration\SSL\00010002' -Name 'Functions'
        if (-not $order) {
            $order = Get-BombshellRegistryValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Cryptography\Configuration\Local\SSL\00010002' -Name 'Functions'
        }
        if ($order) {
            foreach ($name in @($order)) {
                if ($name) { $cipherSuites += [pscustomobject]@{ Name = [string]$name; CipherSuite = $null; Protocols = @() } }
            }
        }
    }

    $suiteObjects = New-Object System.Collections.Generic.List[object]
    foreach ($suite in $cipherSuites) {
        $suiteName = [string]$suite.Name
        if ([string]::IsNullOrWhiteSpace($suiteName)) { continue }
        $algRefs = @(Get-BombshellCipherSuiteAlgorithms -Name $suiteName)
        $entry = [ordered]@{
            name       = $suiteName
            algorithms = @($algRefs)
        }
        $cipherId = $suite.CipherSuite
        if ($cipherId -is [array]) { $cipherId = $cipherId | Select-Object -First 1 }
        $parsedId = 0
        if ($null -ne $cipherId -and [int]::TryParse([string]$cipherId, [ref]$parsedId)) {
            $entry['identifiers'] = @(('0x{0:X2},0x{1:X2}' -f (($parsedId -shr 8) -band 0xFF), ($parsedId -band 0xFF)))
        }
        $suiteObjects.Add($entry) | Out-Null
        if ($suiteName -match 'RC4|DES|NULL|MD5|EXPORT|RC2|anon') {
            Add-BombshellFinding -Severity 'High' -Category 'WeakCipher' -Title "Weak cipher suite enabled: $suiteName" -Detail 'This suite uses a deprecated cipher, hash, or anonymous key exchange.' -Asset $suiteName
        }
    }

    foreach ($protocol in $protocols) {
        $server = Get-BombshellProtocolEnabledState -Protocol $protocol.Name -Role 'Server'
        $client = Get-BombshellProtocolEnabledState -Protocol $protocol.Name -Role 'Client'
        $ref = 'protocol/' + ($protocol.Name -replace '\s', '-').ToLowerInvariant()
        $component = [ordered]@{
            type             = 'cryptographic-asset'
            name             = $protocol.Name
            'bom-ref'        = $ref
            cryptoProperties = [ordered]@{
                assetType          = 'protocol'
                protocolProperties = [ordered]@{
                    type    = 'tls'
                    version = $protocol.Version
                }
            }
        }
        if ($protocol.Version -in @('1.2', '1.3') -and $suiteObjects.Count -gt 0) {
            $relevant = @($suiteObjects | Where-Object {
                    if ($protocol.Version -eq '1.3') { $_.name -match '^TLS_(AES|CHACHA20)' }
                    else { $_.name -notmatch '^TLS_(AES|CHACHA20)' }
                })
            if ($relevant.Count -gt 0) {
                $component.cryptoProperties.protocolProperties['cipherSuites'] = @($relevant)
            }
        }
        Add-BombshellProperty -Component $component -Name 'bombshell:serverState' -Value $server
        Add-BombshellProperty -Component $component -Name 'bombshell:clientState' -Value $client
        Add-BombshellComponent -Component $component | Out-Null
        Add-BombshellDependsOn -Ref $script:Bombshell.HostRef -DependsOn $ref
        Add-BombshellProvides -Ref $script:Bombshell.SchannelRef -Provides $ref
        foreach ($suite in $suiteObjects) {
            foreach ($alg in @($suite.algorithms)) {
                if ($alg) { Add-BombshellDependsOn -Ref $ref -DependsOn $alg }
            }
        }
        $count++

        $serverOn = ($server -eq 'enabled') -or ($server -eq 'os-default' -and (Test-BombshellWeakProtocolDefaultEnabled -Protocol $protocol.Name))
        if ($protocol.Weak -and $serverOn) {
            Add-BombshellFinding -Severity 'High' -Category 'Protocol' -Title "$($protocol.Name) server is enabled" -Detail "Schannel server state is $server. Disable legacy SSL/TLS on internet-facing and internal services." -Asset $protocol.Name -Reference $ref
        }
        if ($protocol.Name -eq 'TLS 1.3' -and $server -eq 'disabled') {
            Add-BombshellFinding -Severity 'Medium' -Category 'Protocol' -Title 'TLS 1.3 server is disabled' -Detail 'TLS 1.3 is explicitly disabled for the Schannel server role.' -Asset $protocol.Name -Reference $ref
        }
    }

    foreach ($group in @('Ciphers', 'Hashes', 'KeyExchangeAlgorithms')) {
        $root = "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\$group"
        if (-not (Test-Path -LiteralPath $root)) { continue }
        foreach ($item in @(Get-ChildItem -LiteralPath $root -ErrorAction SilentlyContinue)) {
            $enabled = Get-BombshellRegistryValue -Path $item.PSPath -Name 'Enabled'
            $groupEnabled = 0
            $groupParsed = $null -ne $enabled -and [int]::TryParse([string](@($enabled)[0]), [ref]$groupEnabled)
            if ($groupParsed -and $groupEnabled -eq 0) {
                Add-BombshellFinding -Severity 'Info' -Category 'Protocol' -Title "Schannel $group\$($item.PSChildName) disabled" -Detail 'Explicitly disabled in the Schannel registry.' -Asset $item.PSChildName
            }
            elseif ($item.PSChildName -match 'RC4|DES|MD5|NULL|RC2') {
                $state = if (-not $groupParsed) { 'os-default' } elseif ($groupEnabled -eq 0) { 'disabled' } else { 'enabled' }
                if ($state -ne 'disabled') {
                    Add-BombshellFinding -Severity 'Medium' -Category 'WeakCipher' -Title "Schannel $($item.PSChildName) is $state" -Detail "Legacy $group entry is not explicitly disabled." -Asset $item.PSChildName
                }
            }
            $null = Resolve-BombshellCipherToken -Token $item.PSChildName
            $count++
        }
    }

    return $count
}

function Invoke-BombshellPolicyCollector {
    $count = 0
    $fips = Get-BombshellRegistryValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\FipsAlgorithmPolicy' -Name 'Enabled'
    $fipsOn = ($null -ne $fips -and (ConvertTo-BombshellInt -Value $fips) -eq 1)
    $hostComponent = $null
    foreach ($item in $script:Bombshell.Components) {
        if ([string]$item['bom-ref'] -eq $script:Bombshell.HostRef) { $hostComponent = $item; break }
    }
    if ($hostComponent) {
        Add-BombshellProperty -Component $hostComponent -Name 'bombshell:fipsMode' -Value $fipsOn
    }
    if ($fipsOn) {
        Add-BombshellFinding -Severity 'Info' -Category 'Policy' -Title 'FIPS algorithm policy is enabled' -Detail 'HKLM FipsAlgorithmPolicy Enabled=1. Confirm every cryptographic module in use is FIPS-validated.'
    }
    else {
        Add-BombshellFinding -Severity 'Info' -Category 'Policy' -Title 'FIPS algorithm policy is not enabled' -Detail 'The host is not forcing FIPS-only algorithms through LSA policy.'
    }
    $count++

    foreach ($fx in @('v4.0.30319', 'v2.0.50727')) {
        foreach ($hive in @('HKLM:\SOFTWARE\Microsoft\.NETFramework', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\.NETFramework')) {
            $path = Join-Path $hive $fx
            if (-not (Test-Path -LiteralPath $path)) { continue }
            $strong = Get-BombshellRegistryValue -Path $path -Name 'SchUseStrongCrypto'
            $sysTls = Get-BombshellRegistryValue -Path $path -Name 'SystemDefaultTlsVersions'
            Add-BombshellFinding -Severity 'Info' -Category 'Policy' -Title ".NET $fx TLS defaults" -Detail "SchUseStrongCrypto=$strong; SystemDefaultTlsVersions=$sysTls" -Asset $path
            if ($fx -eq 'v4.0.30319' -and ([string]$strong -ne '1')) {
                Add-BombshellFinding -Severity 'Medium' -Category 'Policy' -Title ".NET $fx is not opted into strong crypto" -Detail 'Set SchUseStrongCrypto=1 and SystemDefaultTlsVersions=1 so .NET Framework does not negotiate TLS 1.0.' -Asset $path
            }
            $count++
        }
    }

    $kerb = Get-BombshellRegistryValue -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Kerberos\Parameters' -Name 'SupportedEncryptionTypes'
    if ($null -eq $kerb) {
        $kerb = Get-BombshellRegistryValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\Kerberos\Parameters' -Name 'SupportedEncryptionTypes'
    }
    if ($null -ne $kerb) {
        $flags = ConvertTo-BombshellInt -Value $kerb
        Add-BombshellFinding -Severity 'Info' -Category 'Protocol' -Title 'Kerberos supported encryption types' -Detail ("SupportedEncryptionTypes=0x{0:X}" -f $flags)
        if (($flags -band 0x1) -or ($flags -band 0x2) -or ($flags -band 0x4)) {
            Add-BombshellFinding -Severity 'High' -Category 'WeakAlgorithm' -Title 'Kerberos allows DES or RC4' -Detail ("SupportedEncryptionTypes=0x{0:X} includes DES or RC4 bits." -f $flags)
        }
        if ($flags -band 0x8) {
            Register-BombshellAlgorithm -Name 'AES-128-CTS-HMAC-SHA1' -Family 'AES' -Primitive 'ae' -ParameterSet '128' -Functions @('encrypt', 'decrypt') -Classical 128 -Quantum 1 | Out-Null
        }
        if ($flags -band 0x10) {
            Register-BombshellAlgorithm -Name 'AES-256-CTS-HMAC-SHA1' -Family 'AES' -Primitive 'ae' -ParameterSet '256' -Functions @('encrypt', 'decrypt') -Classical 256 -Quantum 5 | Out-Null
        }
        $count++
    }
    return $count
}

function Invoke-BombshellEndpointCollector {
    $count = 0

    try {
        $bindings = & netsh http show sslcert 2>$null
        if ($LASTEXITCODE -eq 0 -and $bindings) {
            $text = $bindings | Out-String
            $blocks = [regex]::Split($text, 'IP:port|Hostname:port')
            foreach ($block in $blocks) {
                if ($block -notmatch 'Certificate Hash\s*:\s*([0-9a-fA-F]+)') { continue }
                $hash = $Matches[1].ToUpperInvariant()
                $endpoint = ''
                if ($block -match ':\s*([0-9a-zA-Z\.\*:]+)') { $endpoint = $Matches[1].Trim() }
                $svcRef = 'service/http-sys/' + ($hash.Substring(0, [Math]::Min(12, $hash.Length)))
                $svc = [ordered]@{
                    name        = "HTTP.sys TLS $endpoint"
                    'bom-ref'   = $svcRef
                    description = 'TLS certificate bound through HTTP.sys.'
                }
                Add-BombshellProperty -Component $svc -Name 'bombshell:binding' -Value $(if ($endpoint) { $endpoint } else { 'https' })
                Add-BombshellProperty -Component $svc -Name 'bombshell:certificateThumbprint' -Value $hash
                Add-BombshellComponent -Component $svc | Out-Null
                $certRef = "certificate/$hash"
                if ($script:Bombshell.Refs.ContainsKey($certRef)) {
                    Add-BombshellDependsOn -Ref $svcRef -DependsOn $certRef
                }
                Add-BombshellDependsOn -Ref $script:Bombshell.HostRef -DependsOn $svcRef
                $count++
            }
        }
    }
    catch { }

    try {
        if (Get-Command Get-SmbServerConfiguration -ErrorAction SilentlyContinue) {
            $smb = Get-SmbServerConfiguration -ErrorAction Stop
            $ref = 'protocol/smb'
            $component = [ordered]@{
                type             = 'cryptographic-asset'
                name             = 'SMB'
                'bom-ref'        = $ref
                cryptoProperties = [ordered]@{
                    assetType          = 'protocol'
                    protocolProperties = [ordered]@{
                        type    = 'other'
                        version = $(if ($smb.EnableSMB1Protocol) { '1/2/3' } else { '2/3' })
                    }
                }
            }
            Add-BombshellProperty -Component $component -Name 'bombshell:encryptData' -Value $smb.EncryptData
            Add-BombshellProperty -Component $component -Name 'bombshell:requireSecuritySignature' -Value $smb.RequireSecuritySignature
            Add-BombshellProperty -Component $component -Name 'bombshell:enableSmb1' -Value $smb.EnableSMB1Protocol
            Add-BombshellComponent -Component $component | Out-Null
            Add-BombshellDependsOn -Ref $script:Bombshell.HostRef -DependsOn $ref
            if ($smb.EnableSMB1Protocol) {
                Add-BombshellFinding -Severity 'High' -Category 'Protocol' -Title 'SMB1 is enabled' -Detail 'SMB1 has no modern cryptographic protection and should be disabled.' -Asset 'SMB' -Reference $ref
            }
            if (-not $smb.EncryptData) {
                Add-BombshellFinding -Severity 'Medium' -Category 'Protocol' -Title 'SMB encryption is not required' -Detail 'EncryptData is false. SMB signing may still apply, but payload encryption is off.' -Asset 'SMB' -Reference $ref
            }
            if ($smb.EncryptData) {
                Register-BombshellAlgorithm -Name 'AES-128-CCM' -Family 'AES' -Primitive 'ae' -ParameterSet '128' -Mode 'ccm' -Functions @('encrypt', 'decrypt', 'tag') -Classical 128 -Quantum 1 | Out-Null
                Register-BombshellAlgorithm -Name 'AES-128-GCM' -Family 'AES' -Primitive 'ae' -ParameterSet '128' -Mode 'gcm' -Functions @('encrypt', 'decrypt', 'tag') -Classical 128 -Quantum 1 -Oid '2.16.840.1.101.3.4.1.6' | Out-Null
            }
            $count++
        }
    }
    catch { }

    try {
        $rdp = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp'
        if (Test-Path -LiteralPath $rdp) {
            $layer = Get-BombshellRegistryValue -Path $rdp -Name 'SecurityLayer'
            $min = Get-BombshellRegistryValue -Path $rdp -Name 'MinEncryptionLevel'
            $thumb = Get-BombshellRegistryValue -Path $rdp -Name 'SSLCertificateSHA1Hash'
            $ref = 'protocol/rdp'
            $component = [ordered]@{
                type             = 'cryptographic-asset'
                name             = 'RDP'
                'bom-ref'        = $ref
                cryptoProperties = [ordered]@{
                    assetType          = 'protocol'
                    protocolProperties = [ordered]@{
                        type    = 'tls'
                        version = 'rdp'
                    }
                }
            }
            Add-BombshellProperty -Component $component -Name 'bombshell:securityLayer' -Value $layer
            Add-BombshellProperty -Component $component -Name 'bombshell:minEncryptionLevel' -Value $min
            Add-BombshellComponent -Component $component | Out-Null
            Add-BombshellDependsOn -Ref $script:Bombshell.HostRef -DependsOn $ref
            if ($null -ne $layer -and (ConvertTo-BombshellInt -Value $layer -Default 2) -lt 2) {
                Add-BombshellFinding -Severity 'Medium' -Category 'Protocol' -Title 'RDP is not forced to TLS' -Detail "SecurityLayer=$layer. Prefer SecurityLayer=2 so RDP uses TLS." -Asset 'RDP' -Reference $ref
            }
            if ($thumb) {
                $hex = if ($thumb -is [byte[]]) { (ConvertTo-BombshellHex -Bytes $thumb).ToUpperInvariant() } else { ([string]$thumb).ToUpperInvariant() }
                $certRef = "certificate/$hex"
                if ($script:Bombshell.Refs.ContainsKey($certRef)) {
                    Add-BombshellDependsOn -Ref $ref -DependsOn $certRef
                }
            }
            $count++
        }
    }
    catch { }

    try {
        if (Test-Path 'WSMan:\localhost\Listener') {
            foreach ($listener in @(Get-ChildItem 'WSMan:\localhost\Listener' -ErrorAction SilentlyContinue)) {
                $transport = (Get-Item -LiteralPath (Join-Path $listener.PSPath 'Transport') -ErrorAction SilentlyContinue).Value
                $thumb = (Get-Item -LiteralPath (Join-Path $listener.PSPath 'CertificateThumbprint') -ErrorAction SilentlyContinue).Value
                $ref = 'service/winrm/' + $listener.PSChildName
                $svc = [ordered]@{
                    name      = "WinRM $transport"
                    'bom-ref' = $ref
                }
                Add-BombshellProperty -Component $svc -Name 'bombshell:transport' -Value $transport
                Add-BombshellProperty -Component $svc -Name 'bombshell:certificateThumbprint' -Value $thumb
                Add-BombshellComponent -Component $svc | Out-Null
                Add-BombshellDependsOn -Ref $script:Bombshell.HostRef -DependsOn $ref
                if ($transport -eq 'HTTP') {
                    Add-BombshellFinding -Severity 'Medium' -Category 'Protocol' -Title 'WinRM HTTP listener is present' -Detail 'HTTP WinRM does not provide TLS. Prefer an HTTPS listener with a current certificate.' -Asset $ref
                }
                if ($thumb) {
                    $certRef = 'certificate/' + ([string]$thumb).ToUpperInvariant()
                    if ($script:Bombshell.Refs.ContainsKey($certRef)) { Add-BombshellDependsOn -Ref $ref -DependsOn $certRef }
                }
                $count++
            }
        }
    }
    catch { }

    try {
        if (Get-Command Get-VpnServerConfiguration -ErrorAction SilentlyContinue) {
            $null = Get-VpnServerConfiguration -ErrorAction Stop
        }
        $ikeRoot = 'HKLM:\SYSTEM\CurrentControlSet\Services\IKEEXT'
        if (Test-Path -LiteralPath $ikeRoot) {
            $ref = 'protocol/ike'
            $component = [ordered]@{
                type             = 'cryptographic-asset'
                name             = 'IKE'
                'bom-ref'        = $ref
                cryptoProperties = [ordered]@{
                    assetType          = 'protocol'
                    protocolProperties = [ordered]@{
                        type    = 'ike'
                        version = '2'
                    }
                }
            }
            Add-BombshellComponent -Component $component | Out-Null
            Add-BombshellDependsOn -Ref $script:Bombshell.HostRef -DependsOn $ref
            $count++
        }
    }
    catch { }

    return $count
}

function Invoke-BombshellPlatformCollector {
    $count = 0

    try {
        if (Get-Command Get-Tpm -ErrorAction SilentlyContinue) {
            $tpm = Get-Tpm -ErrorAction Stop
            $ref = 'device/tpm'
            $component = [ordered]@{
                type        = 'device'
                name        = 'TPM'
                version     = [string]$tpm.ManufacturerVersion
                description = 'Trusted Platform Module'
                'bom-ref'   = $ref
            }
            Add-BombshellProperty -Component $component -Name 'bombshell:tpmPresent' -Value $tpm.TpmPresent
            Add-BombshellProperty -Component $component -Name 'bombshell:tpmReady' -Value $tpm.TpmReady
            Add-BombshellProperty -Component $component -Name 'bombshell:manufacturerIdTxt' -Value $tpm.ManufacturerIdTxt
            Add-BombshellComponent -Component $component | Out-Null
            Add-BombshellDependsOn -Ref $script:Bombshell.HostRef -DependsOn $ref
            if (-not $tpm.TpmPresent) {
                Add-BombshellFinding -Severity 'Low' -Category 'Hardware' -Title 'TPM is not present' -Detail 'No TPM was reported. Hardware-backed key protection is unavailable.' -Asset 'TPM' -Reference $ref
            }
            $count++
        }
    }
    catch { }

    try {
        if (Get-Command Get-BitLockerVolume -ErrorAction SilentlyContinue) {
            foreach ($vol in @(Get-BitLockerVolume -ErrorAction Stop)) {
                $ref = 'volume/bitlocker/' + ($vol.MountPoint -replace '[^A-Za-z0-9]', '')
                $method = [string]$vol.EncryptionMethod
                $component = [ordered]@{
                    type        = 'data'
                    name        = "BitLocker $($vol.MountPoint)"
                    'bom-ref'   = $ref
                    description = 'Volume encryption state. Recovery passwords are never collected.'
                }
                Add-BombshellProperty -Component $component -Name 'bombshell:encryptionMethod' -Value $method
                Add-BombshellProperty -Component $component -Name 'bombshell:volumeStatus' -Value $vol.VolumeStatus
                Add-BombshellProperty -Component $component -Name 'bombshell:protectionStatus' -Value $vol.ProtectionStatus
                Add-BombshellProperty -Component $component -Name 'bombshell:keyProtectorTypes' -Value ((@($vol.KeyProtector | ForEach-Object { $_.KeyProtectorType }) -join ', '))
                Add-BombshellComponent -Component $component | Out-Null
                Add-BombshellDependsOn -Ref $script:Bombshell.HostRef -DependsOn $ref
                if ($method -match 'Aes128|XtsAes128') {
                    $alg = Register-BombshellAlgorithm -Name 'AES-128-XTS' -Family 'AES' -Primitive 'block-cipher' -ParameterSet '128' -Mode 'other' -Functions @('encrypt', 'decrypt') -Classical 128 -Quantum 1
                    Add-BombshellDependsOn -Ref $ref -DependsOn $alg
                }
                elseif ($method -match 'Aes256|XtsAes256') {
                    $alg = Register-BombshellAlgorithm -Name 'AES-256-XTS' -Family 'AES' -Primitive 'block-cipher' -ParameterSet '256' -Mode 'other' -Functions @('encrypt', 'decrypt') -Classical 256 -Quantum 5
                    Add-BombshellDependsOn -Ref $ref -DependsOn $alg
                }
                if ($vol.MountPoint -match '^[Cc]:' -and [string]$vol.ProtectionStatus -ne 'On') {
                    Add-BombshellFinding -Severity 'Medium' -Category 'DataProtection' -Title 'System volume BitLocker protection is not on' -Detail "ProtectionStatus=$($vol.ProtectionStatus); VolumeStatus=$($vol.VolumeStatus)." -Asset $vol.MountPoint -Reference $ref
                }
                $count++
            }
        }
    }
    catch {
        Add-BombshellCollectorResult -Name 'bitlocker' -Status 'skipped' -Detail $_.Exception.Message
    }

    try {
        $providers = @()
        if (Get-Command Get-CngProvider -ErrorAction SilentlyContinue) {
            # Get-CngProvider is not a built-in on all SKUs. Fall back to the registry.
        }
        $provRoot = 'HKLM:\SYSTEM\CurrentControlSet\Control\Cryptography\Providers'
        if (Test-Path -LiteralPath $provRoot) {
            $providers = @(Get-ChildItem -LiteralPath $provRoot -ErrorAction SilentlyContinue | ForEach-Object { $_.PSChildName })
        }
        foreach ($name in $providers) {
            $ref = 'library/crypto-provider/' + ($name -replace '[^A-Za-z0-9._-]', '-')
            $component = [ordered]@{
                type        = 'library'
                name        = $name
                'bom-ref'   = $ref
                description = 'Windows cryptographic provider'
            }
            Add-BombshellComponent -Component $component | Out-Null
            Add-BombshellDependsOn -Ref $script:Bombshell.HostRef -DependsOn $ref
            Add-BombshellDependsOn -Ref $ref -DependsOn $script:Bombshell.SchannelRef
            $count++
        }
    }
    catch { }

    try {
        $credRoot = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows\Winlogon'
        $null = $credRoot
        # Count stored credentials without reading secrets.
        if (Get-Command cmdkey.exe -ErrorAction SilentlyContinue) {
            $lines = @(cmdkey /list 2>$null)
            $targets = @($lines | Where-Object { $_ -match 'Target:' })
            if ($targets.Count -gt 0) {
                $ref = 'credential/windows-credential-manager'
                $component = [ordered]@{
                    type             = 'cryptographic-asset'
                    name             = 'Windows Credential Manager'
                    'bom-ref'        = $ref
                    description      = 'Credential entries counted only. Usernames and secrets are not exported.'
                    cryptoProperties = [ordered]@{
                        assetType                      = 'related-crypto-material'
                        relatedCryptoMaterialProperties = [ordered]@{
                            type  = 'credential'
                            state = 'active'
                            id    = 'credential-manager'
                        }
                    }
                }
                Add-BombshellProperty -Component $component -Name 'bombshell:entryCount' -Value $targets.Count
                Add-BombshellComponent -Component $component | Out-Null
                Add-BombshellDependsOn -Ref $script:Bombshell.HostRef -DependsOn $ref
                $count++
            }
        }
    }
    catch { }

    return $count
}
