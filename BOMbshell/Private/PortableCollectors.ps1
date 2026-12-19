#requires -Version 5.1

function Get-BombshellDefaultOutputRoot {
    if (Test-BombshellWindows) { return 'C:\ProgramData\BOMbshell' }
    if ($env:TEMP) { return $env:TEMP }
    return '/tmp'
}

function Initialize-BombshellOutputRoot {
    param([Parameter(Mandatory = $true)][string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) {
        New-Item -ItemType Directory -Path $Path -Force | Out-Null
    }
    if ((Test-BombshellWindows) -and ($Path -like 'C:\ProgramData\BOMbshell*')) {
        try {
            $acl = Get-Acl -LiteralPath $Path
            $acl.SetAccessRuleProtection($true, $false)
            $admin = New-Object System.Security.AccessControl.FileSystemAccessRule('BUILTIN\Administrators', 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
            $system = New-Object System.Security.AccessControl.FileSystemAccessRule('NT AUTHORITY\SYSTEM', 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
            $acl.ResetAccessRule($admin)
            $acl.AddAccessRule($system)
            Set-Acl -LiteralPath $Path -AclObject $acl
        }
        catch {
            Write-Warning "Could not restrict permissions on $Path. $($_.Exception.Message)"
        }
    }
}

function Get-BombshellHostName {
    if ($env:COMPUTERNAME) { return $env:COMPUTERNAME }
    try { return [System.Net.Dns]::GetHostName() } catch { return 'localhost' }
}

function Add-BombshellHostComponent {
    $hostname = Get-BombshellHostName
    $osName = 'Unknown OS'
    $osVersion = ''
    try {
        if (Test-BombshellWindows) {
            $os = @(Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop) | Select-Object -First 1
            $osName = [string]$os.Caption
            $osVersion = [string]$os.Version
        }
        else {
            $osName = [System.Runtime.InteropServices.RuntimeInformation]::OSDescription
            $osVersion = [Environment]::OSVersion.Version.ToString()
        }
    }
    catch {
        $osName = [Environment]::OSVersion.VersionString
        $osVersion = [Environment]::OSVersion.Version.ToString()
    }

    $component = [ordered]@{
        type        = 'operating-system'
        name        = $hostname
        version     = $osVersion
        description = $osName
        'bom-ref'   = $script:Bombshell.HostRef
    }
    Add-BombshellProperty -Component $component -Name 'bombshell:hostname' -Value $hostname
    Add-BombshellProperty -Component $component -Name 'bombshell:os' -Value $osName
    Add-BombshellProperty -Component $component -Name 'bombshell:architecture' -Value (Get-BombshellPlatform)
    Add-BombshellProperty -Component $component -Name 'bombshell:collectedAt' -Value $script:Bombshell.StartedUtc
    if (Test-BombshellWindows) {
        $release = Get-BombshellWindowsServerRelease
        $build = Get-BombshellWindowsBuild
        Add-BombshellProperty -Component $component -Name 'bombshell:windowsBuild' -Value $build
        Add-BombshellProperty -Component $component -Name 'bombshell:serverRelease' -Value $release
        if ($build -gt 0 -and $build -lt 14393) {
            Add-BombshellFinding -Severity 'Info' -Category 'Platform' -Title 'Windows build is older than the validated server range' -Detail "Build $build is outside Windows Server 2016, 2019, 2022, and 2025. Collectors still run, but this release is not a validated target." -Asset $hostname
        }
    }
    Add-BombshellComponent -Component $component | Out-Null

    $library = [ordered]@{
        type        = 'library'
        name        = $(if (Test-BombshellWindows) { 'Schannel' } else { 'Platform cryptography' })
        description = 'Cryptographic library observed on the local host.'
        'bom-ref'   = $script:Bombshell.SchannelRef
    }
    Add-BombshellComponent -Component $library | Out-Null
    Add-BombshellDependsOn -Ref $script:Bombshell.HostRef -DependsOn $script:Bombshell.SchannelRef
    return 1
}

function Invoke-BombshellCertificateFileScan {
    param(
        [string[]]$Path,
        [int]$MaxFiles = 400
    )

    $extensions = @('.cer', '.crt', '.pem', '.der', '.p7b', '.pfx', '.p12', '.key')
    $roots = New-Object System.Collections.Generic.List[string]
    foreach ($p in @($Path)) {
        if ($p -and (Test-Path -LiteralPath $p)) { $roots.Add($p) | Out-Null }
    }

    if ($roots.Count -eq 0) {
        if (Test-BombshellWindows) {
            foreach ($candidate in @('C:\ProgramData\ssh', 'C:\ProgramData\Microsoft\Crypto', "$env:ProgramFiles\OpenSSL-Win64", "$env:USERPROFILE\.ssh", 'C:\inetpub')) {
                if ($candidate -and (Test-Path -LiteralPath $candidate)) { $roots.Add($candidate) | Out-Null }
            }
        }
        else {
            foreach ($candidate in @('/etc/ssl', '/etc/pki', '/etc/ssh', "$HOME/.ssh", '/usr/local/share/ca-certificates')) {
                if ($candidate -and (Test-Path -LiteralPath $candidate)) { $roots.Add($candidate) | Out-Null }
            }
        }
    }

    $count = 0
    $seenFiles = 0
    foreach ($root in $roots) {
        $files = @()
        try {
            $files = @(Get-ChildItem -LiteralPath $root -Recurse -File -ErrorAction SilentlyContinue | Where-Object { $extensions -contains $_.Extension.ToLowerInvariant() })
        }
        catch {
            continue
        }
        foreach ($file in $files) {
            if ($seenFiles -ge $MaxFiles) { break }
            $seenFiles++
            $ext = $file.Extension.ToLowerInvariant()
            if ($ext -in @('.pfx', '.p12')) {
                $ref = "file/pkcs12/$($file.FullName -replace '[^A-Za-z0-9._-]', '-')"
                $component = [ordered]@{
                    type        = 'file'
                    name        = $file.Name
                    'bom-ref'   = $ref
                    description = 'PKCS#12 container found on disk. Contents were not opened and no password was requested.'
                }
                Add-BombshellProperty -Component $component -Name 'bombshell:path' -Value $file.FullName
                Add-BombshellProperty -Component $component -Name 'bombshell:length' -Value $file.Length
                Add-BombshellComponent -Component $component | Out-Null
                Add-BombshellDependsOn -Ref $script:Bombshell.HostRef -DependsOn $ref
                Add-BombshellFinding -Severity 'Medium' -Category 'KeyMaterial' -Title "PKCS#12 file present: $($file.Name)" -Detail "Found $($file.FullName). BOMbshell records the file and does not open it or export private keys." -Asset $file.FullName -Reference $ref
                $count++
                continue
            }

            try {
                $bytes = [System.IO.File]::ReadAllBytes($file.FullName)
                $text = ''
                try { $text = [System.Text.Encoding]::ASCII.GetString($bytes) } catch { $text = '' }
                if ($text -match 'BEGIN (RSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY') {
                    $ref = "file/private-key/$($file.FullName -replace '[^A-Za-z0-9._-]', '-')"
                    $component = [ordered]@{
                        type             = 'cryptographic-asset'
                        name             = $file.Name
                        'bom-ref'        = $ref
                        description      = 'Private key file detected. Key bytes were not copied into the inventory.'
                        cryptoProperties = [ordered]@{
                            assetType                      = 'related-crypto-material'
                            relatedCryptoMaterialProperties = [ordered]@{
                                type   = 'private-key'
                                state  = 'active'
                                format = $(if ($text -match 'ENCRYPTED') { 'PEM-encrypted' } else { 'PEM' })
                                securedBy = [ordered]@{ mechanism = $(if ($text -match 'ENCRYPTED') { 'Software' } else { 'None' }) }
                            }
                        }
                    }
                    Add-BombshellProperty -Component $component -Name 'bombshell:path' -Value $file.FullName
                    Add-BombshellProperty -Component $component -Name 'bombshell:keyMaterialExported' -Value 'false'
                    Add-BombshellComponent -Component $component | Out-Null
                    Add-BombshellDependsOn -Ref $script:Bombshell.HostRef -DependsOn $ref
                    $severity = if ($text -match 'ENCRYPTED') { 'Medium' } else { 'High' }
                    Add-BombshellFinding -Severity $severity -Category 'KeyMaterial' -Title "Private key file on disk: $($file.Name)" -Detail "$($file.FullName) contains a private key header. The inventory stores the path and protection state only." -Asset $file.FullName -Reference $ref
                    $count++
                    continue
                }

                if ($text -match 'BEGIN CERTIFICATE') {
                    $matches = [regex]::Matches($text, '-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----', 'Singleline')
                    foreach ($m in $matches) {
                        $b64 = ($m.Groups[1].Value -replace '\s', '')
                        $der = [Convert]::FromBase64String($b64)
                        Import-BombshellCertificateBytes -Bytes $der -Location $file.FullName -Source 'certificate-file' -FileExtension $ext | Out-Null
                        $count++
                    }
                }
                elseif ($ext -in @('.cer', '.crt', '.der')) {
                    Import-BombshellCertificateBytes -Bytes $bytes -Location $file.FullName -Source 'certificate-file' -FileExtension $ext | Out-Null
                    $count++
                }
            }
            catch {
                Add-BombshellCollectorResult -Name 'certificate-file' -Status 'skipped' -Items 0 -Detail "$($file.FullName): $($_.Exception.Message)"
            }
        }
    }
    return $count
}

function Invoke-BombshellSshCollector {
    $count = 0
    $dirs = New-Object System.Collections.Generic.List[string]
    if (Test-BombshellWindows) {
        if (Test-Path 'C:\ProgramData\ssh') { $dirs.Add('C:\ProgramData\ssh') | Out-Null }
    }
    else {
        if (Test-Path '/etc/ssh') { $dirs.Add('/etc/ssh') | Out-Null }
    }

    $hostKeyAlgs = New-Object System.Collections.Generic.List[string]
    foreach ($dir in $dirs) {
        $pubs = @(Get-ChildItem -LiteralPath $dir -Filter 'ssh_host_*_key.pub' -File -ErrorAction SilentlyContinue)
        foreach ($pub in $pubs) {
            try {
                $line = (Get-Content -LiteralPath $pub.FullName -TotalCount 1 -ErrorAction Stop)
                if ([string]::IsNullOrWhiteSpace($line)) { continue }
                $parts = $line.Split(' ')
                $alg = $parts[0]
                $hostKeyAlgs.Add($alg) | Out-Null
                $algRef = $null
                switch -Regex ($alg) {
                    'ssh-rsa' { $algRef = Register-BombshellAlgorithm -Name 'RSA' -Family 'RSA' -Primitive 'signature' -Functions @('sign', 'verify') -Classical 112 -Quantum 0 -Oid '1.2.840.113549.1.1.1' }
                    'ecdsa-sha2-nistp256' { $algRef = Register-BombshellAlgorithm -Name 'ECDSA-secp256r1' -Family 'ECDSA' -Primitive 'signature' -Curve 'secp256r1' -ParameterSet '256' -Functions @('sign', 'verify') -Classical 128 -Quantum 0 }
                    'ecdsa-sha2-nistp384' { $algRef = Register-BombshellAlgorithm -Name 'ECDSA-secp384r1' -Family 'ECDSA' -Primitive 'signature' -Curve 'secp384r1' -ParameterSet '384' -Functions @('sign', 'verify') -Classical 192 -Quantum 0 }
                    'ecdsa-sha2-nistp521' { $algRef = Register-BombshellAlgorithm -Name 'ECDSA-secp521r1' -Family 'ECDSA' -Primitive 'signature' -Curve 'secp521r1' -ParameterSet '521' -Functions @('sign', 'verify') -Classical 256 -Quantum 0 }
                    'ssh-ed25519' { $algRef = Register-BombshellAlgorithm -Name 'Ed25519' -Family 'EdDSA' -Primitive 'signature' -Functions @('sign', 'verify') -Classical 128 -Quantum 0 -Oid '1.3.101.112' }
                    default { $algRef = Register-BombshellAlgorithm -Name $alg -Family $alg -Primitive 'signature' -Functions @('sign', 'verify') -Quantum 0 }
                }

                $ref = "ssh-host-key/$($pub.BaseName)"
                $component = [ordered]@{
                    type             = 'cryptographic-asset'
                    name             = $pub.Name
                    'bom-ref'        = $ref
                    cryptoProperties = [ordered]@{
                        assetType                      = 'related-crypto-material'
                        relatedCryptoMaterialProperties = [ordered]@{
                            type         = 'public-key'
                            id           = $pub.Name
                            state        = 'active'
                            algorithmRef = $algRef
                            format       = 'OpenSSH'
                            value        = $line.Trim()
                            securedBy    = [ordered]@{ mechanism = 'Software' }
                        }
                    }
                }
                Add-BombshellProperty -Component $component -Name 'bombshell:path' -Value $pub.FullName
                Add-BombshellComponent -Component $component | Out-Null
                Add-BombshellDependsOn -Ref $ref -DependsOn $algRef
                Add-BombshellDependsOn -Ref $script:Bombshell.HostRef -DependsOn $ref
                if ($alg -eq 'ssh-rsa') {
                    Add-BombshellFinding -Severity 'Medium' -Category 'Protocol' -Title 'SSH host key uses ssh-rsa' -Detail "$($pub.FullName) is an RSA host key. Prefer Ed25519 or ECDSA host keys where clients allow it." -Asset $pub.FullName -Reference $ref
                }
                $count++
            }
            catch { }
        }

        $configPath = Join-Path $dir 'sshd_config'
        if (Test-Path -LiteralPath $configPath) {
            $cfg = Get-Content -LiteralPath $configPath -ErrorAction SilentlyContinue
            $interesting = @($cfg | Where-Object { $_ -match '^\s*(Ciphers|MACs|KexAlgorithms|HostKeyAlgorithms|PubkeyAcceptedAlgorithms|Protocol)\s+' })
            foreach ($line in $interesting) {
                Add-BombshellFinding -Severity 'Info' -Category 'Protocol' -Title 'OpenSSH cryptographic setting' -Detail $line.Trim() -Asset $configPath
                if ($line -match 'Ciphers\s+(.+)$') {
                    foreach ($cipher in ($Matches[1] -split ',')) {
                        Resolve-BombshellCipherToken -Token ($cipher.Trim() -replace '@.*$', '' -replace '-.*$', '') | Out-Null
                    }
                }
            }
        }
    }

    $sshService = $false
    if (Test-BombshellWindows) {
        $sshService = [bool](Get-Service -Name sshd -ErrorAction SilentlyContinue)
    }
    if ($count -gt 0 -or $sshService) {
        $protoRef = 'protocol/ssh'
        $component = [ordered]@{
            type             = 'cryptographic-asset'
            name             = 'SSH'
            'bom-ref'        = $protoRef
            cryptoProperties = [ordered]@{
                assetType          = 'protocol'
                protocolProperties = [ordered]@{
                    type    = 'ssh'
                    version = '2.0'
                }
            }
        }
        if ($hostKeyAlgs.Count -gt 0) {
            Add-BombshellProperty -Component $component -Name 'bombshell:hostKeyAlgorithms' -Value (($hostKeyAlgs | Select-Object -Unique) -join ', ')
        }
        Add-BombshellComponent -Component $component | Out-Null
        Add-BombshellDependsOn -Ref $script:Bombshell.HostRef -DependsOn $protoRef
        Add-BombshellProvides -Ref $script:Bombshell.SchannelRef -Provides $protoRef
        $count++
    }
    return $count
}

function Invoke-BombshellOpenSslCollector {
    $openssl = Get-Command openssl -ErrorAction SilentlyContinue
    if (-not $openssl) { return 0 }
    $version = ''
    try { $version = (& openssl version 2>$null | Select-Object -First 1) } catch { $version = 'openssl' }
    $ref = 'library/openssl'
    $component = [ordered]@{
        type        = 'library'
        name        = 'OpenSSL'
        version     = [string]$version
        'bom-ref'   = $ref
        description = 'OpenSSL detected on PATH.'
    }
    Add-BombshellComponent -Component $component | Out-Null
    Add-BombshellDependsOn -Ref $script:Bombshell.HostRef -DependsOn $ref

    $cnfCandidates = @()
    if (Test-BombshellWindows) {
        $cnfCandidates += @("$env:ProgramFiles\OpenSSL-Win64\bin\cnf\openssl.cnf", 'C:\Program Files\Common Files\SSL\openssl.cnf')
    }
    else {
        $cnfCandidates += @('/etc/ssl/openssl.cnf', '/usr/lib/ssl/openssl.cnf')
    }
    foreach ($cnf in $cnfCandidates) {
        if (-not (Test-Path -LiteralPath $cnf)) { continue }
        $text = Get-Content -LiteralPath $cnf -Raw -ErrorAction SilentlyContinue
        if (-not $text) { continue }
        $cfgRef = 'config/openssl'
        $cfg = [ordered]@{
            type        = 'data'
            name        = 'openssl-config'
            'bom-ref'   = $cfgRef
            description = $cnf
            data        = @(
                [ordered]@{
                    type     = 'configuration'
                    name     = 'openssl.cnf'
                    contents = [ordered]@{
                        attachment = [ordered]@{
                            contentType = 'text/plain'
                            content     = $(if ($text.Length -gt 20000) { $text.Substring(0, 20000) } else { $text })
                        }
                    }
                }
            )
        }
        Add-BombshellProperty -Component $cfg -Name 'bombshell:path' -Value $cnf
        Add-BombshellComponent -Component $cfg | Out-Null
        Add-BombshellDependsOn -Ref $ref -DependsOn $cfgRef
        if ($text -match 'MLKEM|ML-KEM|SecP256r1MLKEM768') {
            Register-BombshellAlgorithm -Name 'ML-KEM-768' -Family 'ML-KEM' -Primitive 'kem' -ParameterSet '768' -Functions @('keygen', 'encapsulate', 'decapsulate') -Classical 192 -Quantum 3 -Oid '2.16.840.1.101.3.4.4.2' | Out-Null
        }
        break
    }
    return 1
}
