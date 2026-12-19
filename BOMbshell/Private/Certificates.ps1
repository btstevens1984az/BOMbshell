#requires -Version 5.1

function Get-BombshellCertificateCurve {
    param($Certificate)
    try {
        $ecdsa = [System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPublicKey($Certificate)
        if ($ecdsa) {
            $p = $ecdsa.ExportParameters($false)
            $raw = ''
            if ($p.Curve.Oid -and $p.Curve.Oid.FriendlyName) { $raw = [string]$p.Curve.Oid.FriendlyName }
            elseif ($p.Curve.Oid -and $p.Curve.Oid.Value) { $raw = [string]$p.Curve.Oid.Value }
            switch -Regex ($raw) {
                'P-?256|nistP256|prime256v1|1\.2\.840\.10045\.3\.1\.7' { return 'secp256r1' }
                'P-?384|nistP384|secp384r1|1\.3\.132\.0\.34' { return 'secp384r1' }
                'P-?521|nistP521|secp521r1|1\.3\.132\.0\.35' { return 'secp521r1' }
                default { if ($raw) { return $raw } }
            }
        }
    }
    catch { }
    return ''
}

function Get-BombshellCertificateKeySize {
    param($Certificate)
    try {
        $rsa = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($Certificate)
        if ($rsa) {
            $modulus = $rsa.ExportParameters($false).Modulus
            if ($modulus) { return ($modulus.Length * 8) }
        }
    }
    catch { }
    try {
        $ecdsa = [System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPublicKey($Certificate)
        if ($ecdsa) {
            $q = $ecdsa.ExportParameters($false).Q.X
            if ($q) { return ($q.Length * 8) }
        }
    }
    catch { }
    try {
        $dsa = [System.Security.Cryptography.X509Certificates.DSACertificateExtensions]::GetDSAPublicKey($Certificate)
        if ($dsa) {
            $y = $dsa.ExportParameters($false).Y
            if ($y) { return ($y.Length * 8) }
        }
    }
    catch { }
    try {
        $size = $Certificate.PublicKey.Key.KeySize
        if ($size -is [int] -and $size -gt 0) { return [int]$size }
    }
    catch { }
    return 0
}

function Get-BombshellPublicKeyPem {
    param($Certificate)
    try {
        $raw = $Certificate.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Cert)
        $b64 = [Convert]::ToBase64String($raw)
        $lines = New-Object System.Collections.Generic.List[string]
        for ($i = 0; $i -lt $b64.Length; $i += 64) {
            $len = [Math]::Min(64, $b64.Length - $i)
            $lines.Add($b64.Substring($i, $len)) | Out-Null
        }
        return "-----BEGIN CERTIFICATE-----`n$($lines -join "`n")`n-----END CERTIFICATE-----"
    }
    catch {
        return ''
    }
}

function Get-BombshellPrivateKeyInfo {
    param($Certificate)
    $info = [ordered]@{
        present    = [bool]$Certificate.HasPrivateKey
        exportable = $false
        provider   = ''
        mechanism  = 'Software'
        hardware   = $false
    }
    if (-not $Certificate.HasPrivateKey) { return $info }

    try {
        $rsa = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($Certificate)
        if ($rsa -is [System.Security.Cryptography.RSACng]) {
            $info.provider = [string]$rsa.Key.Provider
            $info.exportable = ([int]$rsa.Key.ExportPolicy -band 1) -eq 1 -or ([int]$rsa.Key.ExportPolicy -band 2) -eq 2
            if ($info.provider -match 'Platform|TPM|Smart Card|Passport') {
                $info.hardware = $true
                $info.mechanism = 'TPM'
            }
        }
        elseif ($rsa -is [System.Security.Cryptography.RSACryptoServiceProvider]) {
            $info.provider = [string]$rsa.CspKeyContainerInfo.ProviderName
            $info.exportable = [bool]$rsa.CspKeyContainerInfo.Exportable
            if ($rsa.CspKeyContainerInfo.HardwareDevice) {
                $info.hardware = $true
                $info.mechanism = 'HSM'
            }
        }
    }
    catch { }

    if (-not $info.provider) {
        try {
            $ecdsa = [System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPrivateKey($Certificate)
            if ($ecdsa -is [System.Security.Cryptography.ECDsaCng]) {
                $info.provider = [string]$ecdsa.Key.Provider
                $info.exportable = ([int]$ecdsa.Key.ExportPolicy -band 1) -eq 1
                if ($info.provider -match 'Platform|TPM|Smart Card|Passport') {
                    $info.hardware = $true
                    $info.mechanism = 'TPM'
                }
            }
        }
        catch { }
    }

    return $info
}

function Get-BombshellCertificateState {
    param($Certificate)
    $now = Get-Date
    if ($now -lt $Certificate.NotBefore) { return 'pre-activation' }
    if ($now -gt $Certificate.NotAfter) { return 'expired' }
    $days = ($Certificate.NotAfter - $now).TotalDays
    $notice = 90
    if ($script:Bombshell -and $script:Bombshell.ExpiryNoticeDays) { $notice = [int]$script:Bombshell.ExpiryNoticeDays }
    if ($days -le $notice) { return 'expiring' }
    return 'active'
}

function Add-BombshellCertificate {
    param(
        [Parameter(Mandatory = $true)]$Certificate,
        [string]$Location = 'unknown',
        [string]$Source = 'certificate-store',
        [string]$FileExtension = ''
    )

    if ($null -eq $Certificate) { return $null }
    $thumb = [string]$Certificate.Thumbprint
    if ([string]::IsNullOrWhiteSpace($thumb)) { return $null }
    $thumb = $thumb.ToUpperInvariant()

    if ($script:Bombshell.CertSeen.ContainsKey($thumb)) {
        $existing = $script:Bombshell.CertSeen[$thumb]
        Add-BombshellProperty -Component $existing -Name 'bombshell:location' -Value $Location
        return [string]$existing['bom-ref']
    }

    $raw = $Certificate.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Cert)
    $sha256 = Get-BombshellSha256 -Bytes $raw
    $sha1 = $thumb.ToLowerInvariant()

    $keySize = Get-BombshellCertificateKeySize -Certificate $Certificate

    $keyOid = ''
    $keyName = ''
    try {
        $keyOid = [string]$Certificate.PublicKey.Oid.Value
        $keyName = [string]$Certificate.PublicKey.Oid.FriendlyName
    }
    catch { }

    $sigOid = ''
    $sigName = ''
    try {
        $sigOid = [string]$Certificate.SignatureAlgorithm.Value
        $sigName = [string]$Certificate.SignatureAlgorithm.FriendlyName
    }
    catch { }

    $curve = Get-BombshellCertificateCurve -Certificate $Certificate
    $pubAlgRef = Resolve-BombshellPublicKeyAlgorithm -Oid $keyOid -FriendlyName $keyName -KeySize $keySize -Curve $curve
    $sigRef = Resolve-BombshellSignatureAlgorithm -Oid $sigOid -FriendlyName $sigName -KeySize $keySize

    $subject = [string]$Certificate.Subject
    $display = $Certificate.GetNameInfo([System.Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false)
    if ([string]::IsNullOrWhiteSpace($display)) { $display = $subject }
    if ([string]::IsNullOrWhiteSpace($display)) { $display = $thumb }

    $certRef = "certificate/$thumb"
    $state = Get-BombshellCertificateState -Certificate $Certificate
    $private = Get-BombshellPrivateKeyInfo -Certificate $Certificate

    $pubRef = "public-key/$thumb"
    $pubComponent = [ordered]@{
        type             = 'cryptographic-asset'
        name             = "$display public key"
        'bom-ref'        = $pubRef
        cryptoProperties = [ordered]@{
            assetType                      = 'related-crypto-material'
            relatedCryptoMaterialProperties = [ordered]@{
                type          = 'public-key'
                id            = $thumb
                state         = $(if ($state -eq 'expired' -or $state -eq 'deactivated') { 'deactivated' } elseif ($state -eq 'pre-activation') { 'pre-activation' } else { 'active' })
                algorithmRef  = $pubAlgRef
                size          = $keySize
                format        = 'X.509'
                creationDate  = (Get-BombshellIsoTime -Value $Certificate.NotBefore)
                activationDate = (Get-BombshellIsoTime -Value $Certificate.NotBefore)
                expirationDate = (Get-BombshellIsoTime -Value $Certificate.NotAfter)
                securedBy     = [ordered]@{ mechanism = 'None' }
            }
        }
    }
    $pem = Get-BombshellPublicKeyPem -Certificate $Certificate
    if ($pem) {
        $pubComponent.cryptoProperties.relatedCryptoMaterialProperties['value'] = $pem
        $pubComponent.cryptoProperties.relatedCryptoMaterialProperties['format'] = 'PEM'
    }
    Add-BombshellComponent -Component $pubComponent | Out-Null
    Add-BombshellDependsOn -Ref $pubRef -DependsOn $pubAlgRef

    $privRef = ''
    if ($private.present) {
        $privRef = "private-key/$thumb"
        $privState = if ($state -eq 'expired' -or $state -eq 'deactivated') { 'deactivated' } elseif ($state -eq 'pre-activation') { 'pre-activation' } else { 'active' }
        $privComponent = [ordered]@{
            type             = 'cryptographic-asset'
            name             = "$display private key"
            'bom-ref'        = $privRef
            description      = 'Private key metadata only. Key material is never exported.'
            cryptoProperties = [ordered]@{
                assetType                      = 'related-crypto-material'
                relatedCryptoMaterialProperties = [ordered]@{
                    type           = 'private-key'
                    id             = $thumb
                    state          = $privState
                    algorithmRef   = $pubAlgRef
                    size           = $keySize
                    format         = 'CNG/CAPI'
                    creationDate   = (Get-BombshellIsoTime -Value $Certificate.NotBefore)
                    activationDate = (Get-BombshellIsoTime -Value $Certificate.NotBefore)
                    expirationDate = (Get-BombshellIsoTime -Value $Certificate.NotAfter)
                    securedBy      = [ordered]@{
                        mechanism    = $private.mechanism
                        algorithmRef = $pubAlgRef
                    }
                }
            }
        }
        Add-BombshellProperty -Component $privComponent -Name 'bombshell:provider' -Value $private.provider
        Add-BombshellProperty -Component $privComponent -Name 'bombshell:exportable' -Value $private.exportable
        Add-BombshellProperty -Component $privComponent -Name 'bombshell:keyMaterialExported' -Value 'false'
        Add-BombshellComponent -Component $privComponent | Out-Null
        Add-BombshellDependsOn -Ref $privRef -DependsOn $pubAlgRef
        if ($private.exportable) {
            Add-BombshellFinding -Severity 'High' -Category 'KeyProtection' -Title "Exportable private key for $display" -Detail 'The private key is marked exportable. Restrict export and prefer a non-exportable CNG or TPM-backed key.' -Asset $display -Reference $privRef
        }
    }

    $certComponent = [ordered]@{
        type             = 'cryptographic-asset'
        name             = $display
        'bom-ref'        = $certRef
        hashes           = @(
            [ordered]@{ alg = 'SHA-256'; content = $sha256 }
        )
        cryptoProperties = [ordered]@{
            assetType             = 'certificate'
            certificateProperties = [ordered]@{
                subjectName           = $subject
                issuerName            = [string]$Certificate.Issuer
                notValidBefore        = (Get-BombshellIsoTime -Value $Certificate.NotBefore)
                notValidAfter         = (Get-BombshellIsoTime -Value $Certificate.NotAfter)
                signatureAlgorithmRef = $sigRef
                subjectPublicKeyRef   = $pubRef
                certificateFormat     = 'X.509'
            }
        }
    }
    if ($FileExtension) {
        $certComponent.cryptoProperties.certificateProperties['certificateExtension'] = $FileExtension.TrimStart('.')
    }

    Add-BombshellProperty -Component $certComponent -Name 'bombshell:thumbprintSha1' -Value $sha1
    Add-BombshellProperty -Component $certComponent -Name 'bombshell:serialNumber' -Value ([string]$Certificate.SerialNumber)
    Add-BombshellProperty -Component $certComponent -Name 'bombshell:state' -Value $state
    Add-BombshellProperty -Component $certComponent -Name 'bombshell:source' -Value $Source
    Add-BombshellProperty -Component $certComponent -Name 'bombshell:location' -Value $Location
    Add-BombshellProperty -Component $certComponent -Name 'bombshell:hasPrivateKey' -Value $private.present
    Add-BombshellProperty -Component $certComponent -Name 'bombshell:signatureAlgorithm' -Value $sigName
    Add-BombshellProperty -Component $certComponent -Name 'bombshell:publicKeyAlgorithm' -Value $keyName
    Add-BombshellProperty -Component $certComponent -Name 'bombshell:publicKeySize' -Value $keySize
    if ($curve) { Add-BombshellProperty -Component $certComponent -Name 'bombshell:curve' -Value $curve }

    try {
        $sans = @($Certificate.DnsNameList | ForEach-Object { $_.Unicode })
        if ($sans.Count -gt 0) {
            Add-BombshellProperty -Component $certComponent -Name 'bombshell:subjectAltName' -Value ($sans -join ', ')
        }
    }
    catch { }

    try {
        foreach ($ext in $Certificate.Extensions) {
            $name = [string]$ext.Oid.FriendlyName
            if (-not $name) { $name = [string]$ext.Oid.Value }
            $value = $ext.Format($false)
            if ($name -and $value) {
                Add-BombshellProperty -Component $certComponent -Name "bombshell:extension:$name" -Value $value
            }
        }
    }
    catch { }

    Add-BombshellComponent -Component $certComponent | Out-Null
    Add-BombshellDependsOn -Ref $certRef -DependsOn $sigRef
    Add-BombshellDependsOn -Ref $certRef -DependsOn $pubRef
    if ($privRef) { Add-BombshellDependsOn -Ref $certRef -DependsOn $privRef }
    Add-BombshellDependsOn -Ref $script:Bombshell.HostRef -DependsOn $certRef

    $script:Bombshell.CertSeen[$thumb] = $certComponent

    $days = ($Certificate.NotAfter - (Get-Date)).TotalDays
    $warningDays = 30
    $noticeDays = 90
    $longLivedDays = 398
    if ($script:Bombshell.ExpiryWarningDays) { $warningDays = [int]$script:Bombshell.ExpiryWarningDays }
    if ($script:Bombshell.ExpiryNoticeDays) { $noticeDays = [int]$script:Bombshell.ExpiryNoticeDays }
    if ($script:Bombshell.LongLivedDays) { $longLivedDays = [int]$script:Bombshell.LongLivedDays }
    if ($state -eq 'expired') {
        Add-BombshellFinding -Severity 'High' -Category 'CertificateLifecycle' -Title "Expired certificate $display" -Detail "NotAfter was $($Certificate.NotAfter.ToString('u')). Expired certificates should be removed or replaced." -Asset $display -Reference $certRef -Id 'CERT-EXPIRED'
    }
    elseif ($days -le $warningDays) {
        Add-BombshellFinding -Severity 'High' -Category 'CertificateLifecycle' -Title "Certificate $display expires within $warningDays days" -Detail ("Expires {0:u} ({1:N0} days)." -f $Certificate.NotAfter, $days) -Asset $display -Reference $certRef -Id 'CERT-EXPIRING-SOON'
    }
    elseif ($days -le $noticeDays) {
        Add-BombshellFinding -Severity 'Medium' -Category 'CertificateLifecycle' -Title "Certificate $display expires within $noticeDays days" -Detail ("Expires {0:u} ({1:N0} days)." -f $Certificate.NotAfter, $days) -Asset $display -Reference $certRef -Id 'CERT-EXPIRING'
    }
    $lifetime = ($Certificate.NotAfter - $Certificate.NotBefore).TotalDays
    if ($lifetime -gt $longLivedDays -and $state -ne 'expired') {
        Add-BombshellFinding -Severity 'Low' -Category 'CertificateLifecycle' -Title "Long-lived certificate $display" -Detail ("The certificate is valid for {0:N0} days. Long-lived certificates stay in service long after an algorithm or key is retired." -f $lifetime) -Asset $display -Reference $certRef -Id 'CERT-LONG-LIVED'
    }
    if ($private.present -and [string]$private.provider -match 'TPM|Platform Crypto|Smart Card') {
        Add-BombshellProperty -Component $certComponent -Name 'bombshell:hardwareBacked' -Value 'true'
    }

    if ($sigName -match 'md5|sha1' -or $sigOid -match '1\.2\.840\.113549\.1\.1\.4|1\.2\.840\.113549\.1\.1\.5|1\.2\.840\.10045\.4\.1') {
        Add-BombshellFinding -Severity 'High' -Category 'WeakAlgorithm' -Title "Weak signature on certificate $display" -Detail "Signature algorithm is $sigName ($sigOid)." -Asset $display -Reference $certRef
    }

    if ($Certificate.Subject -eq $Certificate.Issuer -and $Location -match 'My|WebHosting|Personal') {
        Add-BombshellFinding -Severity 'Medium' -Category 'CertificateTrust' -Title "Self-signed certificate $display in an identity store" -Detail 'A self-signed certificate in a personal or web-hosting store is not chained to a trusted issuer.' -Asset $display -Reference $certRef
    }

    return $certRef
}

function Import-BombshellCertificateBytes {
    param(
        [byte[]]$Bytes,
        [string]$Location,
        [string]$Source,
        [string]$FileExtension
    )
    $cert = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($Bytes)
    return (Add-BombshellCertificate -Certificate $cert -Location $Location -Source $Source -FileExtension $FileExtension)
}
