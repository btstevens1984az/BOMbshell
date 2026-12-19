#requires -Version 5.1

function Get-BombshellPlatform {
    $arch = $env:PROCESSOR_ARCHITECTURE
    if ([string]::IsNullOrWhiteSpace($arch)) {
        try { $arch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString() } catch { $arch = '' }
    }
    switch -Regex ($arch) {
        'AMD64|X64|x86_64' { return 'x86_64' }
        'X86|i386|i686' { return 'x86_32' }
        'ARM64|AARCH64' { return 'armv8-a' }
        'ARM' { return 'armv7-a' }
        default { return 'unknown' }
    }
}

function Register-BombshellAlgorithm {
    param(
        [Parameter(Mandatory = $true)][string]$Name,
        [string]$Family = '',
        [string]$Primitive = 'unknown',
        [string]$ParameterSet = '',
        [string]$Curve = '',
        [string]$Mode = '',
        [string]$Padding = '',
        [string[]]$Functions = @(),
        [int]$Classical = -1,
        [int]$Quantum = -1,
        [string]$Oid = '',
        [string]$ExecutionEnvironment = 'software-plain-ram',
        [string[]]$Certification = @('none')
    )

    if ($script:Bombshell.AlgorithmRef.ContainsKey($Name)) {
        return $script:Bombshell.AlgorithmRef[$Name]
    }

    $ref = 'algorithm/' + ($Name -replace '[^A-Za-z0-9._-]', '-')
    $suffix = 2
    $candidate = $ref
    while ($script:Bombshell.Refs.ContainsKey($candidate)) {
        $candidate = "$ref-$suffix"
        $suffix++
    }
    $ref = $candidate

    $props = [ordered]@{
        primitive             = $Primitive
        executionEnvironment  = $ExecutionEnvironment
        implementationPlatform = (Get-BombshellPlatform)
        certificationLevel    = @($Certification)
    }
    if ($ParameterSet) { $props['parameterSetIdentifier'] = $ParameterSet }
    if ($Curve) { $props['curve'] = $Curve }
    if ($Mode) { $props['mode'] = $Mode }
    if ($Padding) { $props['padding'] = $Padding }
    if ($Functions -and $Functions.Count -gt 0) { $props['cryptoFunctions'] = @($Functions) }
    if ($Classical -ge 0) { $props['classicalSecurityLevel'] = $Classical }
    if ($Quantum -ge 0) { $props['nistQuantumSecurityLevel'] = $Quantum }

    $crypto = [ordered]@{
        assetType           = 'algorithm'
        algorithmProperties = $props
    }
    if ($Oid) { $crypto['oid'] = $Oid }

    $component = [ordered]@{
        type             = 'cryptographic-asset'
        name             = $Name
        'bom-ref'        = $ref
        cryptoProperties = $crypto
    }

    if ($Family) {
        Add-BombshellProperty -Component $component -Name 'bombshell:algorithmFamily' -Value $Family
    }
    Add-BombshellComponent -Component $component | Out-Null
    $script:Bombshell.AlgorithmRef[$Name] = $ref

    if ($script:Bombshell.Refs.ContainsKey($script:Bombshell.SchannelRef)) {
        Add-BombshellProvides -Ref $script:Bombshell.SchannelRef -Provides $ref
    }

    if ($Quantum -eq 0 -and $Primitive -in @('signature', 'pke', 'key-agree', 'kem')) {
        Add-BombshellFinding -Severity 'Medium' -Category 'PostQuantum' -Title "$Name is not quantum-safe" -Detail 'Public-key algorithms based on integer factorization or discrete logarithms are vulnerable to a cryptographically relevant quantum computer. Inventory them for a later migration to ML-KEM, ML-DSA, or SLH-DSA.' -Asset $Name -Reference $ref
    }
    if ($Name -match 'MD5|SHA-?1|SHA1') {
        Add-BombshellFinding -Severity 'High' -Category 'WeakAlgorithm' -Title "$Name is a weak hash or signature" -Detail 'MD5 and SHA-1 are collision-broken for signatures and should not protect certificates, code, or protocol handshakes.' -Asset $Name -Reference $ref
    }
    if ($Name -match '^(DES|3DES|RC4|RC2|NULL)') {
        Add-BombshellFinding -Severity 'High' -Category 'WeakAlgorithm' -Title "$Name is a weak cipher" -Detail 'DES, 3DES, RC4, RC2, and NULL ciphers are deprecated for TLS and data protection.' -Asset $Name -Reference $ref
    }

    return $ref
}

function Resolve-BombshellSignatureAlgorithm {
    param(
        [string]$Oid,
        [string]$FriendlyName,
        [int]$KeySize = 0
    )

    $label = $FriendlyName
    if ([string]::IsNullOrWhiteSpace($label)) { $label = $Oid }
    $normalized = ($label + ' ' + $Oid).ToUpperInvariant()

    $hashName = ''
    $hashOid = ''
    $hashBits = ''
    $classicalHash = 0
    $quantumHash = 0
    if ($normalized -match 'SHA512|SHA-512|1\.2\.840\.113549\.1\.1\.13|2\.16\.840\.1\.101\.3\.4\.2\.3') {
        $hashName = 'SHA-512'; $hashOid = '2.16.840.1.101.3.4.2.3'; $classicalHash = 256; $quantumHash = 5
    }
    elseif ($normalized -match 'SHA384|SHA-384|1\.2\.840\.113549\.1\.1\.12|2\.16\.840\.1\.101\.3\.4\.2\.2') {
        $hashName = 'SHA-384'; $hashOid = '2.16.840.1.101.3.4.2.2'; $classicalHash = 192; $quantumHash = 4
    }
    elseif ($normalized -match 'SHA256|SHA-256|1\.2\.840\.113549\.1\.1\.11|2\.16\.840\.1\.101\.3\.4\.2\.1') {
        $hashName = 'SHA-256'; $hashOid = '2.16.840.1.101.3.4.2.1'; $classicalHash = 128; $quantumHash = 2
    }
    elseif ($normalized -match 'SHA1|SHA-1|1\.2\.840\.113549\.1\.1\.5|1\.2\.840\.10045\.4\.1') {
        $hashName = 'SHA-1'; $hashOid = '1.3.14.3.2.26'; $classicalHash = 80; $quantumHash = 0
        $hashBits = '160'
    }
    elseif ($normalized -match 'MD5|1\.2\.840\.113549\.1\.1\.4') {
        $hashName = 'MD5'; $hashOid = '1.2.840.113549.2.5'; $classicalHash = 64; $quantumHash = 0
        $hashBits = '128'
    }

    if (-not $hashBits -and $hashName) {
        $hashBits = ($hashName -replace '[^0-9]', '')
    }

    if ($hashName) {
        Register-BombshellAlgorithm -Name $hashName -Family $hashName.Replace('-', '') -Primitive 'hash' -ParameterSet $hashBits -Functions @('digest') -Classical $classicalHash -Quantum $quantumHash -Oid $hashOid | Out-Null
    }

    $padding = ''
    $family = 'signature'
    $primitive = 'signature'
    $name = $label
    if ([string]::IsNullOrWhiteSpace($name)) { $name = 'UnknownSignature' }

    if ($normalized -match 'ECDSA|1\.2\.840\.10045\.4') {
        $family = 'ECDSA'
        $name = if ($hashName) { "ECDSA-$hashName" } else { 'ECDSA' }
        if ($KeySize -gt 0) { $name = "$name-$KeySize" }
    }
    elseif ($normalized -match 'PSS|1\.2\.840\.113549\.1\.1\.10') {
        $family = 'RSASSA-PSS'
        $padding = 'other'
        $name = if ($hashName) { "RSA-PSS-$hashName" } else { 'RSA-PSS' }
        if ($KeySize -gt 0) { $name = "$name-$KeySize" }
    }
    elseif ($normalized -match 'RSA|1\.2\.840\.113549\.1\.1') {
        $family = 'RSASSA-PKCS1'
        $padding = 'pkcs1v15'
        $name = if ($hashName) { "RSA-PKCS1-1.5-$hashName" } else { 'RSA-PKCS1-1.5' }
        if ($KeySize -gt 0) { $name = "$name-$KeySize" }
    }
    elseif ($normalized -match 'DSA|1\.2\.840\.10040') {
        $family = 'DSA'
        $name = if ($hashName) { "DSA-$hashName" } else { 'DSA' }
    }
    elseif ($normalized -match 'ED25519|1\.3\.101\.112') {
        $family = 'EdDSA'
        $name = 'Ed25519'
    }

    $classical = 0
    if ($KeySize -ge 4096) { $classical = 140 }
    elseif ($KeySize -ge 3072) { $classical = 128 }
    elseif ($KeySize -ge 2048) { $classical = 112 }
    elseif ($KeySize -ge 256 -and $family -eq 'ECDSA') { $classical = 128 }
    elseif ($KeySize -ge 384 -and $family -eq 'ECDSA') { $classical = 192 }
    elseif ($KeySize -gt 0 -and $KeySize -lt 2048 -and $family -like 'RSA*') { $classical = 80 }

    $functions = @('sign', 'verify')
    return (Register-BombshellAlgorithm -Name $name -Family $family -Primitive $primitive -ParameterSet $(if ($KeySize -gt 0) { [string]$KeySize } else { '' }) -Padding $padding -Functions $functions -Classical $classical -Quantum 0 -Oid $Oid)
}

function Resolve-BombshellPublicKeyAlgorithm {
    param(
        [string]$Oid,
        [string]$FriendlyName,
        [int]$KeySize = 0,
        [string]$Curve = ''
    )

    $normalized = ("$FriendlyName $Oid $Curve").ToUpperInvariant()
    if ($normalized -match 'EC|1\.2\.840\.10045\.2\.1|ECDSA') {
        $curveName = $Curve
        if (-not $curveName) {
            if ($KeySize -ge 521) { $curveName = 'secp521r1' }
            elseif ($KeySize -ge 384) { $curveName = 'secp384r1' }
            elseif ($KeySize -ge 256) { $curveName = 'secp256r1' }
        }
        $name = if ($curveName) { "ECDSA-$curveName" } else { 'ECDSA' }
        $classical = 0
        if ($KeySize -ge 521) { $classical = 256 }
        elseif ($KeySize -ge 384) { $classical = 192 }
        elseif ($KeySize -ge 256) { $classical = 128 }
        elseif ($KeySize -gt 0) { $classical = 80 }
        return (Register-BombshellAlgorithm -Name $name -Family 'ECDSA' -Primitive 'signature' -ParameterSet $(if ($KeySize -gt 0) { [string]$KeySize } else { '' }) -Curve $curveName -Functions @('keygen', 'sign', 'verify') -Classical $classical -Quantum 0 -Oid $(if ($Oid) { $Oid } else { '1.2.840.10045.2.1' }))
    }

    if ($normalized -match 'RSA|1\.2\.840\.113549\.1\.1\.1') {
        $name = if ($KeySize -gt 0) { "RSA-$KeySize" } else { 'RSA' }
        $classical = 0
        if ($KeySize -ge 4096) { $classical = 140 }
        elseif ($KeySize -ge 3072) { $classical = 128 }
        elseif ($KeySize -ge 2048) { $classical = 112 }
        elseif ($KeySize -gt 0) { $classical = 80 }
        if ($KeySize -gt 0 -and $KeySize -lt 2048) {
            Add-BombshellFinding -Severity 'High' -Category 'WeakKey' -Title "RSA key shorter than 2048 bits ($KeySize)" -Detail 'RSA keys under 2048 bits are below current baseline guidance and should be replaced.' -Asset $name
        }
        return (Register-BombshellAlgorithm -Name $name -Family 'RSA' -Primitive 'pke' -ParameterSet $(if ($KeySize -gt 0) { [string]$KeySize } else { '' }) -Padding 'pkcs1v15' -Functions @('keygen', 'encrypt', 'decrypt', 'sign', 'verify') -Classical $classical -Quantum 0 -Oid $(if ($Oid) { $Oid } else { '1.2.840.113549.1.1.1' }))
    }

    if ($normalized -match 'DSA|1\.2\.840\.10040\.4\.1') {
        $name = if ($KeySize -gt 0) { "DSA-$KeySize" } else { 'DSA' }
        return (Register-BombshellAlgorithm -Name $name -Family 'DSA' -Primitive 'signature' -ParameterSet $(if ($KeySize -gt 0) { [string]$KeySize } else { '' }) -Functions @('keygen', 'sign', 'verify') -Classical 112 -Quantum 0 -Oid $Oid)
    }

    $fallback = if ($FriendlyName) { $FriendlyName } elseif ($Oid) { "PublicKey-$Oid" } else { 'UnknownPublicKey' }
    return (Register-BombshellAlgorithm -Name $fallback -Family $fallback -Primitive 'unknown' -ParameterSet $(if ($KeySize -gt 0) { [string]$KeySize } else { '' }) -Functions @('unknown') -Quantum 0 -Oid $Oid)
}

function Resolve-BombshellCipherToken {
    param([string]$Token)
    $t = $Token.ToUpperInvariant()
    switch -Regex ($t) {
        '^AES_?256_?GCM$|^AES256GCM$' {
            return (Register-BombshellAlgorithm -Name 'AES-256-GCM' -Family 'AES' -Primitive 'ae' -ParameterSet '256' -Mode 'gcm' -Functions @('encrypt', 'decrypt', 'tag') -Classical 256 -Quantum 5 -Oid '2.16.840.1.101.3.4.1.46')
        }
        '^AES_?128_?GCM$|^AES128GCM$' {
            return (Register-BombshellAlgorithm -Name 'AES-128-GCM' -Family 'AES' -Primitive 'ae' -ParameterSet '128' -Mode 'gcm' -Functions @('encrypt', 'decrypt', 'tag') -Classical 128 -Quantum 1 -Oid '2.16.840.1.101.3.4.1.6')
        }
        '^AES_?256_?CCM' {
            return (Register-BombshellAlgorithm -Name 'AES-256-CCM' -Family 'AES' -Primitive 'ae' -ParameterSet '256' -Mode 'ccm' -Functions @('encrypt', 'decrypt', 'tag') -Classical 256 -Quantum 5)
        }
        '^AES_?128_?CCM' {
            return (Register-BombshellAlgorithm -Name 'AES-128-CCM' -Family 'AES' -Primitive 'ae' -ParameterSet '128' -Mode 'ccm' -Functions @('encrypt', 'decrypt', 'tag') -Classical 128 -Quantum 1)
        }
        '^AES_?256' {
            return (Register-BombshellAlgorithm -Name 'AES-256-CBC' -Family 'AES' -Primitive 'block-cipher' -ParameterSet '256' -Mode 'cbc' -Padding 'pkcs7' -Functions @('encrypt', 'decrypt') -Classical 256 -Quantum 5 -Oid '2.16.840.1.101.3.4.1.42')
        }
        '^AES_?128' {
            return (Register-BombshellAlgorithm -Name 'AES-128-CBC' -Family 'AES' -Primitive 'block-cipher' -ParameterSet '128' -Mode 'cbc' -Padding 'pkcs7' -Functions @('encrypt', 'decrypt') -Classical 128 -Quantum 1 -Oid '2.16.840.1.101.3.4.1.2')
        }
        'CHACHA20' {
            return (Register-BombshellAlgorithm -Name 'ChaCha20-Poly1305' -Family 'ChaCha20' -Primitive 'ae' -ParameterSet '256' -Functions @('encrypt', 'decrypt', 'tag') -Classical 256 -Quantum 5)
        }
        '3DES|TRIPLEDES' {
            return (Register-BombshellAlgorithm -Name '3DES-CBC' -Family '3DES' -Primitive 'block-cipher' -ParameterSet '168' -Mode 'cbc' -Functions @('encrypt', 'decrypt') -Classical 112 -Quantum 0)
        }
        '^DES' {
            return (Register-BombshellAlgorithm -Name 'DES-CBC' -Family 'DES' -Primitive 'block-cipher' -ParameterSet '56' -Mode 'cbc' -Functions @('encrypt', 'decrypt') -Classical 56 -Quantum 0)
        }
        'RC4' {
            return (Register-BombshellAlgorithm -Name 'RC4' -Family 'RC4' -Primitive 'stream-cipher' -Functions @('encrypt', 'decrypt') -Classical 0 -Quantum 0)
        }
        'RC2' {
            return (Register-BombshellAlgorithm -Name 'RC2' -Family 'RC2' -Primitive 'block-cipher' -Functions @('encrypt', 'decrypt') -Classical 0 -Quantum 0)
        }
        'NULL' {
            return (Register-BombshellAlgorithm -Name 'NULL' -Family 'NULL' -Primitive 'other' -Functions @('encrypt', 'decrypt') -Classical 0 -Quantum 0)
        }
        'SHA384|SHA_384' {
            return (Register-BombshellAlgorithm -Name 'SHA-384' -Family 'SHA384' -Primitive 'hash' -ParameterSet '384' -Functions @('digest') -Classical 192 -Quantum 4 -Oid '2.16.840.1.101.3.4.2.2')
        }
        'SHA256|SHA_256' {
            return (Register-BombshellAlgorithm -Name 'SHA-256' -Family 'SHA256' -Primitive 'hash' -ParameterSet '256' -Functions @('digest') -Classical 128 -Quantum 2 -Oid '2.16.840.1.101.3.4.2.1')
        }
        'SHA512|SHA_512' {
            return (Register-BombshellAlgorithm -Name 'SHA-512' -Family 'SHA512' -Primitive 'hash' -ParameterSet '512' -Functions @('digest') -Classical 256 -Quantum 5 -Oid '2.16.840.1.101.3.4.2.3')
        }
        'SHA1|SHA_1|MD5' {
            $weak = if ($t -match 'MD5') { 'MD5' } else { 'SHA-1' }
            return (Register-BombshellAlgorithm -Name $weak -Family $weak.Replace('-', '') -Primitive 'hash' -Functions @('digest') -Classical 64 -Quantum 0)
        }
        'ECDHE|ECDH' {
            return (Register-BombshellAlgorithm -Name 'ECDH' -Family 'ECDH' -Primitive 'key-agree' -Functions @('keygen', 'keyderive') -Classical 128 -Quantum 0)
        }
        '^DHE$|^DH$|EDH' {
            return (Register-BombshellAlgorithm -Name 'DH' -Family 'DH' -Primitive 'key-agree' -Functions @('keygen', 'keyderive') -Classical 112 -Quantum 0)
        }
        'ECDSA' {
            return (Register-BombshellAlgorithm -Name 'ECDSA' -Family 'ECDSA' -Primitive 'signature' -Functions @('sign', 'verify') -Classical 128 -Quantum 0)
        }
        '^RSA$' {
            return (Register-BombshellAlgorithm -Name 'RSA' -Family 'RSA' -Primitive 'pke' -Functions @('encrypt', 'decrypt', 'sign', 'verify') -Classical 112 -Quantum 0 -Oid '1.2.840.113549.1.1.1')
        }
        default { return $null }
    }
}

function Get-BombshellCipherSuiteAlgorithms {
    param([string]$Name)
    $refs = New-Object System.Collections.Generic.List[string]
    if ([string]::IsNullOrWhiteSpace($Name)) { return @() }

    $tokens = @()
    if ($Name -match '^TLS_(AES|CHACHA20)') {
        if ($Name -match 'AES_256_GCM') { $tokens += 'AES_256_GCM' }
        elseif ($Name -match 'AES_128_GCM') { $tokens += 'AES_128_GCM' }
        elseif ($Name -match 'AES_256_CCM') { $tokens += 'AES_256_CCM' }
        elseif ($Name -match 'AES_128_CCM') { $tokens += 'AES_128_CCM' }
        elseif ($Name -match 'CHACHA20') { $tokens += 'CHACHA20' }
        if ($Name -match 'SHA384') { $tokens += 'SHA384' }
        elseif ($Name -match 'SHA256') { $tokens += 'SHA256' }
    }
    else {
        $body = $Name -replace '^TLS_', '' -replace '^SSL_', ''
        $tokens = $body -split '_WITH_|_WITH|_AND_'
        $tokens = ($tokens -join '_') -split '_'
    }

    $joined = ($tokens -join ' ')
    foreach ($candidate in @('ECDHE', 'ECDH', 'DHE', 'DH', 'RSA', 'ECDSA', 'AES_256_GCM', 'AES_128_GCM', 'AES_256', 'AES_128', 'AES256', 'AES128', 'CHACHA20', '3DES', 'DES', 'RC4', 'RC2', 'NULL', 'SHA384', 'SHA256', 'SHA', 'MD5')) {
        if ($Name -match $candidate -or $joined -match $candidate) {
            $token = $candidate
            if ($candidate -eq 'SHA' -and $Name -notmatch 'SHA256|SHA384|SHA512') { $token = 'SHA1' }
            $ref = Resolve-BombshellCipherToken -Token $token
            if ($ref -and -not $refs.Contains($ref)) { $refs.Add($ref) | Out-Null }
        }
    }
    return @($refs)
}
