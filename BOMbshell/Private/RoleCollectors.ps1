#requires -Version 5.1

function Add-BombshellRoleAsset {
    param(
        [string]$Id,
        [string]$Name,
        [string]$Description,
        [string]$Kind = 'service'
    )
    $component = [ordered]@{
        id          = $Id
        name        = $Name
        type        = $Kind
        description = $Description
    }
    Add-BombshellComponent -Component $component | Out-Null
    Add-BombshellDependsOn -Ref $script:Bombshell.HostRef -DependsOn $Id
    return $Id
}

function Get-BombshellRegistryThumbprint {
    param([string]$Path, [string]$Name)
    $value = Get-BombshellRegistryValue -Path $Path -Name $Name
    if (-not $value) { return '' }
    return (($value -replace '[^0-9A-Fa-f]', '').ToUpperInvariant())
}

function Connect-BombshellThumbprint {
    param([string]$Ref, [string]$Thumbprint)
    if ([string]::IsNullOrWhiteSpace($Thumbprint)) { return }
    $certRef = "certificate/$Thumbprint"
    if ($script:Bombshell.Refs.ContainsKey($certRef)) {
        Add-BombshellDependsOn -Ref $Ref -DependsOn $certRef
    }
}

function Test-BombshellServicePresent {
    param([string]$Name)
    try {
        $service = Get-Service -Name $Name -ErrorAction Stop
        return $null -ne $service
    }
    catch { return $false }
}

function Invoke-BombshellDirectoryCollector {
    $count = 0
    $ntds = Test-BombshellServicePresent -Name 'NTDS'
    $ldap = Test-BombshellServicePresent -Name 'NTDS'
    if (-not $ntds) {
        try { $ldap = $null -ne (Get-Service -Name 'NTDS' -ErrorAction SilentlyContinue) } catch { $ldap = $false }
    }
    $domainRole = $null
    try {
        $domainRole = (Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop).DomainRole
    }
    catch { }

    if (-not $ntds -and ($null -eq $domainRole -or [int]$domainRole -lt 4)) {
        return 0
    }

    $ref = Add-BombshellRoleAsset -Id 'service/directory' -Name 'Active Directory Domain Services' -Description 'Directory service certificate and LDAP TLS posture.'
    $count++
    $thumb = Get-BombshellRegistryThumbprint -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters' -Name 'LdapSslCertificate'
    if ($thumb) {
        Add-BombshellProperty -Component (@($script:Bombshell.Components | Where-Object { $_['id'] -eq $ref }) | Select-Object -First 1) -Name 'bombshell:certificateThumbprint' -Value $thumb
        Connect-BombshellThumbprint -Ref $ref -Thumbprint $thumb
    }
    else {
        Add-BombshellFinding -Severity 'Medium' -Category 'Directory' -Title 'LDAPS certificate thumbprint was not found' -Detail 'The domain controller did not expose an LDAPS certificate thumbprint in the directory service parameters. Confirm a certificate is bound for LDAPS.' -Asset 'Active Directory Domain Services' -Reference $ref -Id 'DIR-LDAPS-CERT'
    }
    return $count
}

function Invoke-BombshellAdcsCollector {
    $root = 'HKLM:\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration'
    if (-not (Test-Path -LiteralPath $root)) {
        return 0
    }
    $count = 0
    foreach ($ca in @(Get-ChildItem -LiteralPath $root -ErrorAction SilentlyContinue)) {
        $name = $ca.PSChildName
        $ref = Add-BombshellRoleAsset -Id ('service/adcs/' + ($name -replace '[^A-Za-z0-9._-]', '-')) -Name "AD CS $name" -Description 'Certificate authority configuration. Private keys are not exported.'
        $hash = Get-BombshellRegistryValue -Path $ca.PSPath -Name 'CACertHash'
        if ($hash) {
            Add-BombshellProperty -Component (@($script:Bombshell.Components | Where-Object { $_['id'] -eq $ref }) | Select-Object -First 1) -Name 'bombshell:caCertHash' -Value $hash
        }
        $count++
    }
    try {
        $templates = @(Get-ChildItem -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Cryptography\CertificateTemplateCache' -ErrorAction SilentlyContinue)
        foreach ($template in $templates) {
            $ref = Add-BombshellRoleAsset -Id ('template/adcs/' + ($template.PSChildName -replace '[^A-Za-z0-9._-]', '-')) -Name $template.PSChildName -Description 'Certificate template published to this server.' -Kind 'configuration'
            $count++
            $null = $ref
        }
    }
    catch { }
    return $count
}

function Invoke-BombshellSqlCollector {
    $root = 'HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server'
    if (-not (Test-Path -LiteralPath $root)) {
        return 0
    }
    $count = 0
    $instances = Get-BombshellRegistryValue -Path $root -Name 'InstalledInstances'
    foreach ($instance in @($instances)) {
        if (-not $instance) { continue }
        $ref = Add-BombshellRoleAsset -Id ('service/sql/' + ($instance -replace '[^A-Za-z0-9._-]', '-')) -Name "SQL Server $instance" -Description 'SQL Server encrypted endpoint metadata.'
        $instanceId = Get-BombshellRegistryValue -Path (Join-Path $root 'Instance Names\SQL') -Name $instance
        if ($instanceId) {
            $net = "HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server\$instanceId\MSSQLServer\SuperSocketNetLib"
            $thumb = Get-BombshellRegistryThumbprint -Path $net -Name 'Certificate'
            $force = Get-BombshellRegistryValue -Path $net -Name 'ForceEncryption'
            $component = @($script:Bombshell.Components | Where-Object { $_['id'] -eq $ref }) | Select-Object -First 1
            if ($thumb) {
                Add-BombshellProperty -Component $component -Name 'bombshell:certificateThumbprint' -Value $thumb
                Connect-BombshellThumbprint -Ref $ref -Thumbprint $thumb
            }
            if ($force) { Add-BombshellProperty -Component $component -Name 'bombshell:forceEncryption' -Value $force }
            if ([string]$force -ne '1') {
                Add-BombshellFinding -Severity 'Medium' -Category 'Database' -Title "SQL Server $instance does not force encryption" -Detail 'ForceEncryption is not enabled for the SQL Server network library.' -Asset "SQL Server $instance" -Reference $ref -Id 'SQL-FORCE-ENCRYPTION'
            }
        }
        $count++
    }
    if ($count -eq 0) {
    }
    return $count
}

function Invoke-BombshellRdpCollector {
    $path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp'
    if (-not (Test-Path -LiteralPath $path)) {
        return 0
    }
    $ref = Add-BombshellRoleAsset -Id 'service/rdp' -Name 'Remote Desktop' -Description 'Remote Desktop TLS certificate binding.'
    $thumb = Get-BombshellRegistryThumbprint -Path $path -Name 'SSLCertificateSHA1Hash'
    $component = @($script:Bombshell.Components | Where-Object { $_['id'] -eq $ref }) | Select-Object -First 1
    if ($thumb) {
        Add-BombshellProperty -Component $component -Name 'bombshell:certificateThumbprint' -Value $thumb
        Connect-BombshellThumbprint -Ref $ref -Thumbprint $thumb
    }
    else {
        Add-BombshellFinding -Severity 'Low' -Category 'Protocol' -Title 'Remote Desktop certificate thumbprint was not set' -Detail 'RDP-Tcp has no SSLCertificateSHA1Hash. The service may be using a self-signed certificate.' -Asset 'Remote Desktop' -Reference $ref -Id 'RDP-CERT'
    }
    $security = Get-BombshellRegistryValue -Path $path -Name 'SecurityLayer'
    if ($null -ne $security) { Add-BombshellProperty -Component $component -Name 'bombshell:securityLayer' -Value $security }
    if ([string]$security -eq '0') {
        Add-BombshellFinding -Severity 'High' -Category 'Protocol' -Title 'Remote Desktop security layer is RDP Security' -Detail 'SecurityLayer=0 does not negotiate TLS for the Remote Desktop listener.' -Asset 'Remote Desktop' -Reference $ref -Id 'RDP-SECURITY-LAYER'
    }
    return 1
}

function Invoke-BombshellIpsecCollector {
    $count = 0
    $sets = @()
    if (Get-Command Get-NetIPsecMainModeCryptoSet -ErrorAction SilentlyContinue) {
        try { $sets = @(Get-NetIPsecMainModeCryptoSet -ErrorAction Stop) } catch { $sets = @() }
    }
    if ($sets.Count -eq 0 -and -not (Get-Command Get-NetIPsecRule -ErrorAction SilentlyContinue)) {
        return 0
    }
    foreach ($set in $sets) {
        $name = [string]$set.Name
        if (-not $name) { $name = [string]$set.DisplayName }
        $ref = Add-BombshellRoleAsset -Id ('protocol/ipsec/' + ($name -replace '[^A-Za-z0-9._-]', '-')) -Name "IPsec $name" -Description 'IPsec main-mode cryptographic set.' -Kind 'protocol'
        if ($set.Proposals) {
            Add-BombshellProperty -Component (@($script:Bombshell.Components | Where-Object { $_['id'] -eq $ref }) | Select-Object -First 1) -Name 'bombshell:proposals' -Value (($set.Proposals | ForEach-Object { $_.Encryption + '/' + $_.Hash }) -join ', ')
        }
        $count++
    }
    if (Get-Command Get-NetIPsecRule -ErrorAction SilentlyContinue) {
        try {
            $rules = @(Get-NetIPsecRule -ErrorAction Stop | Where-Object { $_.Enabled -eq 'True' -or $_.Enabled -eq $true })
            if ($rules.Count -gt 0) {
                $ref = Add-BombshellRoleAsset -Id 'protocol/ipsec/rules' -Name 'IPsec rules' -Description 'Enabled IPsec rules.' -Kind 'protocol'
                Add-BombshellProperty -Component (@($script:Bombshell.Components | Where-Object { $_['id'] -eq $ref }) | Select-Object -First 1) -Name 'bombshell:ruleCount' -Value $rules.Count
                $count++
            }
        }
        catch { }
    }
    if ($count -eq 0) {
    }
    return $count
}

function Invoke-BombshellOptionalRoleCollector {
    $count = 0
    $roles = @(
        @{ Name = 'WsusService'; Label = 'WSUS'; Id = 'service/wsus' },
        @{ Name = 'adfssrv'; Label = 'AD FS'; Id = 'service/adfs' },
        @{ Name = 'IAS'; Label = 'Network Policy Server'; Id = 'service/nps' }
    )
    foreach ($role in $roles) {
        if (-not (Test-BombshellServicePresent -Name $role.Name)) {
            continue
        }
        $ref = Add-BombshellRoleAsset -Id $role.Id -Name $role.Label -Description "$($role.Label) is installed. Certificate bindings already present in the certificate stores are inventoried separately."
        $service = Get-Service -Name $role.Name
        Add-BombshellProperty -Component (@($script:Bombshell.Components | Where-Object { $_['id'] -eq $ref }) | Select-Object -First 1) -Name 'bombshell:serviceStatus' -Value $service.Status
        $count++
    }
    return $count
}
