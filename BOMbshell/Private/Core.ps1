#requires -Version 5.1

function Test-BombshellWindows {
    if ($PSVersionTable.PSVersion.Major -ge 6) {
        return [bool]$IsWindows
    }
    return ($env:OS -eq 'Windows_NT')
}

function Get-BombshellWindowsBuild {
    if (-not (Test-BombshellWindows)) { return 0 }
    try {
        $os = @(Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop) | Select-Object -First 1
        $buildNumber = 0
        if ($os -and [int]::TryParse([string]$os.BuildNumber, [ref]$buildNumber) -and $buildNumber -gt 0) {
            return $buildNumber
        }
    }
    catch { }
    $buildText = Get-BombshellRegistryValue -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -Name 'CurrentBuildNumber'
    if (-not $buildText) {
        $buildText = Get-BombshellRegistryValue -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -Name 'CurrentBuild'
    }
    $parsed = 0
    if ([int]::TryParse([string]$buildText, [ref]$parsed)) { return $parsed }
    try { return [int][Environment]::OSVersion.Version.Build } catch { return 0 }
}

function Get-BombshellWindowsServerRelease {
    $build = Get-BombshellWindowsBuild
    switch ($build) {
        14393 { return 'Windows Server 2016' }
        17763 { return 'Windows Server 2019' }
        20348 { return 'Windows Server 2022' }
        26100 { return 'Windows Server 2025' }
        default {
            if ($build -ge 26100) { return 'Windows Server 2025 or later' }
            if ($build -ge 20348) { return 'Windows Server 2022 family' }
            if ($build -ge 17763) { return 'Windows Server 2019 family' }
            if ($build -ge 14393) { return 'Windows Server 2016 family' }
            if ($build -gt 0) { return 'Windows build before the validated server range' }
            return ''
        }
    }
}

function Get-BombshellIsoTime {
    param([datetime]$Value = (Get-Date))
    return $Value.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'")
}

function ConvertTo-BombshellHex {
    param([byte[]]$Bytes)
    if (-not $Bytes -or $Bytes.Length -eq 0) { return '' }
    return ([BitConverter]::ToString($Bytes) -replace '-', '').ToLowerInvariant()
}

function Get-BombshellSha256 {
    param([byte[]]$Bytes)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        return (ConvertTo-BombshellHex -Bytes $sha.ComputeHash($Bytes))
    }
    finally {
        $sha.Dispose()
    }
}

function New-BombshellRef {
    param([Parameter(Mandatory = $true)][string]$Prefix)
    $id = [guid]::NewGuid().ToString()
    return "$Prefix/$id"
}

function Initialize-BombshellState {
    $script:Bombshell = @{
        Components   = New-Object System.Collections.Generic.List[object]
        Findings     = New-Object System.Collections.Generic.List[object]
        Collectors   = New-Object System.Collections.Generic.List[object]
        DependsOn    = @{}
        Provides     = @{}
        AlgorithmRef = @{}
        CertSeen     = @{}
        Refs         = @{}
        HostRef      = 'host/operating-system'
        SchannelRef  = 'library/schannel'
        StartedUtc   = Get-BombshellIsoTime
        ExpiryWarningDays = 30
        ExpiryNoticeDays  = 90
        LongLivedDays     = 398
        Quiet        = $false
        Redact       = $false
    }
}

function Add-BombshellCollectorResult {
    param(
        [string]$Name,
        [string]$Status,
        [int]$Items = 0,
        [string]$Detail = ''
    )
    $script:Bombshell.Collectors.Add([ordered]@{
            name   = $Name
            status = $Status
            items  = $Items
            detail = $Detail
        }) | Out-Null
}

function Add-BombshellFinding {
    param(
        [ValidateSet('Critical', 'High', 'Medium', 'Low', 'Info')]
        [string]$Severity,
        [string]$Category,
        [string]$Title,
        [string]$Detail,
        [string]$Asset = '',
        [string]$Reference = '',
        [string]$Id = ''
    )
    $seed = ($Category + '|' + $Title + '|' + $Asset).ToUpperInvariant()
    $hash = Get-BombshellSha256 -Bytes ([System.Text.Encoding]::UTF8.GetBytes($seed))
    if ([string]::IsNullOrWhiteSpace($Id)) {
        $Id = ($Category.ToUpperInvariant() -replace '[^A-Z0-9]', '') + '-' + $hash.Substring(0, 10).ToUpperInvariant()
    }
    else {
        $Id = $Id + '-' + $hash.Substring(0, 8).ToUpperInvariant()
    }
    $script:Bombshell.Findings.Add([ordered]@{
            id        = $Id
            severity  = $Severity
            category  = $Category
            title     = $Title
            detail    = $Detail
            asset     = $Asset
            reference = $Reference
        }) | Out-Null
}

function Add-BombshellProperty {
    param(
        [System.Collections.IDictionary]$Component,
        [string]$Name,
        [object]$Value
    )
    if ($null -eq $Value) { return }
    $text = [string]$Value
    if ([string]::IsNullOrWhiteSpace($text)) { return }
    $list = New-Object System.Collections.Generic.List[object]
    if ($Component.Contains('properties') -and $null -ne $Component['properties']) {
        foreach ($existing in $Component['properties']) {
            if ($null -ne $existing) { $list.Add($existing) | Out-Null }
        }
    }
    $list.Add([ordered]@{
            name  = $Name
            value = $text
        }) | Out-Null
    $Component['properties'] = $list
}

function Add-BombshellComponent {
    param([Parameter(Mandatory = $true)][System.Collections.IDictionary]$Component)
    $ref = ''
    if ($Component.Contains('id')) { $ref = [string]$Component['id'] }
    elseif ($Component.Contains('bom-ref')) { $ref = [string]$Component['bom-ref'] }
    if ([string]::IsNullOrWhiteSpace($ref)) {
        throw 'Component is missing id.'
    }
    $Component['id'] = $ref
    if ($Component.Contains('bom-ref')) { $Component.Remove('bom-ref') }
    if ($script:Bombshell.Refs.ContainsKey($ref)) {
        return $ref
    }
    $script:Bombshell.Refs[$ref] = $true
    if ($Component.Contains('properties') -and $Component['properties'] -is [System.Collections.Generic.List[object]]) {
        $Component['properties'] = $Component['properties'].ToArray()
    }
    $script:Bombshell.Components.Add($Component) | Out-Null
    if (-not $script:Bombshell.DependsOn.ContainsKey($ref)) {
        $script:Bombshell.DependsOn[$ref] = New-Object System.Collections.Generic.List[string]
    }
    if (-not $script:Bombshell.Provides.ContainsKey($ref)) {
        $script:Bombshell.Provides[$ref] = New-Object System.Collections.Generic.List[string]
    }
    return $ref
}

function Add-BombshellDependsOn {
    param(
        [Parameter(Mandatory = $true)][string]$Ref,
        [Parameter(Mandatory = $true)][string]$DependsOn
    )
    if ($Ref -eq $DependsOn) { return }
    if (-not $script:Bombshell.DependsOn.ContainsKey($Ref)) {
        $script:Bombshell.DependsOn[$Ref] = New-Object System.Collections.Generic.List[string]
    }
    if (-not $script:Bombshell.DependsOn[$Ref].Contains($DependsOn)) {
        $script:Bombshell.DependsOn[$Ref].Add($DependsOn) | Out-Null
    }
}

function Add-BombshellProvides {
    param(
        [Parameter(Mandatory = $true)][string]$Ref,
        [Parameter(Mandatory = $true)][string]$Provides
    )
    if ($Ref -eq $Provides) { return }
    if (-not $script:Bombshell.Provides.ContainsKey($Ref)) {
        $script:Bombshell.Provides[$Ref] = New-Object System.Collections.Generic.List[string]
    }
    if (-not $script:Bombshell.Provides[$Ref].Contains($Provides)) {
        $script:Bombshell.Provides[$Ref].Add($Provides) | Out-Null
    }
}

function ConvertTo-BombshellJson {
    param(
        [AllowNull()]$InputObject,
        [int]$Depth = 0
    )
    if ($Depth -gt 40) { throw 'JSON nesting exceeded the supported depth.' }

    if ($null -eq $InputObject) { return 'null' }

    if ($InputObject -is [bool]) {
        if ($InputObject) { return 'true' }
        return 'false'
    }

    if ($InputObject -is [byte] -or $InputObject -is [int16] -or $InputObject -is [uint16] -or
        $InputObject -is [int] -or $InputObject -is [uint32] -or $InputObject -is [long] -or
        $InputObject -is [uint64] -or $InputObject -is [decimal] -or $InputObject -is [double] -or
        $InputObject -is [single]) {
        return ([string]$InputObject)
    }

    if ($InputObject -is [string] -or $InputObject -is [char] -or $InputObject -is [datetime] -or $InputObject -is [guid]) {
        return (ConvertTo-BombshellJsonString -Value ([string]$InputObject))
    }

    if ($InputObject -is [System.Collections.IDictionary]) {
        $parts = New-Object System.Collections.Generic.List[string]
        foreach ($key in @($InputObject.Keys)) {
            $encodedKey = ConvertTo-BombshellJsonString -Value ([string]$key)
            $encodedValue = ConvertTo-BombshellJson -InputObject $InputObject[$key] -Depth ($Depth + 1)
            $parts.Add("$encodedKey`:$encodedValue") | Out-Null
        }
        return '{' + ($parts -join ',') + '}'
    }

    if ($InputObject -is [System.Collections.IEnumerable] -and -not ($InputObject -is [string])) {
        $parts = New-Object System.Collections.Generic.List[string]
        foreach ($item in $InputObject) {
            $parts.Add((ConvertTo-BombshellJson -InputObject $item -Depth ($Depth + 1))) | Out-Null
        }
        return '[' + ($parts -join ',') + ']'
    }

    if ($InputObject -is [pscustomobject]) {
        $dict = [ordered]@{}
        foreach ($prop in $InputObject.PSObject.Properties) {
            $dict[$prop.Name] = $prop.Value
        }
        return (ConvertTo-BombshellJson -InputObject $dict -Depth ($Depth + 1))
    }

    return (ConvertTo-BombshellJsonString -Value ([string]$InputObject))
}

function ConvertTo-BombshellJsonString {
    param([string]$Value)
    if ($null -eq $Value) { return '""' }
    $builder = New-Object System.Text.StringBuilder
    [void]$builder.Append('"')
    foreach ($ch in $Value.ToCharArray()) {
        switch ($ch) {
            '"' { [void]$builder.Append('\"') }
            '\' { [void]$builder.Append('\\') }
            "`b" { [void]$builder.Append('\b') }
            "`f" { [void]$builder.Append('\f') }
            "`n" { [void]$builder.Append('\n') }
            "`r" { [void]$builder.Append('\r') }
            "`t" { [void]$builder.Append('\t') }
            default {
                $code = [int]$ch
                if ($code -lt 32) {
                    [void]$builder.Append(('\u{0:x4}' -f $code))
                }
                else {
                    [void]$builder.Append($ch)
                }
            }
        }
    }
    [void]$builder.Append('"')
    return $builder.ToString()
}

function ConvertTo-BombshellHtml {
    param([string]$Value)
    if ($null -eq $Value) { return '' }
    return [System.Net.WebUtility]::HtmlEncode($Value)
}

function ConvertTo-BombshellInt {
    param(
        $Value,
        [int]$Default = 0
    )
    if ($null -eq $Value) { return $Default }
    $parsed = 0
    if ([int]::TryParse([string](@($Value)[0]), [ref]$parsed)) { return $parsed }
    return $Default
}

function Get-BombshellRegistryValue {
    param(
        [string]$Path,
        [string]$Name
    )
    try {
        if (-not (Test-Path -LiteralPath $Path)) { return $null }
        $item = Get-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction Stop
        return $item.$Name
    }
    catch {
        return $null
    }
}

function Invoke-BombshellSafe {
    param(
        [string]$Name,
        [scriptblock]$Action
    )
    try {
        $count = & $Action
        if ($null -eq $count) { $count = 0 }
        Add-BombshellCollectorResult -Name $Name -Status 'collected' -Items ([int]$count)
        return [int]$count
    }
    catch {
        Add-BombshellCollectorResult -Name $Name -Status 'failed' -Items 0 -Detail $_.Exception.Message
        Write-Warning "BOMbshell collector '$Name' failed: $($_.Exception.Message)"
        return 0
    }
}
