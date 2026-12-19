#requires -Version 5.1

function ConvertTo-BombshellExportObject {
    param($Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [System.Collections.IDictionary]) {
        $copy = [ordered]@{}
        foreach ($key in @($Value.Keys)) {
            $copy[$key] = ConvertTo-BombshellExportObject -Value $Value[$key]
        }
        return $copy
    }
    if ($Value -is [System.Collections.IEnumerable] -and -not ($Value -is [string])) {
        $list = New-Object System.Collections.Generic.List[object]
        foreach ($item in $Value) {
            $list.Add((ConvertTo-BombshellExportObject -Value $item)) | Out-Null
        }
        return , $list.ToArray()
    }
    return $Value
}

function Get-BombshellMapValue {
    param(
        $Map,
        [string]$Name
    )
    if ($null -eq $Map) { return $null }
    if ($Map -is [System.Collections.IDictionary]) {
        if ($Map.Contains($Name)) { return $Map[$Name] }
        return $null
    }
    $prop = $Map.PSObject.Properties[$Name]
    if ($prop) { return $prop.Value }
    return $null
}

function ConvertTo-BombshellDetailMap {
    param($Properties)
    $details = [ordered]@{}
    if ($null -eq $Properties) { return $details }
    foreach ($property in $Properties) {
        if ($null -eq $property) { continue }
        $name = [string](Get-BombshellMapValue -Map $property -Name 'name')
        $value = [string](Get-BombshellMapValue -Map $property -Name 'value')
        if ([string]::IsNullOrWhiteSpace($name) -or [string]::IsNullOrWhiteSpace($value)) { continue }
        if ($name.StartsWith('bombshell:')) { $name = $name.Substring('bombshell:'.Length) }
        $details[$name] = $value
    }
    return $details
}

function ConvertTo-BombshellCbomAsset {
    param($Item)

    $asset = [ordered]@{
        id   = [string]$(if (Get-BombshellMapValue -Map $Item -Name 'id') { Get-BombshellMapValue -Map $Item -Name 'id' } else { Get-BombshellMapValue -Map $Item -Name 'bom-ref' })
        name = [string](Get-BombshellMapValue -Map $Item -Name 'name')
    }

    $crypto = Get-BombshellMapValue -Map $Item -Name 'cryptoProperties'
    if ($null -ne $crypto) {
        $asset['kind'] = [string](Get-BombshellMapValue -Map $crypto -Name 'assetType')
    }
    elseif ($Item.Contains('type')) {
        $asset['kind'] = [string]$Item['type']
    }
    else {
        $asset['kind'] = 'service'
    }

    $description = Get-BombshellMapValue -Map $Item -Name 'description'
    if ($description) { $asset['description'] = [string]$description }
    $version = Get-BombshellMapValue -Map $Item -Name 'version'
    if ($version) { $asset['version'] = [string]$version }

    $algorithm = Get-BombshellMapValue -Map $crypto -Name 'algorithmProperties'
    if ($null -ne $algorithm) {
        $mapped = [ordered]@{}
        $pairs = @(
            @('primitive', 'primitive'),
            @('parameterSetIdentifier', 'parameterSet'),
            @('curve', 'curve'),
            @('mode', 'mode'),
            @('padding', 'padding'),
            @('cryptoFunctions', 'functions'),
            @('classicalSecurityLevel', 'classicalSecurityBits'),
            @('nistQuantumSecurityLevel', 'quantumSecurityLevel'),
            @('executionEnvironment', 'executionEnvironment'),
            @('implementationPlatform', 'platform'),
            @('certificationLevel', 'certification')
        )
        foreach ($pair in $pairs) {
            $value = Get-BombshellMapValue -Map $algorithm -Name $pair[0]
            if ($null -ne $value -and -not ([string]$value -eq '' -and $value -isnot [array])) {
                $mapped[$pair[1]] = ConvertTo-BombshellExportObject -Value $value
            }
        }
        $oid = Get-BombshellMapValue -Map $crypto -Name 'oid'
        if ($oid) { $mapped['oid'] = [string]$oid }
        $asset['algorithm'] = $mapped
    }

    $certificate = Get-BombshellMapValue -Map $crypto -Name 'certificateProperties'
    if ($null -ne $certificate) {
        $asset['certificate'] = [ordered]@{
            subject             = [string](Get-BombshellMapValue -Map $certificate -Name 'subjectName')
            issuer              = [string](Get-BombshellMapValue -Map $certificate -Name 'issuerName')
            validFrom           = [string](Get-BombshellMapValue -Map $certificate -Name 'notValidBefore')
            validTo             = [string](Get-BombshellMapValue -Map $certificate -Name 'notValidAfter')
            signatureAlgorithm  = [string](Get-BombshellMapValue -Map $certificate -Name 'signatureAlgorithmRef')
            publicKey           = [string](Get-BombshellMapValue -Map $certificate -Name 'subjectPublicKeyRef')
            format              = [string](Get-BombshellMapValue -Map $certificate -Name 'certificateFormat')
        }
        $extension = Get-BombshellMapValue -Map $certificate -Name 'certificateExtension'
        if ($extension) { $asset.certificate['fileExtension'] = [string]$extension }
    }

    $material = Get-BombshellMapValue -Map $crypto -Name 'relatedCryptoMaterialProperties'
    if ($null -ne $material) {
        $keyMaterial = [ordered]@{
            materialType = [string](Get-BombshellMapValue -Map $material -Name 'type')
            state        = [string](Get-BombshellMapValue -Map $material -Name 'state')
            algorithm    = [string](Get-BombshellMapValue -Map $material -Name 'algorithmRef')
            size         = $(if ($null -ne (Get-BombshellMapValue -Map $material -Name 'size')) { Get-BombshellMapValue -Map $material -Name 'size' } else { 0 })
            format       = [string](Get-BombshellMapValue -Map $material -Name 'format')
        }
        foreach ($dateName in @('creationDate', 'activationDate', 'expirationDate')) {
            $dateValue = Get-BombshellMapValue -Map $material -Name $dateName
            if ($dateValue) { $keyMaterial[$dateName] = [string]$dateValue }
        }
        $secured = Get-BombshellMapValue -Map $material -Name 'securedBy'
        if ($null -ne $secured) {
            $keyMaterial['protection'] = [string](Get-BombshellMapValue -Map $secured -Name 'mechanism')
        }
        $publicValue = [string](Get-BombshellMapValue -Map $material -Name 'value')
        if ($publicValue -and $publicValue -notmatch 'PRIVATE KEY') {
            $keyMaterial['publicValue'] = $publicValue
        }
        $asset['keyMaterial'] = $keyMaterial
    }

    $protocol = Get-BombshellMapValue -Map $crypto -Name 'protocolProperties'
    if ($null -ne $protocol) {
        $mappedProtocol = [ordered]@{
            protocol = [string](Get-BombshellMapValue -Map $protocol -Name 'type')
            version  = [string](Get-BombshellMapValue -Map $protocol -Name 'version')
        }
        $suites = Get-BombshellMapValue -Map $protocol -Name 'cipherSuites'
        if ($null -ne $suites) {
            $mappedSuites = New-Object System.Collections.Generic.List[object]
            foreach ($suite in $suites) {
                $mappedSuites.Add([ordered]@{
                        name        = [string](Get-BombshellMapValue -Map $suite -Name 'name')
                        algorithms  = ConvertTo-BombshellExportObject -Value (Get-BombshellMapValue -Map $suite -Name 'algorithms')
                        identifiers = ConvertTo-BombshellExportObject -Value (Get-BombshellMapValue -Map $suite -Name 'identifiers')
                    }) | Out-Null
            }
            $mappedProtocol['cipherSuites'] = $mappedSuites.ToArray()
        }
        $asset['protocol'] = $mappedProtocol
    }

    $hashes = Get-BombshellMapValue -Map $Item -Name 'hashes'
    if ($null -ne $hashes) {
        foreach ($hash in $hashes) {
            if ([string](Get-BombshellMapValue -Map $hash -Name 'alg') -eq 'SHA-256') {
                $asset['sha256'] = [string](Get-BombshellMapValue -Map $hash -Name 'content')
            }
        }
    }

    $data = Get-BombshellMapValue -Map $Item -Name 'data'
    if ($null -ne $data) {
        foreach ($entry in $data) {
            $contents = Get-BombshellMapValue -Map $entry -Name 'contents'
            $attachment = Get-BombshellMapValue -Map $contents -Name 'attachment'
            $text = [string](Get-BombshellMapValue -Map $attachment -Name 'content')
            if ($text) {
                $asset['configuration'] = [ordered]@{
                    path = [string](Get-BombshellMapValue -Map $Item -Name 'description')
                    text = $text
                }
            }
        }
    }

    $details = ConvertTo-BombshellDetailMap -Properties (Get-BombshellMapValue -Map $Item -Name 'properties')
    if ($details.Count -gt 0) { $asset['details'] = $details }
    return $asset
}

function New-BombshellDocument {
    $assets = New-Object System.Collections.Generic.List[object]
    foreach ($item in $script:Bombshell.Components) {
        $assets.Add((ConvertTo-BombshellCbomAsset -Item $item)) | Out-Null
    }

    $relationships = New-Object System.Collections.Generic.List[object]
    $allRefs = New-Object System.Collections.Generic.List[string]
    foreach ($ref in @($script:Bombshell.Refs.Keys)) { $allRefs.Add([string]$ref) | Out-Null }
    foreach ($ref in $allRefs) {
        $link = [ordered]@{ asset = $ref }
        $uses = @()
        if ($script:Bombshell.DependsOn.ContainsKey($ref)) {
            $uses = @($script:Bombshell.DependsOn[$ref] | Where-Object { $_ -and $script:Bombshell.Refs.ContainsKey($_) })
        }
        $provides = @()
        if ($script:Bombshell.Provides.ContainsKey($ref)) {
            $provides = @($script:Bombshell.Provides[$ref] | Where-Object { $_ -and $script:Bombshell.Refs.ContainsKey($_) })
        }
        if ($uses.Count -gt 0) { $link['uses'] = @($uses | Select-Object -Unique) }
        if ($provides.Count -gt 0) { $link['provides'] = @($provides | Select-Object -Unique) }
        $relationships.Add($link) | Out-Null
    }

    $findings = New-Object System.Collections.Generic.List[object]
    foreach ($finding in $script:Bombshell.Findings) {
        $findings.Add((ConvertTo-BombshellExportObject -Value $finding)) | Out-Null
    }

    $hostName = Get-BombshellHostName
    return [ordered]@{
        format       = 'CBOM'
        version      = '1.1'
        inventoryId  = [guid]::NewGuid().ToString()
        kind         = 'operations-inventory'
        collectedAt  = (Get-BombshellIsoTime)
        producer     = [ordered]@{
            name    = 'BOMbshell'
            version = '1.2.0'
            author  = 'Brandon Stevens'
        }
        host         = [ordered]@{
            name = $hostName
        }
        assets       = $assets.ToArray()
        relationships = $relationships.ToArray()
        findings     = $findings.ToArray()
        notes        = 'Private keys, passwords, recovery keys, and credential secrets are not included.'
    }
}

function Get-BombshellQuantumReadiness {
    $classical = 0
    $postQuantum = 0
    $certificates = 0
    foreach ($item in $script:Bombshell.Components) {
        $kind = ''
        if ($item.Contains('cryptoProperties')) { $kind = [string]$item.cryptoProperties.assetType }
        $name = [string]$item['name']
        if ($kind -eq 'algorithm') {
            $quantum = $null
            if ($item.cryptoProperties.algorithmProperties -and $item.cryptoProperties.algorithmProperties.Contains('nistQuantumSecurityLevel')) {
                $quantum = $item.cryptoProperties.algorithmProperties.nistQuantumSecurityLevel
            }
            if ($name -match 'ML-KEM|ML-DSA|SLH-DSA|LMS|XMSS') { $postQuantum++ }
            elseif ($null -ne $quantum -and [int]$quantum -eq 0 -and $name -match 'RSA|DSA|DH|ECDH|ECDSA|Ed25519|Ed448') { $classical++ }
        }
        elseif ($kind -eq 'certificate') {
            $alg = ''
            $properties = @()
            if ($item.Contains('properties') -and $null -ne $item['properties']) {
                $properties = @($item['properties'] | ForEach-Object { $_ })
            }
            foreach ($property in $properties) {
                if ($null -eq $property -or $property -is [string]) { continue }
                $propertyName = [string](Get-BombshellMapValue -Map $property -Name 'name')
                if ($propertyName -eq 'bombshell:publicKeyAlgorithm') { $alg = [string](Get-BombshellMapValue -Map $property -Name 'value') }
            }
            if ($alg -match 'RSA|DSA|ECC|ECDSA') { $certificates++ }
        }
    }
    return [ordered]@{
        classicalPublicKeyAlgorithms = $classical
        postQuantumAlgorithms        = $postQuantum
        certificatesOnClassicalKeys  = $certificates
    }
}

function Protect-BombshellText {
    param([string]$Text, [string]$HostName)
    if ([string]::IsNullOrWhiteSpace($Text)) { return $Text }
    if ($HostName) { $Text = $Text.Replace($HostName, 'redacted-host') }
    return $Text
}

function Protect-BombshellInventory {
    $hostName = Get-BombshellHostName
    foreach ($finding in $script:Bombshell.Findings) {
        $finding.title = Protect-BombshellText -Text ([string]$finding.title) -HostName $hostName
        $finding.detail = Protect-BombshellText -Text ([string]$finding.detail) -HostName $hostName
        $finding.asset = Protect-BombshellText -Text ([string]$finding.asset) -HostName $hostName
    }
    foreach ($item in $script:Bombshell.Components) {
        if ($item.Contains('name')) { $item['name'] = Protect-BombshellText -Text ([string]$item['name']) -HostName $hostName }
        if ($item.Contains('cryptoProperties') -and $item.cryptoProperties.Contains('certificateProperties')) {
            $certificate = $item.cryptoProperties.certificateProperties
            $certificate.subjectName = 'redacted-subject'
            $certificate.issuerName = 'redacted-issuer'
        }
    }
}

function Protect-BombshellValue {
    param($Value, [string]$HostName)
    if ($null -eq $Value) { return $null }
    if ($Value -is [string]) {
        if ($HostName) { return $Value.Replace($HostName, 'redacted-host') }
        return $Value
    }
    if ($Value -is [System.Collections.IDictionary]) {
        foreach ($key in @($Value.Keys)) {
            $Value[$key] = Protect-BombshellValue -Value $Value[$key] -HostName $HostName
        }
        return $Value
    }
    if ($Value -is [System.Collections.IEnumerable]) {
        $list = New-Object System.Collections.Generic.List[object]
        foreach ($item in $Value) {
            $list.Add((Protect-BombshellValue -Value $item -HostName $HostName)) | Out-Null
        }
        return , $list.ToArray()
    }
    return $Value
}

function Protect-BombshellDocument {
    param($Document)
    $hostName = Get-BombshellHostName
    $Document = Protect-BombshellValue -Value $Document -HostName $hostName
    $Document.host.name = 'redacted-host'
    return $Document
}

function Get-BombshellSummary {
    param(
        [string]$Folder,
        [string]$BaseName
    )
    $byType = @{}
    foreach ($item in $script:Bombshell.Components) {
        $kind = 'service'
        if ($item.Contains('cryptoProperties')) {
            $kind = [string]$item.cryptoProperties.assetType
        }
        elseif ($item.Contains('type')) {
            $kind = [string]$item['type']
        }
        if (-not $byType.ContainsKey($kind)) { $byType[$kind] = 0 }
        $byType[$kind]++
    }

    $bySeverity = [ordered]@{ Critical = 0; High = 0; Medium = 0; Low = 0; Info = 0 }
    foreach ($finding in $script:Bombshell.Findings) {
        $sev = [string]$finding.severity
        if ($bySeverity.Contains($sev)) { $bySeverity[$sev] = [int]$bySeverity[$sev] + 1 }
    }

    return [ordered]@{
        tool            = 'BOMbshell'
        version         = '1.2.0'
        quantumReadiness = (Get-BombshellQuantumReadiness)
        host            = (Get-BombshellHostName)
        collectedAtUtc  = $script:Bombshell.StartedUtc
        outputFolder    = $Folder
        baseName        = $BaseName
        componentCount  = $script:Bombshell.Components.Count
        findingCount    = $script:Bombshell.Findings.Count
        assets          = $byType
        findingsBySeverity = $bySeverity
        collectors      = $script:Bombshell.Collectors.ToArray()
        secretMaterial  = 'Private keys, passwords, recovery keys, and credential secrets are not exported.'
    }
}

function Write-BombshellHtmlReport {
    param(
        [string]$Path,
        [System.Collections.IDictionary]$Summary
    )

    $rows = New-Object System.Text.StringBuilder
    foreach ($finding in @($script:Bombshell.Findings | Sort-Object { @{ Critical = 0; High = 1; Medium = 2; Low = 3; Info = 4 }[$_.severity] })) {
        [void]$rows.Append('<tr>')
        [void]$rows.Append('<td><span class="sev ' + (ConvertTo-BombshellHtml $finding.severity.ToLowerInvariant()) + '">' + (ConvertTo-BombshellHtml $finding.severity) + '</span></td>')
        [void]$rows.Append('<td>' + (ConvertTo-BombshellHtml $finding.category) + '</td>')
        [void]$rows.Append('<td>' + (ConvertTo-BombshellHtml $finding.title) + '</td>')
        [void]$rows.Append('<td>' + (ConvertTo-BombshellHtml $finding.detail) + '</td>')
        [void]$rows.Append('<td>' + (ConvertTo-BombshellHtml $finding.asset) + '</td>')
        [void]$rows.Append('</tr>')
    }
    if ($script:Bombshell.Findings.Count -eq 0) {
        [void]$rows.Append('<tr><td colspan="5">No findings were raised.</td></tr>')
    }

    $assetRows = New-Object System.Text.StringBuilder
    foreach ($item in $script:Bombshell.Components) {
        $kind = if ($item.Contains('cryptoProperties')) { [string]$item.cryptoProperties.assetType } elseif ($item.Contains('type')) { [string]$item['type'] } else { 'service' }
        $extra = ''
        if ($item.Contains('cryptoProperties') -and $item.cryptoProperties.Contains('certificateProperties')) {
            $extra = [string]$item.cryptoProperties.certificateProperties.notValidAfter
        }
        [void]$assetRows.Append('<tr><td>' + (ConvertTo-BombshellHtml $kind) + '</td><td>' + (ConvertTo-BombshellHtml ([string]$item['name'])) + '</td><td>' + (ConvertTo-BombshellHtml $extra) + '</td></tr>')
    }

    $collectorRows = New-Object System.Text.StringBuilder
    foreach ($collector in $script:Bombshell.Collectors) {
        [void]$collectorRows.Append('<tr><td>' + (ConvertTo-BombshellHtml $collector.name) + '</td><td>' + (ConvertTo-BombshellHtml $collector.status) + '</td><td>' + (ConvertTo-BombshellHtml ([string]$collector.items)) + '</td><td>' + (ConvertTo-BombshellHtml $collector.detail) + '</td></tr>')
    }

    $findingData = New-Object System.Collections.Generic.List[object]
    foreach ($finding in $script:Bombshell.Findings) {
        $findingData.Add([ordered]@{
                severity = [string]$finding.severity
                category = [string]$finding.category
                title    = [string]$finding.title
                detail   = [string]$finding.detail
                asset    = [string]$finding.asset
            }) | Out-Null
    }
    $reportData = ConvertTo-BombshellEmbeddedJson -InputObject ([ordered]@{
            host        = [string]$Summary.host
            collectedAt = [string]$Summary.collectedAtUtc
            findings    = $findingData.ToArray()
        })

    $html = @"
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>BOMbshell $(ConvertTo-BombshellHtml $Summary.baseName)</title>
<style>
  :root { color-scheme: dark; }
  body { margin: 0; font-family: "Segoe UI", sans-serif; background: #10141c; color: #e7edf7; }
  header { padding: 28px 32px; background: #182131; border-bottom: 1px solid #2b3a52; }
  h1 { margin: 0 0 6px; font-size: 28px; }
  p { color: #b7c3d6; }
  main { padding: 24px 32px 48px; }
  .cards { display: flex; flex-wrap: wrap; gap: 12px; margin: 18px 0 28px; }
  .card { background: #1b2536; border: 1px solid #31425c; border-radius: 12px; padding: 14px 16px; min-width: 140px; }
  .card b { display: block; font-size: 26px; }
  table { width: 100%; border-collapse: collapse; margin: 8px 0 28px; background: #151c29; }
  th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid #2a384e; vertical-align: top; font-size: 14px; }
  th { color: #9fb0c7; font-weight: 600; }
  .sev { padding: 2px 8px; border-radius: 999px; font-size: 12px; }
  .critical, .high { background: #5a1d28; color: #ffd5dc; }
  .medium { background: #5a4316; color: #ffe7b0; }
  .low, .info { background: #1d3b4f; color: #d5f1ff; }
</style>
</head>
<body>
<header>
  <h1>BOMbshell cryptographic inventory</h1>
  <p>$(ConvertTo-BombshellHtml $Summary.host) · $(ConvertTo-BombshellHtml $Summary.collectedAtUtc) · CBOM operations inventory</p>
</header>
<main>
  <div class="cards">
    <div class="card"><b>$($Summary.componentCount)</b>assets</div>
    <div class="card"><b>$($Summary.findingsBySeverity.High)</b>high</div>
    <div class="card"><b>$($Summary.findingsBySeverity.Medium)</b>medium</div>
    <div class="card"><b>$($Summary.findingCount)</b>findings</div>
  </div>
  <h2>Findings</h2>
  <table>
    <thead><tr><th>Severity</th><th>Category</th><th>Title</th><th>Detail</th><th>Asset</th></tr></thead>
    <tbody>$($rows.ToString())</tbody>
  </table>
  <h2>Inventory</h2>
  <table>
    <thead><tr><th>Type</th><th>Name</th><th>Not after</th></tr></thead>
    <tbody>$($assetRows.ToString())</tbody>
  </table>
  <h2>Collectors</h2>
  <table>
    <thead><tr><th>Collector</th><th>Status</th><th>Items</th><th>Detail</th></tr></thead>
    <tbody>$($collectorRows.ToString())</tbody>
  </table>
  <p>Private keys, passwords, BitLocker recovery keys, and credential secrets are not written to this report.</p>
</main>
<script type="application/json" id="bombshell-report-data">$reportData</script>
</body>
</html>
"@
    Set-Content -LiteralPath $Path -Value $html -Encoding UTF8
}

function Export-BombshellInventory {
    param(
        [Parameter(Mandatory = $true)][string]$OutputRoot
    )

    Initialize-BombshellOutputRoot -Path $OutputRoot

    if ($script:Bombshell.Redact) { Protect-BombshellInventory }

    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    $hostLabel = Get-BombshellHostName
    if ($script:Bombshell.Redact) { $hostLabel = 'redacted-host' }
    $baseName = '{0}-{1}-OBOM' -f $hostLabel, $stamp
    $folder = Join-Path $OutputRoot $baseName
    New-Item -ItemType Directory -Path $folder -Force | Out-Null

    $bom = New-BombshellDocument
    if ($script:Bombshell.Redact) { $bom = Protect-BombshellDocument -Document $bom }
    $summary = Get-BombshellSummary -Folder $folder -BaseName $baseName
    if ($script:Bombshell.Redact) {
        $summary = Protect-BombshellValue -Value $summary -HostName (Get-BombshellHostName)
        $summary.host = 'redacted-host'
        $summary.outputFolder = 'redacted'
    }

    $jsonPath = Join-Path $folder ($baseName + '.cbom.json')
    $summaryPath = Join-Path $folder ($baseName + '-summary.json')
    $csvPath = Join-Path $folder ($baseName + '-findings.csv')
    $htmlPath = Join-Path $folder ($baseName + '.html')

    $json = ConvertTo-BombshellJson -InputObject $bom
    Set-Content -LiteralPath $jsonPath -Value $json -Encoding UTF8
    Set-Content -LiteralPath $summaryPath -Value (ConvertTo-BombshellJson -InputObject $summary) -Encoding UTF8
    Write-BombshellHtmlReport -Path $htmlPath -Summary $summary

    $csv = @($script:Bombshell.Findings | ForEach-Object {
            [pscustomobject]@{
                Id        = $_.id
                Severity  = $_.severity
                Category  = $_.category
                Title     = $_.title
                Detail    = $_.detail
                Asset     = $_.asset
                Reference = $_.reference
            }
        })
    if ($csv.Count -eq 0) {
        Set-Content -LiteralPath $csvPath -Value 'Id,Severity,Category,Title,Detail,Asset,Reference' -Encoding UTF8
    }
    else {
        if ($PSVersionTable.PSVersion.Major -ge 7) {
            $csv | Export-Csv -LiteralPath $csvPath -Encoding UTF8
        }
        else {
            $csv | Export-Csv -LiteralPath $csvPath -NoTypeInformation -Encoding UTF8
        }
    }

    return [pscustomobject]@{
        Folder      = $folder
        BaseName    = $baseName
        CbomPath    = $jsonPath
        SummaryPath = $summaryPath
        FindingsPath = $csvPath
        ReportPath  = $htmlPath
        Summary     = $summary
    }
}
