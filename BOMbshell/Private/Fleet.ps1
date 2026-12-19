#requires -Version 5.1

function Get-BombshellFleetDefaultPath {
    param([string]$Leaf)
    if (Test-BombshellWindows) { return (Join-Path 'C:\Temp' $Leaf) }
    $root = Get-BombshellDefaultOutputRoot
    return (Join-Path $root $Leaf)
}

function Get-BombshellFleetBaseName {
    param(
        [string]$FileName,
        [string]$Suffix
    )
    if ([string]::IsNullOrWhiteSpace($FileName)) { return '' }
    if ($FileName.EndsWith($Suffix, [StringComparison]::OrdinalIgnoreCase)) {
        return $FileName.Substring(0, $FileName.Length - $Suffix.Length)
    }
    return ''
}

function Read-BombshellJsonFile {
    param([string]$Path)
    $raw = Get-Content -LiteralPath $Path -Raw -ErrorAction Stop
    if ([string]::IsNullOrWhiteSpace($raw)) { return $null }
    if ($raw[0] -eq [char]0xFEFF) { $raw = $raw.Substring(1) }
    if ($PSVersionTable.PSEdition -eq 'Desktop') {
        Add-Type -AssemblyName System.Web.Extensions
        $serializer = New-Object System.Web.Script.Serialization.JavaScriptSerializer
        $serializer.MaxJsonLength = [int]::MaxValue
        $serializer.RecursionLimit = 256
        return $serializer.DeserializeObject($raw)
    }
    return ($raw | ConvertFrom-Json)
}

function ConvertTo-BombshellEmbeddedJson {
    param($InputObject)
    $json = ConvertTo-BombshellJson -InputObject $InputObject
    return ($json -replace '</', '\u003c/')
}

function ConvertTo-BombshellDisplayTime {
    param($Value)
    if ($null -eq $Value -or [string]$Value -eq '') { return '' }
    if ($Value -is [datetime]) {
        return ($Value.ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss') + ' UTC')
    }
    return [string]$Value
}

function Get-BombshellObjectValue {
    param(
        $Object,
        [string]$Name
    )
    if ($null -eq $Object) { return $null }
    if ($Object -is [System.Collections.IDictionary]) {
        if ($Object.Contains($Name)) { return $Object[$Name] }
        return $null
    }
    $prop = $Object.PSObject.Properties[$Name]
    if ($prop) { return $prop.Value }
    return $null
}

function Import-BombshellFleetFiles {
    param(
        [string]$CbomPath,
        [string]$HtmlPath,
        [string]$CsvPath,
        [string]$SummaryPath
    )

    $records = @{}
    function Get-Record([string]$BaseName) {
        if (-not $records.ContainsKey($BaseName)) {
            $records[$BaseName] = [ordered]@{
                baseName = $BaseName
                server   = ''
                cbom     = $null
                summary  = $null
                findings = @()
                htmlPath = ''
                cbomPath = ''
                csvPath  = ''
                summaryPath = ''
            }
        }
        return $records[$BaseName]
    }

    if ($CbomPath -and (Test-Path -LiteralPath $CbomPath)) {
        foreach ($file in @(Get-ChildItem -LiteralPath $CbomPath -Recurse -File -Filter '*.cbom.json' -ErrorAction SilentlyContinue)) {
            $base = Get-BombshellFleetBaseName -FileName $file.Name -Suffix '.cbom.json'
            if ($base -notmatch '-OBOM$') { continue }
            $record = Get-Record $base
            $record.cbomPath = $file.FullName
            try { $record.cbom = Read-BombshellJsonFile -Path $file.FullName }
            catch { Write-Warning "Could not read $($file.FullName): $($_.Exception.Message)" }
        }
    }

    if ($SummaryPath -and (Test-Path -LiteralPath $SummaryPath)) {
        foreach ($file in @(Get-ChildItem -LiteralPath $SummaryPath -Recurse -File -Filter '*-summary.json' -ErrorAction SilentlyContinue)) {
            $base = Get-BombshellFleetBaseName -FileName $file.Name -Suffix '-summary.json'
            if ($base -notmatch '-OBOM$') { continue }
            $record = Get-Record $base
            $record.summaryPath = $file.FullName
            try { $record.summary = Read-BombshellJsonFile -Path $file.FullName }
            catch { Write-Warning "Could not read $($file.FullName): $($_.Exception.Message)" }
        }
    }

    if ($CsvPath -and (Test-Path -LiteralPath $CsvPath)) {
        foreach ($file in @(Get-ChildItem -LiteralPath $CsvPath -Recurse -File -Filter '*-findings.csv' -ErrorAction SilentlyContinue)) {
            $base = Get-BombshellFleetBaseName -FileName $file.Name -Suffix '-findings.csv'
            if ($base -notmatch '-OBOM$') { continue }
            $record = Get-Record $base
            $record.csvPath = $file.FullName
            try { $record.findings = @(Import-Csv -LiteralPath $file.FullName) }
            catch { Write-Warning "Could not read $($file.FullName): $($_.Exception.Message)" }
        }
    }

    if ($HtmlPath -and (Test-Path -LiteralPath $HtmlPath)) {
        foreach ($file in @(Get-ChildItem -LiteralPath $HtmlPath -Recurse -File -Filter '*.html' -ErrorAction SilentlyContinue)) {
            $base = Get-BombshellFleetBaseName -FileName $file.Name -Suffix '.html'
            if ($base -notmatch '-OBOM$') { continue }
            $record = Get-Record $base
            $record.htmlPath = $file.FullName
        }
    }

    $list = New-Object System.Collections.Generic.List[object]
    foreach ($key in @($records.Keys | Sort-Object)) {
        $record = $records[$key]
        $server = ''
        if ($record.summary) { $server = [string](Get-BombshellObjectValue -Object $record.summary -Name 'host') }
        if (-not $server -and $record.cbom) {
            $hostObject = Get-BombshellObjectValue -Object $record.cbom -Name 'host'
            $server = [string](Get-BombshellObjectValue -Object $hostObject -Name 'name')
        }
        if (-not $server -and $record.baseName -match '^(.*)-\d{8}-\d{6}-OBOM$') { $server = $Matches[1] }
        if (@($record.findings).Count -eq 0 -and $record.cbom) {
            $fromCbom = @(Get-BombshellObjectValue -Object $record.cbom -Name 'findings')
            $converted = New-Object System.Collections.Generic.List[object]
            foreach ($finding in $fromCbom) {
                $converted.Add([pscustomobject]@{
                        Severity  = [string](Get-BombshellObjectValue -Object $finding -Name 'severity')
                        Category  = [string](Get-BombshellObjectValue -Object $finding -Name 'category')
                        Title     = [string](Get-BombshellObjectValue -Object $finding -Name 'title')
                        Detail    = [string](Get-BombshellObjectValue -Object $finding -Name 'detail')
                        Asset     = [string](Get-BombshellObjectValue -Object $finding -Name 'asset')
                        Reference = [string](Get-BombshellObjectValue -Object $finding -Name 'reference')
                    }) | Out-Null
            }
            $record.findings = $converted.ToArray()
        }
        if (@($record.findings).Count -eq 0 -and $record.htmlPath) {
            try {
                $report = Get-BombshellHtmlReportData -Path $record.htmlPath
                $fromHtml = @(Get-BombshellObjectValue -Object $report -Name 'findings')
                $converted = New-Object System.Collections.Generic.List[object]
                foreach ($finding in $fromHtml) {
                    $converted.Add([pscustomobject]@{
                            Severity  = [string](Get-BombshellObjectValue -Object $finding -Name 'severity')
                            Category  = [string](Get-BombshellObjectValue -Object $finding -Name 'category')
                            Title     = [string](Get-BombshellObjectValue -Object $finding -Name 'title')
                            Detail    = [string](Get-BombshellObjectValue -Object $finding -Name 'detail')
                            Asset     = [string](Get-BombshellObjectValue -Object $finding -Name 'asset')
                            Reference = ''
                        }) | Out-Null
                }
                if ($converted.Count -gt 0) { $record.findings = $converted.ToArray() }
                if (-not $server) { $server = [string](Get-BombshellObjectValue -Object $report -Name 'host') }
            }
            catch { Write-Warning "Could not read $($record.htmlPath): $($_.Exception.Message)" }
        }
        $record.server = $server
        $list.Add([pscustomobject]$record) | Out-Null
    }
    return $list.ToArray()
}

function Get-BombshellFleetModel {
    param($Inventories)

    $servers = New-Object System.Collections.Generic.List[object]
    $findings = New-Object System.Collections.Generic.List[object]
    $assets = New-Object System.Collections.Generic.List[object]
    $relationships = New-Object System.Collections.Generic.List[object]
    $severity = [ordered]@{ Critical = 0; High = 0; Medium = 0; Low = 0; Info = 0 }

    foreach ($inventory in @($Inventories)) {
        $assetCount = 0
        $findingCount = @($inventory.findings).Count
        $collected = ''
        if ($inventory.summary) {
            $assetCount = [int](Get-BombshellObjectValue -Object $inventory.summary -Name 'componentCount')
            $collected = ConvertTo-BombshellDisplayTime (Get-BombshellObjectValue -Object $inventory.summary -Name 'collectedAtUtc')
        }
        if ($inventory.cbom) {
            $cbomAssets = @(Get-BombshellObjectValue -Object $inventory.cbom -Name 'assets')
            if ($assetCount -eq 0) { $assetCount = $cbomAssets.Count }
            if (-not $collected) { $collected = ConvertTo-BombshellDisplayTime (Get-BombshellObjectValue -Object $inventory.cbom -Name 'collectedAt') }
        }

        $high = 0
        foreach ($finding in @($inventory.findings)) {
            $sev = [string]$finding.Severity
            if ($severity.Contains($sev)) { $severity[$sev] = [int]$severity[$sev] + 1 }
            if ($sev -eq 'High' -or $sev -eq 'Critical') { $high++ }
            $findings.Add([ordered]@{
                    server   = [string]$inventory.server
                    baseName = [string]$inventory.baseName
                    severity = $sev
                    category = [string]$finding.Category
                    title    = [string]$finding.Title
                    detail   = [string]$finding.Detail
                    asset    = [string]$finding.Asset
                    id       = [string]$finding.Id
                }) | Out-Null
        }

        if ($inventory.cbom) {
            foreach ($asset in @(Get-BombshellObjectValue -Object $inventory.cbom -Name 'assets')) {
                $kind = [string](Get-BombshellObjectValue -Object $asset -Name 'kind')
                $notAfter = ''
                $certificate = Get-BombshellObjectValue -Object $asset -Name 'certificate'
                if ($certificate) { $notAfter = ConvertTo-BombshellDisplayTime (Get-BombshellObjectValue -Object $certificate -Name 'validTo') }
                $assets.Add([ordered]@{
                        server   = [string]$inventory.server
                        kind     = $kind
                        name     = [string](Get-BombshellObjectValue -Object $asset -Name 'name')
                        notAfter = $notAfter
                    }) | Out-Null
            }
            foreach ($link in @(Get-BombshellObjectValue -Object $inventory.cbom -Name 'relationships')) {
                $uses = @(Get-BombshellObjectValue -Object $link -Name 'uses') -join ', '
                $provides = @(Get-BombshellObjectValue -Object $link -Name 'provides') -join ', '
                if (-not $uses -and -not $provides) { continue }
                $relationships.Add([ordered]@{
                        server   = [string]$inventory.server
                        asset    = [string](Get-BombshellObjectValue -Object $link -Name 'asset')
                        uses     = $uses
                        provides = $provides
                    }) | Out-Null
            }
        }

        $servers.Add([ordered]@{
                server       = [string]$inventory.server
                baseName     = [string]$inventory.baseName
                collectedAt  = $collected
                assets       = $assetCount
                findings     = $findingCount
                high         = $high
                cbom         = [string]$inventory.cbomPath
                html         = [string]$inventory.htmlPath
                csv          = [string]$inventory.csvPath
                summary      = [string]$inventory.summaryPath
            }) | Out-Null
    }

    return [ordered]@{
        servers  = $servers.ToArray()
        findings = $findings.ToArray()
        assets   = $assets.ToArray()
        relationships = $relationships.ToArray()
        severity = $severity
    }
}

function Write-BombshellDashboardHtml {
    param(
        [string]$Path,
        $Model,
        [string]$GeneratedAt
    )

    $payload = ConvertTo-BombshellEmbeddedJson -InputObject $Model
    $generated = ConvertTo-BombshellHtml $GeneratedAt
    $html = @"
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>BOMbshell server dashboard $generated</title>
<style>
  :root { color-scheme: dark; }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: "Segoe UI", "Helvetica Neue", sans-serif; background: #0b1018; color: #e8eef8; }
  header { padding: 32px 36px 26px; background: radial-gradient(circle at top left, #243656, #101826 58%); border-bottom: 1px solid #2c3d58; }
  .eyebrow { margin: 0 0 8px; color: #8eb4e8; letter-spacing: 0.14em; text-transform: uppercase; font-size: 12px; }
  h1 { margin: 0 0 8px; font-size: 32px; font-weight: 650; }
  header p { margin: 0; color: #c5d0e0; max-width: 760px; line-height: 1.45; }
  .stamp { margin-top: 10px; color: #9fb0c7; font-size: 14px; }
  main { padding: 24px 36px 56px; }
  .cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px; margin-bottom: 18px; }
  .card { background: #151e2d; border: 1px solid #31445f; border-radius: 16px; padding: 16px 18px; box-shadow: 0 10px 24px rgba(0,0,0,0.18); }
  .card b { display: block; font-size: 30px; line-height: 1.1; }
  .card span { color: #9fb0c7; font-size: 13px; }
  .card.alert b { color: #ffb4c0; }
  .panel { background: #121926; border: 1px solid #2a3b55; border-radius: 16px; padding: 16px; margin-bottom: 18px; }
  .filters { display: grid; grid-template-columns: minmax(220px, 2fr) repeat(3, minmax(150px, 1fr)); gap: 12px; }
  label { display: block; color: #9fb0c7; font-size: 12px; margin-bottom: 6px; }
  input, select { width: 100%; background: #0e1520; color: #e8eef8; border: 1px solid #3a5274; border-radius: 10px; padding: 10px 12px; }
  h2 { margin: 26px 0 10px; font-size: 18px; font-weight: 650; }
  .scroll { max-height: 420px; overflow: auto; border: 1px solid #2c3d58; border-radius: 14px; background: #101722; }
  table { width: 100%; min-width: 760px; border-collapse: collapse; }
  th, td { text-align: left; padding: 9px 12px; border-bottom: 1px solid #223147; vertical-align: top; font-size: 13px; }
  th { position: sticky; top: 0; background: #1a273b; color: #d5deeb; font-weight: 650; }
  td:first-child, th:first-child { white-space: nowrap; }
  tbody tr:nth-child(even) { background: #131c2a; }
  tbody tr:hover { background: #1c2b42; }
  .sev { padding: 2px 8px; border-radius: 999px; font-size: 12px; display: inline-block; }
  .critical, .high { background: #5a1d28; color: #ffd5dc; }
  .medium { background: #5a4316; color: #ffe7b0; }
  .low, .info { background: #1d3b4f; color: #d5f1ff; }
  .empty td { color: #9fb0c7; }
  footer { padding: 0 36px 28px; color: #8ea0b8; font-size: 13px; }
  @media (max-width: 860px) {
    header, main, footer { padding-left: 16px; padding-right: 16px; }
    .filters { grid-template-columns: 1fr; }
  }
</style>
</head>
<body>
<header>
  <p class="eyebrow">BOMbshell operations inventory</p>
  <h1>Full server dashboard</h1>
  <p>Cryptographic findings and assets collected from every copied CBOM, HTML report, findings CSV, and summary file.</p>
  <p class="stamp">Generated $generated. Private keys, passwords, and recovery keys are not included.</p>
</header>
<main>
  <div class="cards">
    <div class="card"><b id="card-servers">0</b><span>servers</span></div>
    <div class="card"><b id="card-assets">0</b><span>assets</span></div>
    <div class="card"><b id="card-findings">0</b><span>findings</span></div>
    <div class="card alert"><b id="card-high">0</b><span>high and critical</span></div>
  </div>
  <div class="panel">
    <div class="filters">
      <div><label for="search">Search</label><input id="search" type="search" placeholder="Server, finding, asset, or detail" /></div>
      <div><label for="server">Server</label><select id="server"><option value="">All servers</option></select></div>
      <div><label for="severity">Severity</label><select id="severity">
        <option value="">All severities</option>
        <option>Critical</option><option>High</option><option>Medium</option><option>Low</option><option>Info</option>
      </select></div>
      <div><label for="category">Category</label><select id="category"><option value="">All categories</option></select></div>
    </div>
  </div>
  <h2>Servers</h2>
  <div class="scroll"><table><thead><tr><th>Server</th><th>Collected</th><th>Assets</th><th>Findings</th><th>High</th><th>Inventory</th></tr></thead><tbody id="servers"></tbody></table></div>
  <h2>Findings</h2>
  <div class="scroll"><table><thead><tr><th>Server</th><th>Severity</th><th>Category</th><th>Title</th><th>Detail</th><th>Asset</th></tr></thead><tbody id="findings"></tbody></table></div>
  <h2>Assets</h2>
  <div class="scroll"><table><thead><tr><th>Server</th><th>Type</th><th>Name</th><th>Not after</th></tr></thead><tbody id="assets"></tbody></table></div>
  <h2>Dependencies</h2>
  <div class="scroll"><table><thead><tr><th>Server</th><th>Asset</th><th>Uses</th><th>Implements</th></tr></thead><tbody id="relationships"></tbody></table></div>
</main>
<footer>Scroll each table to review the full result set. Filters apply to the tables below.</footer>
<script type="application/json" id="bombshell-fleet-data">$payload</script>
<script>
  const data = JSON.parse(document.getElementById('bombshell-fleet-data').textContent);
  const search = document.getElementById('search');
  const server = document.getElementById('server');
  const severity = document.getElementById('severity');
  const category = document.getElementById('category');
  function text(value) { return value == null ? '' : String(value); }
  function matches(row) {
    const q = search.value.trim().toLowerCase();
    const hay = Object.keys(row).map(function (key) { return text(row[key]); }).join(' ').toLowerCase();
    if (q && hay.indexOf(q) === -1) return false;
    if (server.value && text(row.server) !== server.value) return false;
    return true;
  }
  function cell(value) {
    const td = document.createElement('td');
    td.textContent = text(value);
    return td;
  }
  function severityCell(value) {
    const td = document.createElement('td');
    const span = document.createElement('span');
    span.className = 'sev ' + text(value).toLowerCase();
    span.textContent = text(value);
    td.appendChild(span);
    return td;
  }
  function fillSelect(select, values) {
    values.filter(function (value, index, all) { return value && all.indexOf(value) === index; }).sort().forEach(function (value) {
      const option = document.createElement('option');
      option.value = value;
      option.textContent = value;
      select.appendChild(option);
    });
  }
  fillSelect(server, data.servers.map(function (row) { return row.server; }));
  fillSelect(category, data.findings.map(function (row) { return row.category; }));
  function render() {
    const servers = data.servers.filter(matches);
    const findings = data.findings.filter(function (row) {
      if (!matches(row)) return false;
      if (severity.value && row.severity !== severity.value) return false;
      if (category.value && row.category !== category.value) return false;
      return true;
    });
    const assets = data.assets.filter(matches);
    const relationships = (data.relationships || []).filter(matches);
    document.getElementById('card-servers').textContent = servers.length;
    document.getElementById('card-assets').textContent = assets.length;
    document.getElementById('card-findings').textContent = findings.length;
    document.getElementById('card-high').textContent = findings.filter(function (row) { return row.severity === 'High' || row.severity === 'Critical'; }).length;
    const serverBody = document.getElementById('servers');
    const findingBody = document.getElementById('findings');
    const assetBody = document.getElementById('assets');
    const relationshipBody = document.getElementById('relationships');
    serverBody.innerHTML = '';
    findingBody.innerHTML = '';
    assetBody.innerHTML = '';
    relationshipBody.innerHTML = '';
    function empty(body, columns, message) {
      const tr = document.createElement('tr');
      tr.className = 'empty';
      const td = document.createElement('td');
      td.colSpan = columns;
      td.textContent = message;
      tr.appendChild(td);
      body.appendChild(tr);
    }
    if (servers.length === 0) empty(serverBody, 6, 'No servers match the current filters.');
    servers.forEach(function (row) {
      const tr = document.createElement('tr');
      tr.appendChild(cell(row.server));
      tr.appendChild(cell(row.collectedAt));
      tr.appendChild(cell(row.assets));
      tr.appendChild(cell(row.findings));
      tr.appendChild(cell(row.high));
      tr.appendChild(cell(row.baseName));
      serverBody.appendChild(tr);
    });
    if (findings.length === 0) empty(findingBody, 6, 'No findings match the current filters.');
    findings.forEach(function (row) {
      const tr = document.createElement('tr');
      tr.appendChild(cell(row.server));
      tr.appendChild(severityCell(row.severity));
      tr.appendChild(cell(row.category));
      tr.appendChild(cell(row.title));
      tr.appendChild(cell(row.detail));
      tr.appendChild(cell(row.asset));
      findingBody.appendChild(tr);
    });
    if (assets.length === 0) empty(assetBody, 4, 'No assets match the current filters.');
    assets.forEach(function (row) {
      const tr = document.createElement('tr');
      tr.appendChild(cell(row.server));
      tr.appendChild(cell(row.kind));
      tr.appendChild(cell(row.name));
      tr.appendChild(cell(row.notAfter));
      assetBody.appendChild(tr);
    });
    if (relationships.length === 0) empty(relationshipBody, 4, 'No dependencies match the current filters.');
    relationships.forEach(function (row) {
      const tr = document.createElement('tr');
      tr.appendChild(cell(row.server));
      tr.appendChild(cell(row.asset));
      tr.appendChild(cell(row.uses));
      tr.appendChild(cell(row.provides));
      relationshipBody.appendChild(tr);
    });
  }
  search.addEventListener('input', render);
  server.addEventListener('change', render);
  severity.addEventListener('change', render);
  category.addEventListener('change', render);
  render();
</script>
</body>
</html>
"@
    Set-Content -LiteralPath $Path -Value $html -Encoding UTF8
}

function Get-BombshellHtmlReportData {
    param([string]$Path)
    $html = Get-Content -LiteralPath $Path -Raw -ErrorAction Stop
    $match = [regex]::Match($html, '<script type="application/json" id="bombshell-report-data">(.*?)</script>', 'Singleline')
    if ($match.Success) {
        $json = $match.Groups[1].Value
        if ($PSVersionTable.PSEdition -eq 'Desktop') {
            Add-Type -AssemblyName System.Web.Extensions
            $serializer = New-Object System.Web.Script.Serialization.JavaScriptSerializer
            $serializer.MaxJsonLength = [int]::MaxValue
            $serializer.RecursionLimit = 256
            return $serializer.DeserializeObject($json)
        }
        return ($json | ConvertFrom-Json)
    }

    $hostName = ''
    $hostMatch = [regex]::Match($html, '<p>(.*?) · (.*?) · CBOM operations inventory</p>')
    $collected = ''
    if ($hostMatch.Success) {
        $hostName = [System.Net.WebUtility]::HtmlDecode($hostMatch.Groups[1].Value)
        $collected = [System.Net.WebUtility]::HtmlDecode($hostMatch.Groups[2].Value)
    }

    $findings = New-Object System.Collections.Generic.List[object]
    $rowMatches = [regex]::Matches($html, '<tr><td><span class="sev [^"]+">([^<]*)</span></td><td>(.*?)</td><td>(.*?)</td><td>(.*?)</td><td>(.*?)</td></tr>', 'Singleline')
    foreach ($row in $rowMatches) {
        $findings.Add([pscustomobject]@{
                severity = [System.Net.WebUtility]::HtmlDecode($row.Groups[1].Value)
                category = [System.Net.WebUtility]::HtmlDecode($row.Groups[2].Value)
                title    = [System.Net.WebUtility]::HtmlDecode($row.Groups[3].Value)
                detail   = [System.Net.WebUtility]::HtmlDecode($row.Groups[4].Value)
                asset    = [System.Net.WebUtility]::HtmlDecode($row.Groups[5].Value)
            }) | Out-Null
    }

    return [pscustomobject]@{
        host        = $hostName
        collectedAt = $collected
        findings    = $findings.ToArray()
    }
}

function Get-BombshellFindingKey {
    param($Finding)
    $severity = [string](Get-BombshellObjectValue -Object $Finding -Name 'severity')
    if (-not $severity) { $severity = [string](Get-BombshellObjectValue -Object $Finding -Name 'Severity') }
    $category = [string](Get-BombshellObjectValue -Object $Finding -Name 'category')
    if (-not $category) { $category = [string](Get-BombshellObjectValue -Object $Finding -Name 'Category') }
    $title = [string](Get-BombshellObjectValue -Object $Finding -Name 'title')
    if (-not $title) { $title = [string](Get-BombshellObjectValue -Object $Finding -Name 'Title') }
    $asset = [string](Get-BombshellObjectValue -Object $Finding -Name 'asset')
    if (-not $asset) { $asset = [string](Get-BombshellObjectValue -Object $Finding -Name 'Asset') }
    return ($severity + '|' + $category + '|' + $title + '|' + $asset)
}
