#requires -Version 5.1
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Import-Module (Join-Path $root 'BOMbshell\BOMbshell.psd1') -Force

if (-not (Get-Command Export-BombshellWorkbook -ErrorAction SilentlyContinue)) {
    throw 'Export-BombshellWorkbook was not exported.'
}

$work = Join-Path ([System.IO.Path]::GetTempPath()) ('bombshell-xlsx-' + [guid]::NewGuid().ToString('N'))
$certs = Join-Path $work 'certs'
$out = Join-Path $work 'out'
$collection = Join-Path $work 'collection'
New-Item -ItemType Directory -Path $certs, $out, $collection | Out-Null

& openssl req -x509 -newkey rsa:2048 -keyout (Join-Path $certs 'server.key') -out (Join-Path $certs 'server.crt') -days 15 -nodes -subj '/CN=workbook.bombshell.local' | Out-Null
$result = Invoke-BombshellInventory -OutputRoot $out -CertificatePath $certs -Quiet -PassThru

$server = 'workbook-srv'
$stamp = '20261219-120000'
$base = "$server-$stamp-OBOM"
Copy-Item -LiteralPath $result.CbomPath -Destination (Join-Path $collection "$base.cbom.json")
Copy-Item -LiteralPath $result.SummaryPath -Destination (Join-Path $collection "$base-summary.json")
Copy-Item -LiteralPath $result.FindingsPath -Destination (Join-Path $collection "$base-findings.csv")
Copy-Item -LiteralPath $result.ReportPath -Destination (Join-Path $collection "$base.html")

$workbook = Join-Path $work 'servers.xlsx'
$export = Export-BombshellWorkbook -Path $collection -OutputPath $workbook -PassThru
if (-not (Test-Path -LiteralPath $workbook)) { throw 'Workbook was not written.' }
if ($export.FileCount -lt 4) { throw "Expected at least 4 files, found $($export.FileCount)" }
if ($export.FindingCount -lt 1) { throw 'Workbook findings were not imported.' }
if ($export.AssetCount -lt 1) { throw 'Workbook assets were not imported.' }

Add-Type -AssemblyName System.IO.Compression.FileSystem
$zip = [System.IO.Compression.ZipFile]::OpenRead($workbook)
try {
    $names = @($zip.Entries | ForEach-Object { $_.FullName })
    foreach ($required in @('xl/workbook.xml', 'xl/styles.xml', 'xl/worksheets/sheet1.xml', 'xl/worksheets/sheet4.xml')) {
        if ($names -notcontains $required) { throw "Workbook is missing $required" }
    }
    $workbookXml = (New-Object System.IO.StreamReader($zip.GetEntry('xl/workbook.xml').Open())).ReadToEnd()
    foreach ($sheet in @('Files by extension', 'JSON summary', 'JSON CBOM assets', 'CSV findings', 'HTML reports')) {
        if ($workbookXml -notmatch [regex]::Escape($sheet)) { throw "Workbook is missing sheet $sheet" }
    }
    $filesXml = (New-Object System.IO.StreamReader($zip.GetEntry('xl/worksheets/sheet1.xml').Open())).ReadToEnd()
    if ($filesXml -notmatch '>Server<') { throw 'Files sheet is missing the Server column.' }
    if ($filesXml -notmatch [regex]::Escape($server)) { throw 'Files sheet is missing the server name.' }
    if ($filesXml -notmatch '\.csv' -or $filesXml -notmatch '\.html' -or $filesXml -notmatch '\.json') {
        throw 'Files sheet is not organized with the source file extensions.'
    }
    $findingsXml = (New-Object System.IO.StreamReader($zip.GetEntry('xl/worksheets/sheet4.xml').Open())).ReadToEnd()
    if ($findingsXml -notmatch '>Server<') { throw 'Findings sheet is missing the Server column.' }
    if ($findingsXml -notmatch 's="5"' -and $findingsXml -notmatch 's="6"') { throw 'Findings sheet is missing severity colors.' }
}
finally {
    $zip.Dispose()
}

Write-Host "BOMbshell workbook tests passed. Workbook: $workbook"
Remove-Item -LiteralPath $work -Recurse -Force
