#requires -Version 5.1
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Import-Module (Join-Path $root 'BOMbshell\BOMbshell.psd1') -Force

$commands = @('Import-BombshellFleet', 'New-BombshellDashboard', 'Compare-BombshellReport')
foreach ($command in $commands) {
    if (-not (Get-Command $command -ErrorAction SilentlyContinue)) { throw "$command was not exported." }
}

$work = Join-Path ([System.IO.Path]::GetTempPath()) ('bombshell-fleet-' + [guid]::NewGuid().ToString('N'))
$certs = Join-Path $work 'certs'
$out = Join-Path $work 'out'
New-Item -ItemType Directory -Path $certs, $out | Out-Null

$openssl = Get-Command openssl -ErrorAction SilentlyContinue
if (-not $openssl) { throw 'openssl is required to build test certificates.' }
& openssl req -x509 -newkey rsa:2048 -keyout (Join-Path $certs 'server.key') -out (Join-Path $certs 'server.crt') -days 10 -nodes -subj '/CN=fleet.bombshell.local' | Out-Null

$first = Invoke-BombshellInventory -OutputRoot $out -CertificatePath $certs -PassThru
Start-Sleep -Seconds 1
$second = Invoke-BombshellInventory -OutputRoot $out -CertificatePath $certs -PassThru

$cbom = Join-Path $work 'CBOM JSON'
$html = Join-Path $work 'HTML'
$csv = Join-Path $work 'CSV'
$summary = Join-Path $work 'Summary JSON'
$dash = Join-Path $work 'dashboard'
New-Item -ItemType Directory -Path $cbom, $html, $csv, $summary, $dash | Out-Null

foreach ($result in @($first, $second)) {
    Copy-Item -LiteralPath $result.CbomPath -Destination $cbom
    Copy-Item -LiteralPath $result.ReportPath -Destination $html
    Copy-Item -LiteralPath $result.FindingsPath -Destination $csv
    Copy-Item -LiteralPath $result.SummaryPath -Destination $summary
}

$fleet = @(Import-BombshellFleet -CbomPath $cbom -HtmlPath $html -CsvPath $csv -SummaryPath $summary)
if ($fleet.Count -ne 2) { throw "Expected 2 inventories, found $($fleet.Count)" }
if (-not ($fleet | Where-Object { $_.cbomPath -and $_.htmlPath -and $_.csvPath -and $_.summaryPath })) {
    throw 'Fleet import did not match the four OBOM files.'
}
if (@($fleet[0].findings).Count -lt 1) { throw 'Fleet import did not read findings.' }

$dashboard = New-BombshellDashboard -CbomPath $cbom -HtmlPath $html -CsvPath $csv -SummaryPath $summary -OutputRoot $dash -PassThru
if (-not (Test-Path -LiteralPath $dashboard.Path)) { throw 'Dashboard HTML was not written.' }
if ($dashboard.Path -notmatch 'BOMbshell-Servers-\d{8}-\d{6}\.html$') { throw "Unexpected dashboard name $($dashboard.Path)" }
if ($dashboard.ServerCount -ne 2) { throw "Dashboard server count was $($dashboard.ServerCount)" }
$page = Get-Content -LiteralPath $dashboard.Path -Raw
if ($page -notmatch 'bombshell-fleet-data') { throw 'Dashboard is missing the collected data.' }
if ($page -notmatch [regex]::Escape($dashboard.GeneratedAt)) { throw 'Dashboard is missing the generated date and time.' }
if ($page -notmatch 'id="search"' -or $page -notmatch 'overflow: auto') { throw 'Dashboard is missing filters or scroll regions.' }

$inventorySame = Compare-BombshellInventory -ReferencePath $first.Folder -DifferencePath $first.Folder -OutputPath (Join-Path $dash 'inventory-same.html') -PassThru
if ($inventorySame.DifferenceCount -ne 0) { throw 'Identical inventories should have no differences.' }

$same = Compare-BombshellReport -ReferencePath $first.ReportPath -DifferencePath $first.ReportPath -OutputPath (Join-Path $dash 'same.html') -PassThru
if ($same.Added -ne 0 -or $same.Removed -ne 0) { throw 'Identical reports should have no finding differences.' }

$changedPath = Join-Path $html 'changed-OBOM.html'
$changed = Get-Content -LiteralPath $second.ReportPath -Raw
$added = '{"severity":"High","category":"Lab","title":"Fleet comparison finding","detail":"Added for the comparison test.","asset":"fleet.bombshell.local"}'
if ($changed -notmatch '"findings":\[') { throw 'Second report is missing the embedded findings.' }
$changed = $changed -replace '"findings":\[', ('"findings":[' + $added + ',')
Set-Content -LiteralPath $changedPath -Value $changed -Encoding UTF8
$diff = Compare-BombshellReport -ReferencePath $first.ReportPath -DifferencePath $changedPath -OutputPath (Join-Path $dash 'diff.html') -PassThru
if ($diff.Added -lt 1) { throw 'Comparison did not report the added finding.' }
$comparePage = Get-Content -LiteralPath $diff.OutputPath -Raw
if ($comparePage -notmatch 'Fleet comparison finding') { throw 'Comparison HTML did not include the added finding.' }

Write-Host "BOMbshell fleet tests passed. Dashboard: $($dashboard.Path)"
Remove-Item -LiteralPath $work -Recurse -Force
