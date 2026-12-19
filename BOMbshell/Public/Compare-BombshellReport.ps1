function Compare-BombshellReport {
    <#
    .SYNOPSIS
        Compare two BOMbshell HTML reports and show the finding differences.

    .PARAMETER ReferencePath
        The earlier or baseline HTML report.

    .PARAMETER DifferencePath
        The HTML report to compare with the baseline.

    .PARAMETER OutputPath
        Optional HTML file that receives the comparison report. When omitted, a
        dated comparison file is written beside the difference report.

    .EXAMPLE
        Compare-BombshellReport -ReferencePath C:\Temp\HTML\SERVER-20261219-010000-OBOM.html -DifferencePath C:\Temp\HTML\SERVER-20261219-020000-OBOM.html
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$ReferencePath,
        [Parameter(Mandatory = $true)][string]$DifferencePath,
        [string]$OutputPath,
        [switch]$PassThru
    )

    if (-not (Test-Path -LiteralPath $ReferencePath)) { throw "Reference report not found: $ReferencePath" }
    if (-not (Test-Path -LiteralPath $DifferencePath)) { throw "Difference report not found: $DifferencePath" }

    $left = Get-BombshellHtmlReportData -Path $ReferencePath
    $right = Get-BombshellHtmlReportData -Path $DifferencePath
    $leftMap = @{}
    foreach ($finding in @(Get-BombshellObjectValue -Object $left -Name 'findings')) { $leftMap[(Get-BombshellFindingKey -Finding $finding)] = $finding }
    $rightMap = @{}
    foreach ($finding in @(Get-BombshellObjectValue -Object $right -Name 'findings')) { $rightMap[(Get-BombshellFindingKey -Finding $finding)] = $finding }

    $rows = New-Object System.Collections.Generic.List[object]
    foreach ($key in @($rightMap.Keys)) {
        if (-not $leftMap.ContainsKey($key)) {
            $finding = $rightMap[$key]
            $rows.Add([pscustomobject]@{
                    Change   = 'Added'
                    Severity = [string](Get-BombshellObjectValue -Object $finding -Name 'severity')
                    Category = [string](Get-BombshellObjectValue -Object $finding -Name 'category')
                    Title    = [string](Get-BombshellObjectValue -Object $finding -Name 'title')
                    Asset    = [string](Get-BombshellObjectValue -Object $finding -Name 'asset')
                }) | Out-Null
        }
    }
    foreach ($key in @($leftMap.Keys)) {
        if (-not $rightMap.ContainsKey($key)) {
            $finding = $leftMap[$key]
            $rows.Add([pscustomobject]@{
                    Change   = 'Removed'
                    Severity = [string](Get-BombshellObjectValue -Object $finding -Name 'severity')
                    Category = [string](Get-BombshellObjectValue -Object $finding -Name 'category')
                    Title    = [string](Get-BombshellObjectValue -Object $finding -Name 'title')
                    Asset    = [string](Get-BombshellObjectValue -Object $finding -Name 'asset')
                }) | Out-Null
        }
    }

    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    if ([string]::IsNullOrWhiteSpace($OutputPath)) {
        $folder = Split-Path -Parent $DifferencePath
        $OutputPath = Join-Path $folder ("BOMbshell-Compare-$stamp.html")
    }

    $body = New-Object System.Text.StringBuilder
    foreach ($row in $rows) {
        [void]$body.Append('<tr>')
        [void]$body.Append('<td>' + (ConvertTo-BombshellHtml $row.Change) + '</td>')
        [void]$body.Append('<td>' + (ConvertTo-BombshellHtml $row.Severity) + '</td>')
        [void]$body.Append('<td>' + (ConvertTo-BombshellHtml $row.Category) + '</td>')
        [void]$body.Append('<td>' + (ConvertTo-BombshellHtml $row.Title) + '</td>')
        [void]$body.Append('<td>' + (ConvertTo-BombshellHtml $row.Asset) + '</td>')
        [void]$body.Append('</tr>')
    }
    if ($rows.Count -eq 0) {
        [void]$body.Append('<tr><td colspan="5">The two reports have the same findings.</td></tr>')
    }

    $generated = ConvertTo-BombshellHtml (Get-Date -Format 'yyyy-MM-dd HH:mm:ss')
    $html = @"
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>BOMbshell report comparison $generated</title>
<style>
  body { margin: 0; font-family: "Segoe UI", sans-serif; background: #0b1018; color: #e8eef8; }
  header { padding: 32px 36px; background: radial-gradient(circle at top left, #243656, #101826 58%); border-bottom: 1px solid #2b3a52; }
  h1 { margin: 0 0 8px; font-size: 30px; }
  header p { margin: 4px 0; color: #c5d0e0; }
  main { padding: 24px 36px 48px; }
  .scroll { max-height: 520px; overflow: auto; border: 1px solid #2c3d58; border-radius: 14px; background: #101722; }
  table { width: 100%; border-collapse: collapse; }
  th, td { text-align: left; padding: 9px 12px; border-bottom: 1px solid #223147; font-size: 14px; vertical-align: top; }
  th { position: sticky; top: 0; background: #1a273b; }
  tbody tr:nth-child(even) { background: #131c2a; }
</style>
</head>
<body>
<header>
  <h1>BOMbshell report comparison</h1>
  <p>Generated $generated</p>
  <p>Baseline: $(ConvertTo-BombshellHtml (Split-Path -Leaf $ReferencePath))</p>
  <p>Compared: $(ConvertTo-BombshellHtml (Split-Path -Leaf $DifferencePath))</p>
</header>
<main>
  <p>Added $(@($rows | Where-Object Change -eq 'Added').Count) · Removed $(@($rows | Where-Object Change -eq 'Removed').Count)</p>
  <div class="scroll">
    <table>
      <thead><tr><th>Change</th><th>Severity</th><th>Category</th><th>Title</th><th>Asset</th></tr></thead>
      <tbody>$($body.ToString())</tbody>
    </table>
  </div>
</main>
</body>
</html>
"@
    Set-Content -LiteralPath $OutputPath -Value $html -Encoding UTF8
    Write-Host "Wrote $OutputPath"
    Write-Host "  Added $(@($rows | Where-Object Change -eq 'Added').Count)   Removed $(@($rows | Where-Object Change -eq 'Removed').Count)"
    foreach ($row in $rows) {
        Write-Host ("  {0}  {1}  {2}  {3}" -f $row.Change, $row.Severity, $row.Title, $row.Asset)
    }

    $result = [pscustomobject]@{
        ReferencePath  = $ReferencePath
        DifferencePath = $DifferencePath
        OutputPath     = $OutputPath
        Added          = @($rows | Where-Object Change -eq 'Added').Count
        Removed        = @($rows | Where-Object Change -eq 'Removed').Count
        Differences    = $rows.ToArray()
    }
    if ($PassThru) { return $result }
    return $result
}
