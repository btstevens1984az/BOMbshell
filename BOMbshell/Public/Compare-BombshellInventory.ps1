function Compare-BombshellInventory {
    <#
    .SYNOPSIS
        Compare two BOMbshell CBOM inventories and write the asset and finding differences.

    .PARAMETER ReferencePath
        A CBOM JSON file or an OBOM folder used as the baseline.

    .PARAMETER DifferencePath
        A CBOM JSON file or an OBOM folder to compare with the baseline.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$ReferencePath,
        [Parameter(Mandatory = $true)][string]$DifferencePath,
        [string]$OutputPath,
        [switch]$PassThru
    )

    $left = Read-BombshellCbomDocument -Path $ReferencePath
    $right = Read-BombshellCbomDocument -Path $DifferencePath
    $rows = New-Object System.Collections.Generic.List[object]

    $leftAssets = @{}
    foreach ($asset in @(Get-BombshellObjectValue -Object $left -Name 'assets')) {
        $leftAssets[[string](Get-BombshellObjectValue -Object $asset -Name 'id')] = $asset
    }
    $rightAssets = @{}
    foreach ($asset in @(Get-BombshellObjectValue -Object $right -Name 'assets')) {
        $rightAssets[[string](Get-BombshellObjectValue -Object $asset -Name 'id')] = $asset
    }
    foreach ($id in @($rightAssets.Keys)) {
        if (-not $leftAssets.ContainsKey($id)) {
            $asset = $rightAssets[$id]
            $rows.Add([pscustomobject]@{ Change = 'Added'; Kind = 'Asset'; Name = [string](Get-BombshellObjectValue -Object $asset -Name 'name'); Id = $id }) | Out-Null
        }
    }
    foreach ($id in @($leftAssets.Keys)) {
        if (-not $rightAssets.ContainsKey($id)) {
            $asset = $leftAssets[$id]
            $rows.Add([pscustomobject]@{ Change = 'Removed'; Kind = 'Asset'; Name = [string](Get-BombshellObjectValue -Object $asset -Name 'name'); Id = $id }) | Out-Null
        }
        elseif ((ConvertTo-BombshellJson -InputObject $leftAssets[$id]) -ne (ConvertTo-BombshellJson -InputObject $rightAssets[$id])) {
            $asset = $rightAssets[$id]
            $rows.Add([pscustomobject]@{ Change = 'Changed'; Kind = 'Asset'; Name = [string](Get-BombshellObjectValue -Object $asset -Name 'name'); Id = $id }) | Out-Null
        }
    }

    $leftFindings = @{}
    foreach ($finding in @(Get-BombshellObjectValue -Object $left -Name 'findings')) {
        $leftFindings[(Get-BombshellFindingKey -Finding $finding)] = $finding
    }
    $rightFindings = @{}
    foreach ($finding in @(Get-BombshellObjectValue -Object $right -Name 'findings')) {
        $rightFindings[(Get-BombshellFindingKey -Finding $finding)] = $finding
    }
    foreach ($key in @($rightFindings.Keys)) {
        if (-not $leftFindings.ContainsKey($key)) {
            $finding = $rightFindings[$key]
            $rows.Add([pscustomobject]@{ Change = 'Added'; Kind = 'Finding'; Name = [string](Get-BombshellObjectValue -Object $finding -Name 'title'); Id = [string](Get-BombshellObjectValue -Object $finding -Name 'id') }) | Out-Null
        }
    }
    foreach ($key in @($leftFindings.Keys)) {
        if (-not $rightFindings.ContainsKey($key)) {
            $finding = $leftFindings[$key]
            $rows.Add([pscustomobject]@{ Change = 'Removed'; Kind = 'Finding'; Name = [string](Get-BombshellObjectValue -Object $finding -Name 'title'); Id = [string](Get-BombshellObjectValue -Object $finding -Name 'id') }) | Out-Null
        }
    }

    if ([string]::IsNullOrWhiteSpace($OutputPath)) {
        $folder = Split-Path -Parent (Resolve-BombshellCbomPath -Path $DifferencePath)
        $OutputPath = Join-Path $folder ('BOMbshell-Inventory-Compare-' + (Get-Date -Format 'yyyyMMdd-HHmmss') + '.html')
    }

    $body = New-Object System.Text.StringBuilder
    foreach ($row in $rows) {
        [void]$body.Append('<tr>')
        [void]$body.Append('<td>' + (ConvertTo-BombshellHtml $row.Change) + '</td>')
        [void]$body.Append('<td>' + (ConvertTo-BombshellHtml $row.Kind) + '</td>')
        [void]$body.Append('<td>' + (ConvertTo-BombshellHtml $row.Name) + '</td>')
        [void]$body.Append('<td>' + (ConvertTo-BombshellHtml $row.Id) + '</td>')
        [void]$body.Append('</tr>')
    }
    if ($rows.Count -eq 0) {
        [void]$body.Append('<tr><td colspan="4">The two inventories have the same assets and findings.</td></tr>')
    }
    $generated = ConvertTo-BombshellHtml (Get-Date -Format 'yyyy-MM-dd HH:mm:ss')
    $html = @"
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>BOMbshell inventory comparison $generated</title>
<style>
  body { margin: 0; font-family: "Segoe UI", sans-serif; background: #0b1018; color: #e8eef8; }
  header { padding: 32px 36px; background: #182131; border-bottom: 1px solid #2b3a52; }
  main { padding: 24px 36px 48px; }
  .scroll { max-height: 520px; overflow: auto; border: 1px solid #2c3d58; border-radius: 14px; }
  table { width: 100%; border-collapse: collapse; }
  th, td { text-align: left; padding: 9px 12px; border-bottom: 1px solid #223147; font-size: 14px; }
  th { position: sticky; top: 0; background: #1a273b; }
</style>
</head>
<body>
<header>
  <h1>BOMbshell inventory comparison</h1>
  <p>Generated $generated</p>
</header>
<main>
  <p>Differences $($rows.Count)</p>
  <div class="scroll">
    <table>
      <thead><tr><th>Change</th><th>Kind</th><th>Name</th><th>Id</th></tr></thead>
      <tbody>$($body.ToString())</tbody>
    </table>
  </div>
</main>
</body>
</html>
"@
    Set-Content -LiteralPath $OutputPath -Value $html -Encoding UTF8
    Write-Host "Wrote $OutputPath"
    Write-Host "  Differences $($rows.Count)"

    $result = [pscustomobject]@{
        ReferencePath  = $ReferencePath
        DifferencePath = $DifferencePath
        OutputPath     = $OutputPath
        DifferenceCount = $rows.Count
        Differences    = $rows.ToArray()
    }
    if ($PassThru) { return $result }
    return $result
}

function Resolve-BombshellCbomPath {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { throw "Inventory not found: $Path" }
    if (Test-Path -LiteralPath $Path -PathType Container) {
        $file = Get-ChildItem -LiteralPath $Path -Filter '*.cbom.json' | Select-Object -First 1
        if (-not $file) { throw "No CBOM JSON file in $Path" }
        return $file.FullName
    }
    return $Path
}

function Read-BombshellCbomDocument {
    param([string]$Path)
    return (Read-BombshellJsonFile -Path (Resolve-BombshellCbomPath -Path $Path))
}
