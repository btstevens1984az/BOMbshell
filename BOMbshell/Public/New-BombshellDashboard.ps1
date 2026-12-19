function New-BombshellDashboard {
    <#
    .SYNOPSIS
        Build a full-server HTML dashboard from copied BOMbshell inventory files.

    .DESCRIPTION
        Reads CBOM JSON, HTML reports, findings CSV files, and summary JSON files,
        then writes one interactive HTML dashboard. The file name includes the
        current date and time.

    .PARAMETER OutputRoot
        Folder that receives the dashboard. Defaults to C:\Temp on Windows.

    .EXAMPLE
        New-BombshellDashboard

    .EXAMPLE
        New-BombshellDashboard -OutputRoot C:\Temp\Bombshell -PassThru
    #>
    [CmdletBinding()]
    param(
        [string]$CbomPath,
        [string]$HtmlPath,
        [string]$CsvPath,
        [string]$SummaryPath,
        [string]$OutputRoot,
        [switch]$PassThru
    )

    $inventories = @(Import-BombshellFleet -CbomPath $CbomPath -HtmlPath $HtmlPath -CsvPath $CsvPath -SummaryPath $SummaryPath)
    if ($inventories.Count -eq 0) {
        throw 'No BOMbshell inventory files were found in the CBOM JSON, HTML, CSV, or Summary JSON folders.'
    }

    if ([string]::IsNullOrWhiteSpace($OutputRoot)) {
        $OutputRoot = Get-BombshellDefaultOutputRoot
    }
    if (-not (Test-Path -LiteralPath $OutputRoot)) {
        New-Item -ItemType Directory -Path $OutputRoot -Force | Out-Null
    }

    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    $generatedAt = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
    $fileName = "BOMbshell-Servers-$stamp.html"
    $path = Join-Path $OutputRoot $fileName
    $model = Get-BombshellFleetModel -Inventories $inventories
    Write-BombshellDashboardHtml -Path $path -Model $model -GeneratedAt $generatedAt

    Write-Host "Wrote $path"
    Write-Host "  Servers  $(@($model.servers).Count)   Findings $(@($model.findings).Count)   Assets $(@($model.assets).Count)"

    if ($PassThru) {
        return [pscustomobject]@{
            Path         = $path
            GeneratedAt  = $generatedAt
            ServerCount  = @($model.servers).Count
            FindingCount = @($model.findings).Count
            AssetCount   = @($model.assets).Count
        }
    }
}
