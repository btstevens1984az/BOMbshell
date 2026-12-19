function Import-BombshellFleet {
    <#
    .SYNOPSIS
        Read CBOM, HTML, CSV, and summary files copied from many servers.

    .DESCRIPTION
        Reads the four collection folders and matches files by the OBOM base name.
        The default folders are C:\Temp\CBOM JSON, C:\Temp\HTML, C:\Temp\CSV, and
        C:\Temp\Summary JSON.

    .EXAMPLE
        Import-BombshellFleet
    #>
    [CmdletBinding()]
    param(
        [string]$CbomPath,
        [string]$HtmlPath,
        [string]$CsvPath,
        [string]$SummaryPath
    )

    if ([string]::IsNullOrWhiteSpace($CbomPath)) { $CbomPath = Get-BombshellFleetDefaultPath -Leaf 'CBOM JSON' }
    if ([string]::IsNullOrWhiteSpace($HtmlPath)) { $HtmlPath = Get-BombshellFleetDefaultPath -Leaf 'HTML' }
    if ([string]::IsNullOrWhiteSpace($CsvPath)) { $CsvPath = Get-BombshellFleetDefaultPath -Leaf 'CSV' }
    if ([string]::IsNullOrWhiteSpace($SummaryPath)) { $SummaryPath = Get-BombshellFleetDefaultPath -Leaf 'Summary JSON' }

    return @(Import-BombshellFleetFiles -CbomPath $CbomPath -HtmlPath $HtmlPath -CsvPath $CsvPath -SummaryPath $SummaryPath)
}
