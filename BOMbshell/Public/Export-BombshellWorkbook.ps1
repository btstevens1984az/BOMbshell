function Export-BombshellWorkbook {
    <#
    .SYNOPSIS
        Import BOMbshell inventory files from a local directory into an Excel workbook.

    .DESCRIPTION
        Reads every file under the directory, groups the workbook by file extension,
        and writes one row set per source. The first column on each sheet is Server.
        Excel does not need to be installed. The workbook is an .xlsx file.

    .PARAMETER Path
        Local directory that contains the copied CBOM JSON, summary JSON, findings CSV,
        and HTML reports. Subfolders are included.

    .PARAMETER OutputPath
        Workbook path. When omitted, a dated workbook is written in the source directory.

    .EXAMPLE
        Export-BombshellWorkbook -Path C:\Temp\BOMbshell-Collection

    .EXAMPLE
        Export-BombshellWorkbook -Path C:\Temp\BOMbshell-Collection -OutputPath C:\Temp\BOMbshell-Servers.xlsx -PassThru
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [string]$OutputPath,
        [switch]$PassThru
    )

    if (-not (Test-Path -LiteralPath $Path -PathType Container)) {
        throw "Directory not found: $Path"
    }

    if ([string]::IsNullOrWhiteSpace($OutputPath)) {
        $OutputPath = Join-Path $Path ('BOMbshell-Workbook-' + (Get-Date -Format 'yyyyMMdd-HHmmss') + '.xlsx')
    }

    $imported = Import-BombshellWorkbookFiles -Path $Path -ExcludePath $OutputPath
    $fileRows = @(ConvertTo-BombshellWorkbookArray $imported.Files)
    $summaryRows = @(ConvertTo-BombshellWorkbookArray $imported.Summary)
    $assetRows = @(ConvertTo-BombshellWorkbookArray $imported.Assets)
    $findingRows = @(ConvertTo-BombshellWorkbookArray $imported.Findings)
    $htmlRows = @(ConvertTo-BombshellWorkbookArray $imported.Html)
    if ($fileRows.Count -eq 0) {
        throw "No files were found under $Path."
    }
    $parent = Split-Path -Parent $OutputPath
    if ($parent -and -not (Test-Path -LiteralPath $parent)) {
        New-Item -ItemType Directory -Path $parent -Force | Out-Null
    }

    $sheets = @(
        [ordered]@{
            Name        = 'Files by extension'
            Headers     = @('Server', 'Extension', 'FileName', 'Folder', 'SizeKB', 'Modified')
            Rows        = @($fileRows | Sort-Object Extension, Server, FileName)
            HeaderStyle = 1
            TabColor    = 'FF1F4E79'
        },
        [ordered]@{
            Name        = 'JSON summary'
            Headers     = @('Server', 'Extension', 'Collected', 'Assets', 'Findings', 'FileName')
            Rows        = @($summaryRows | Sort-Object Server, FileName)
            HeaderStyle = 1
            TabColor    = 'FF0E6655'
        },
        [ordered]@{
            Name        = 'JSON CBOM assets'
            Headers     = @('Server', 'Extension', 'Kind', 'Name', 'NotAfter', 'Id')
            Rows        = @($assetRows | Sort-Object Server, Kind, Name)
            HeaderStyle = 1
            TabColor    = 'FF1F6F8B'
        },
        [ordered]@{
            Name        = 'CSV findings'
            Headers     = @('Server', 'Extension', 'Id', 'Severity', 'Category', 'Title', 'Detail', 'Asset')
            Rows        = @($findingRows | Sort-Object Server, Severity, Title)
            HeaderStyle = 1
            TabColor    = 'FFC0392B'
        },
        [ordered]@{
            Name        = 'HTML reports'
            Headers     = @('Server', 'Extension', 'Collected', 'Findings', 'FileName')
            Rows        = @($htmlRows | Sort-Object Server, FileName)
            HeaderStyle = 1
            TabColor    = 'FF6C3483'
        }
    )

    Write-BombshellWorkbook -Path $OutputPath -Sheets $sheets
    Write-Host "Wrote $OutputPath"
    Write-Host "  Files $($fileRows.Count)   Findings $($findingRows.Count)   Assets $($assetRows.Count)"

    $result = [pscustomobject]@{
        Path         = $OutputPath
        FileCount    = $fileRows.Count
        FindingCount = $findingRows.Count
        AssetCount   = $assetRows.Count
    }
    if ($PassThru) { return $result }
}
