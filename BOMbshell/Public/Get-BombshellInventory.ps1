function Get-BombshellInventory {
    <#
    .SYNOPSIS
        Read a BOMbshell summary or findings file from an OBOM folder.

    .PARAMETER Path
        An OBOM folder, a summary JSON file, or a findings CSV. When omitted, the newest OBOM folder under the default output root is used.

    .PARAMETER Findings
        Return findings instead of the summary object.

    .PARAMETER Cbom
        Return the CBOM document instead of the summary object.
    #>
    [CmdletBinding()]
    param(
        [string]$Path,
        [switch]$Findings,
        [switch]$Cbom
    )

    if ([string]::IsNullOrWhiteSpace($Path)) {
        $root = Get-BombshellDefaultOutputRoot
        if (-not (Test-Path -LiteralPath $root)) {
            throw "No inventory root found at $root. Run Invoke-BombshellInventory first."
        }
        $latest = Get-ChildItem -LiteralPath $root -Directory -Filter '*-OBOM' -ErrorAction SilentlyContinue |
            Sort-Object LastWriteTime -Descending |
            Select-Object -First 1
        if (-not $latest) {
            throw "No *-OBOM folder found under $root."
        }
        $Path = $latest.FullName
    }

    if (Test-Path -LiteralPath $Path -PathType Container) {
        $summary = Get-ChildItem -LiteralPath $Path -Filter '*-summary.json' | Select-Object -First 1
        $csv = Get-ChildItem -LiteralPath $Path -Filter '*-findings.csv' | Select-Object -First 1
        $cbomFile = Get-ChildItem -LiteralPath $Path -Filter '*.cbom.json' | Select-Object -First 1
        if ($Cbom) {
            if (-not $cbomFile) { throw "No CBOM JSON in $Path" }
            return (Read-BombshellJsonFile -Path $cbomFile.FullName)
        }
        if ($Findings) {
            if (-not $csv) { throw "No findings CSV in $Path" }
            return @(Import-Csv -LiteralPath $csv.FullName)
        }
        if (-not $summary) { throw "No summary JSON in $Path" }
        return (Get-Content -LiteralPath $summary.FullName -Raw | ConvertFrom-Json)
    }

    if ($Path -like '*.csv') {
        return @(Import-Csv -LiteralPath $Path)
    }
    return (Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json)
}
