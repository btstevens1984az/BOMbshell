#requires -Version 5.1

function ConvertTo-BombshellXmlText {
    param([AllowNull()][string]$Text)
    if ($null -eq $Text) { return '' }
    if ($Text.Length -gt 32000) { $Text = $Text.Substring(0, 32000) }
    return [System.Security.SecurityElement]::Escape($Text)
}

function Get-BombshellExcelColumnName {
    param([int]$Index)
    $name = ''
    $n = $Index
    while ($n -gt 0) {
        $n--
        $name = [char](65 + ($n % 26)) + $name
        $n = [math]::Floor($n / 26)
    }
    return $name
}

function ConvertTo-BombshellWorkbookArray {
    param($Value)
    if ($null -eq $Value) { return @() }
    if ($Value -is [System.Array]) { return $Value }
    $toArray = $Value.PSObject.Methods['ToArray']
    if ($toArray) { return @($Value.ToArray()) }
    return @($Value)
}

function Get-BombshellWorkbookServerName {
    param(
        [string]$FileName,
        $Document
    )
    if ($FileName -match '^(.*)-\d{8}-\d{6}-OBOM') {
        $fromName = $Matches[1]
        if ($fromName) { return $fromName }
    }
    if ($Document) {
        $hostName = [string](Get-BombshellObjectValue -Object $Document -Name 'host')
        if ($hostName -and $hostName -notmatch '^\{') { return $hostName }
        $hostObject = Get-BombshellObjectValue -Object $Document -Name 'host'
        $nested = [string](Get-BombshellObjectValue -Object $hostObject -Name 'name')
        if ($nested) { return $nested }
    }
    return ''
}

function New-BombshellWorkbookSheetXml {
    param($Sheet)

    $rows = New-Object System.Collections.Generic.List[string]
    $headerCells = New-Object System.Collections.Generic.List[string]
    $column = 1
    foreach ($header in @(ConvertTo-BombshellWorkbookArray $Sheet.Headers)) {
        $ref = (Get-BombshellExcelColumnName -Index $column) + '1'
        $headerCells.Add('<c r="' + $ref + '" t="inlineStr" s="' + $Sheet.HeaderStyle + '"><is><t>' + (ConvertTo-BombshellXmlText $header) + '</t></is></c>') | Out-Null
        $column++
    }
    $rows.Add('<row r="1">' + ($headerCells -join '') + '</row>') | Out-Null

    $rowNumber = 2
    foreach ($row in @(ConvertTo-BombshellWorkbookArray $Sheet.Rows)) {
        $cells = New-Object System.Collections.Generic.List[string]
        $column = 1
        foreach ($header in @(ConvertTo-BombshellWorkbookArray $Sheet.Headers)) {
            $value = ''
            $style = 2
            if (($rowNumber % 2) -eq 0) { $style = 3 }
            if ($row -is [System.Collections.IDictionary] -and $row.Contains($header)) { $value = [string]$row[$header] }
            elseif ($row.PSObject.Properties[$header]) { $value = [string]$row.$header }
            if ($header -eq 'Severity') {
                switch ($value) {
                    'Critical' { $style = 4 }
                    'High' { $style = 5 }
                    'Medium' { $style = 6 }
                    'Low' { $style = 7 }
                    'Info' { $style = 8 }
                }
            }
            $ref = (Get-BombshellExcelColumnName -Index $column) + [string]$rowNumber
            $cells.Add('<c r="' + $ref + '" t="inlineStr" s="' + $style + '"><is><t>' + (ConvertTo-BombshellXmlText $value) + '</t></is></c>') | Out-Null
            $column++
        }
        $rows.Add('<row r="' + $rowNumber + '">' + ($cells -join '') + '</row>') | Out-Null
        $rowNumber++
    }

    $lastColumn = Get-BombshellExcelColumnName -Index (@(ConvertTo-BombshellWorkbookArray $Sheet.Headers).Count)
    $lastRow = [Math]::Max(1, $rowNumber - 1)
    $dimension = 'A1:' + $lastColumn + [string]$lastRow
    return @"
<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <sheetPr><tabColor rgb="$($Sheet.TabColor)"/></sheetPr>
  <dimension ref="$dimension"/>
  <sheetViews><sheetView workbookViewId="0"><pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/></sheetView></sheetViews>
  <sheetData>
    $($rows -join "`n    ")
  </sheetData>
  <autoFilter ref="$dimension"/>
</worksheet>
"@
}

function New-BombshellWorkbookStylesXml {
    return @'
<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <fonts count="3">
    <font><sz val="11"/><name val="Calibri"/></font>
    <font><b/><sz val="11"/><color rgb="FFFFFFFF"/><name val="Calibri"/></font>
    <font><b/><sz val="11"/><name val="Calibri"/></font>
  </fonts>
  <fills count="10">
    <fill><patternFill patternType="none"/></fill>
    <fill><patternFill patternType="gray125"/></fill>
    <fill><patternFill patternType="solid"><fgColor rgb="FF1F4E79"/><bgColor rgb="FF1F4E79"/></patternFill></fill>
    <fill><patternFill patternType="solid"><fgColor rgb="FFF3F6FA"/><bgColor rgb="FFF3F6FA"/></patternFill></fill>
    <fill><patternFill patternType="solid"><fgColor rgb="FF7B1E2B"/><bgColor rgb="FF7B1E2B"/></patternFill></fill>
    <fill><patternFill patternType="solid"><fgColor rgb="FFC0392B"/><bgColor rgb="FFC0392B"/></patternFill></fill>
    <fill><patternFill patternType="solid"><fgColor rgb="FFD68910"/><bgColor rgb="FFD68910"/></patternFill></fill>
    <fill><patternFill patternType="solid"><fgColor rgb="FF1F6F8B"/><bgColor rgb="FF1F6F8B"/></patternFill></fill>
    <fill><patternFill patternType="solid"><fgColor rgb="FF5D6D7E"/><bgColor rgb="FF5D6D7E"/></patternFill></fill>
    <fill><patternFill patternType="solid"><fgColor rgb="FF0E6655"/><bgColor rgb="FF0E6655"/></patternFill></fill>
  </fills>
  <borders count="1"><border><left/><right/><top/><bottom/><diagonal/></border></borders>
  <cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>
  <cellXfs count="9">
    <xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/>
    <xf numFmtId="0" fontId="1" fillId="2" borderId="0" xfId="0" applyFont="1" applyFill="1"/>
    <xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/>
    <xf numFmtId="0" fontId="0" fillId="3" borderId="0" xfId="0" applyFill="1"/>
    <xf numFmtId="0" fontId="1" fillId="4" borderId="0" xfId="0" applyFont="1" applyFill="1"/>
    <xf numFmtId="0" fontId="1" fillId="5" borderId="0" xfId="0" applyFont="1" applyFill="1"/>
    <xf numFmtId="0" fontId="2" fillId="6" borderId="0" xfId="0" applyFont="1" applyFill="1"/>
    <xf numFmtId="0" fontId="1" fillId="7" borderId="0" xfId="0" applyFont="1" applyFill="1"/>
    <xf numFmtId="0" fontId="1" fillId="8" borderId="0" xfId="0" applyFont="1" applyFill="1"/>
  </cellXfs>
</styleSheet>
'@
}

function Add-BombshellZipEntry {
    param(
        $Archive,
        [string]$Name,
        [string]$Content
    )
    $entry = $Archive.CreateEntry($Name)
    $stream = $entry.Open()
    $writer = New-Object System.IO.StreamWriter($stream, (New-Object System.Text.UTF8Encoding $false))
    try { $writer.Write($Content) }
    finally { $writer.Dispose() }
}

function Write-BombshellWorkbook {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)]$Sheets
    )

    Add-Type -AssemblyName System.IO.Compression
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    if (Test-Path -LiteralPath $Path) { Remove-Item -LiteralPath $Path -Force }

    $sheetList = @($Sheets)
    $workbookSheets = New-Object System.Collections.Generic.List[string]
    $workbookRels = New-Object System.Collections.Generic.List[string]
    $contentTypes = New-Object System.Collections.Generic.List[string]
    $contentTypes.Add('<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>') | Out-Null
    $contentTypes.Add('<Default Extension="xml" ContentType="application/xml"/>') | Out-Null
    $contentTypes.Add('<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>') | Out-Null
    $contentTypes.Add('<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>') | Out-Null

    $index = 1
    foreach ($sheet in $sheetList) {
        $workbookSheets.Add('<sheet name="' + (ConvertTo-BombshellXmlText $sheet.Name) + '" sheetId="' + $index + '" r:id="rId' + $index + '"/>') | Out-Null
        $workbookRels.Add('<Relationship Id="rId' + $index + '" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet' + $index + '.xml"/>') | Out-Null
        $contentTypes.Add('<Override PartName="/xl/worksheets/sheet' + $index + '.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>') | Out-Null
        $index++
    }
    $workbookRels.Add('<Relationship Id="rId' + $index + '" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>') | Out-Null

    $archive = [System.IO.Compression.ZipFile]::Open($Path, 'Create')
    try {
        Add-BombshellZipEntry -Archive $archive -Name '[Content_Types].xml' -Content ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">' + ($contentTypes -join '') + '</Types>')
        Add-BombshellZipEntry -Archive $archive -Name '_rels/.rels' -Content '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>'
        Add-BombshellZipEntry -Archive $archive -Name 'xl/workbook.xml' -Content ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets>' + ($workbookSheets -join '') + '</sheets></workbook>')
        Add-BombshellZipEntry -Archive $archive -Name 'xl/_rels/workbook.xml.rels' -Content ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">' + ($workbookRels -join '') + '</Relationships>')
        Add-BombshellZipEntry -Archive $archive -Name 'xl/styles.xml' -Content (New-BombshellWorkbookStylesXml)
        $index = 1
        foreach ($sheet in $sheetList) {
            Add-BombshellZipEntry -Archive $archive -Name ('xl/worksheets/sheet' + $index + '.xml') -Content (New-BombshellWorkbookSheetXml -Sheet $sheet)
            $index++
        }
    }
    finally {
        $archive.Dispose()
    }
}

function Import-BombshellWorkbookFiles {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [string]$ExcludePath
    )

    $files = @(Get-ChildItem -LiteralPath $Path -Recurse -File -ErrorAction Stop | Sort-Object Extension, Name)
    if ($ExcludePath) {
        $excludeFull = [System.IO.Path]::GetFullPath($ExcludePath)
        $files = @($files | Where-Object { [System.IO.Path]::GetFullPath($_.FullName) -ne $excludeFull })
    }
    $fileRows = New-Object System.Collections.Generic.List[object]
    $summaryRows = New-Object System.Collections.Generic.List[object]
    $assetRows = New-Object System.Collections.Generic.List[object]
    $findingRows = New-Object System.Collections.Generic.List[object]
    $htmlRows = New-Object System.Collections.Generic.List[object]

    foreach ($file in $files) {
        $extension = $file.Extension.ToLowerInvariant()
        if ($file.Name -like '*.cbom.json') { $extension = '.cbom.json' }
        elseif ($file.Name -like '*-summary.json') { $extension = '.summary.json' }

        $document = $null
        $server = Get-BombshellWorkbookServerName -FileName $file.Name
        if ($file.Name -like '*.json') {
            try {
                $document = Read-BombshellJsonFile -Path $file.FullName
                $server = Get-BombshellWorkbookServerName -FileName $file.Name -Document $document
            }
            catch {
                Write-Warning "Could not read $($file.FullName): $($_.Exception.Message)"
            }
        }

        $fileRows.Add([ordered]@{
                Server    = $server
                Extension = $extension
                FileName  = $file.Name
                Folder    = $file.DirectoryName
                SizeKB    = [math]::Round($file.Length / 1KB, 1)
                Modified  = $file.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss')
            }) | Out-Null

        if ($file.Name -like '*-summary.json' -and $document) {
            $summaryRows.Add([ordered]@{
                    Server     = $server
                    Extension  = '.json'
                    Collected  = [string](Get-BombshellObjectValue -Object $document -Name 'collectedAtUtc')
                    Assets     = [string](Get-BombshellObjectValue -Object $document -Name 'componentCount')
                    Findings   = [string](Get-BombshellObjectValue -Object $document -Name 'findingCount')
                    FileName   = $file.Name
                }) | Out-Null
        }
        elseif ($file.Name -like '*.cbom.json' -and $document) {
            foreach ($asset in @(Get-BombshellObjectValue -Object $document -Name 'assets')) {
                $certificate = Get-BombshellObjectValue -Object $asset -Name 'certificate'
                $notAfter = ''
                if ($certificate) { $notAfter = [string](Get-BombshellObjectValue -Object $certificate -Name 'validTo') }
                $assetRows.Add([ordered]@{
                        Server    = $server
                        Extension = '.json'
                        Kind      = [string](Get-BombshellObjectValue -Object $asset -Name 'kind')
                        Name      = [string](Get-BombshellObjectValue -Object $asset -Name 'name')
                        NotAfter  = $notAfter
                        Id        = [string](Get-BombshellObjectValue -Object $asset -Name 'id')
                    }) | Out-Null
            }
        }
        elseif ($file.Name -like '*-findings.csv') {
            foreach ($finding in @(Import-Csv -LiteralPath $file.FullName)) {
                $findingRows.Add([ordered]@{
                        Server    = $server
                        Extension = '.csv'
                        Id        = [string]$finding.Id
                        Severity  = [string]$finding.Severity
                        Category  = [string]$finding.Category
                        Title     = [string]$finding.Title
                        Detail    = [string]$finding.Detail
                        Asset     = [string]$finding.Asset
                    }) | Out-Null
            }
        }
        elseif ($file.Extension -eq '.html' -and $file.Name -like '*-OBOM.html') {
            try {
                $report = Get-BombshellHtmlReportData -Path $file.FullName
                if (-not $server) {
                    $reportHost = [string](Get-BombshellObjectValue -Object $report -Name 'host')
                    if ($reportHost) { $server = $reportHost }
                }
                $htmlRows.Add([ordered]@{
                        Server    = $server
                        Extension = '.html'
                        Collected = [string](Get-BombshellObjectValue -Object $report -Name 'collectedAt')
                        Findings  = @((Get-BombshellObjectValue -Object $report -Name 'findings')).Count
                        FileName  = $file.Name
                    }) | Out-Null
            }
            catch {
                Write-Warning "Could not read $($file.FullName): $($_.Exception.Message)"
            }
        }
    }

    return [ordered]@{
        Files    = $fileRows
        Summary  = $summaryRows
        Assets   = $assetRows
        Findings = $findingRows
        Html     = $htmlRows
    }
}
