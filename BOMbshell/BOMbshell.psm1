#requires -Version 5.1

$private = @(Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot 'Private') -Filter '*.ps1' | Sort-Object Name)
foreach ($file in $private) {
    . $file.FullName
}

$public = @(Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot 'Public') -Filter '*.ps1' | Sort-Object Name)
foreach ($file in $public) {
    . $file.FullName
}

Export-ModuleMember -Function @(
    'Invoke-BombshellInventory',
    'Get-BombshellInventory',
    'Import-BombshellFleet',
    'New-BombshellDashboard',
    'Compare-BombshellReport',
    'Compare-BombshellInventory',
    'Export-BombshellWorkbook'
) -Alias @('Invoke-OBOM')
