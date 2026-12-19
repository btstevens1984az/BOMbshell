@{
    RootModule           = 'BOMbshell.psm1'
    ModuleVersion        = '1.2.0'
    GUID                 = '7c3e1a90-4b2f-4d18-9c55-6f0a2b8e1d44'
    Author               = 'Brandon Stevens'
    CompanyName          = 'Back to the Primitive'
    Copyright            = '(c) 2026 Brandon Stevens. MIT License.'
    Description          = 'Local CBOM inventory for Windows Server 2016, 2019, 2022, and 2025, including Microsoft IIS. Collects algorithms, certificates, protocols, IIS bindings, and related key material for post-quantum readiness.'
    PowerShellVersion    = '5.1'
    CompatiblePSEditions = @('Desktop', 'Core')
    FunctionsToExport    = @('Invoke-BombshellInventory', 'Get-BombshellInventory', 'Import-BombshellFleet', 'New-BombshellDashboard', 'Compare-BombshellReport', 'Compare-BombshellInventory')
    CmdletsToExport      = @()
    VariablesToExport    = @()
    AliasesToExport      = @('Invoke-OBOM')
    PrivateData          = @{
        PSData = @{
            Tags         = @('PDQ', 'Post Quantum Cryptography', 'CBOM', 'Cryptographic Bill of Materials', 'Cryptography Bill of Materials', 'Cryptography', 'Inventory', 'Windows', 'IIS', 'Windows Server', 'OBOM', 'Security')
            ProjectUri   = 'https://github.com/btstevens1984az/BOMbshell'
            LicenseUri   = 'https://opensource.org/licenses/MIT'
            ReleaseNotes = 'Adds fleet remoting, role collectors, inventory comparison, and a published CBOM schema.'
        }
    }
}
