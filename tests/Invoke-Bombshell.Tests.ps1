#requires -Version 5.1
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Import-Module (Join-Path $root 'BOMbshell\BOMbshell.psd1') -Force

$work = Join-Path ([System.IO.Path]::GetTempPath()) ('bombshell-test-' + [guid]::NewGuid().ToString('N'))
$certs = Join-Path $work 'certs'
$out = Join-Path $work 'out'
New-Item -ItemType Directory -Path $certs, $out | Out-Null

$openssl = Get-Command openssl -ErrorAction SilentlyContinue
if (-not $openssl) { throw 'openssl is required to build test certificates.' }

& openssl req -x509 -newkey rsa:2048 -keyout (Join-Path $certs 'server.key') -out (Join-Path $certs 'server.crt') -days 10 -nodes -subj '/CN=bombshell-test.local' | Out-Null
& openssl req -x509 -newkey rsa:1024 -keyout (Join-Path $certs 'legacy.key') -out (Join-Path $certs 'legacy.crt') -days 30 -nodes -sha1 -subj '/CN=legacy.bombshell-test.local' | Out-Null

$result = Invoke-BombshellInventory -OutputRoot $out -CertificatePath $certs -PassThru
if (-not (Test-Path -LiteralPath $result.CbomPath)) { throw 'CBOM file was not written.' }
if ($result.BaseName -notmatch '^.+-\d{8}-\d{6}-OBOM$') { throw "Unexpected folder name $($result.BaseName)" }

$bom = Get-Content -LiteralPath $result.CbomPath -Raw | ConvertFrom-Json
if ($bom.format -ne 'CBOM') { throw 'format is not CBOM' }
if ($bom.version -ne '1.1') { throw 'version is not 1.1' }
if (-not $bom.assets[0].id) { throw 'Asset id was not exported.' }
if ($bom.inventoryId -notmatch '^[0-9a-fA-F-]{36}$') { throw 'inventoryId is not a UUID' }
if ($bom.kind -ne 'operations-inventory') { throw 'kind is not operations-inventory' }

$rawShape = Get-Content -LiteralPath $result.CbomPath -Raw
if ($rawShape -match 'bomFormat|specVersion|cryptoProperties|bom-ref|cryptographic-asset') {
    throw 'CBOM export still uses a third-party bill-of-materials field layout.'
}

$certsFound = @($bom.assets | Where-Object { $_.kind -eq 'certificate' })
if ($certsFound.Count -lt 2) { throw "Expected at least 2 certificates, found $($certsFound.Count)" }
if (-not $certsFound[0].certificate.subject) { throw 'Certificate subject was not exported.' }

$raw = Get-Content -LiteralPath $result.CbomPath -Raw
if ($raw -match 'PRIVATE KEY-----') { throw 'Private key material was written to the CBOM.' }

$findings = @(Import-Csv -LiteralPath $result.FindingsPath)
if (-not ($findings | Where-Object { $_.Title -match '1024' })) { throw 'Expected a finding for the 1024-bit RSA certificate.' }
if (-not ($findings | Where-Object { $_.Title -match 'SHA-1|sha1' })) { throw 'Expected a SHA-1 finding.' }
if (-not ($findings | Where-Object { $_.Title -match 'expires within 30 days' })) { throw 'Expected an expiry finding.' }
if (-not ($findings | Where-Object { $_.Id })) { throw 'Expected a stable finding id.' }

$summary = Get-BombshellInventory -Path $result.Folder
if ($summary.componentCount -lt 1) { throw 'Summary did not record components.' }
if (-not $summary.quantumReadiness) { throw 'Summary did not record quantum readiness.' }

$iisConfig = Join-Path $work 'applicationHost.config'
@'
<?xml version="1.0" encoding="UTF-8"?>
<configuration>
  <system.applicationHost>
    <sites>
      <site name="Default Web Site" id="1">
        <bindings>
          <binding protocol="http" bindingInformation="*:80:" />
          <binding protocol="https" bindingInformation="*:443:portal.bombshell.local" sslFlags="1" certificateHash="00112233445566778899AABBCCDDEEFF00112233" certificateStoreName="My" />
        </bindings>
      </site>
      <site name="Legacy Site" id="2">
        <bindings>
          <binding protocol="http" bindingInformation="*:8080:" />
        </bindings>
      </site>
    </sites>
  </system.applicationHost>
  <system.webServer>
    <security>
      <access sslFlags="Ssl, Ssl128" />
    </security>
  </system.webServer>
</configuration>
'@ | Set-Content -LiteralPath $iisConfig -Encoding UTF8

$module = Get-Module BOMbshell
$iisCount = & $module {
    param($ConfigPath)
    Initialize-BombshellState
    Read-BombshellIisConfiguration -Path $ConfigPath
} $iisConfig
if ($iisCount -lt 3) { throw "Expected IIS bindings to be inventoried, found $iisCount" }
$iisFindings = & $module { $script:Bombshell.Findings }
if (-not ($iisFindings | Where-Object { [string]$_['title'] -match 'no HTTPS binding' })) {
    throw 'Expected an IIS finding for the HTTP-only site.'
}
if (-not ($iisFindings | Where-Object { [string]$_['title'] -match 'certificate was not found' })) {
    throw 'Expected an IIS finding for the HTTPS binding certificate that is not in a readable store.'
}
$iisAssets = & $module { @($script:Bombshell.Components | ForEach-Object { [string]$_['name'] }) }
if (-not ($iisAssets | Where-Object { $_ -match 'portal\.bombshell\.local' })) {
    throw 'Expected the IIS HTTPS host header to be inventoried.'
}

Write-Host "BOMbshell tests passed. Folder: $($result.Folder)"
Remove-Item -LiteralPath $work -Recurse -Force
