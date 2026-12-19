# BOMbshell

**A free CBOM inventory module for Windows server teams.**

I built BOMbshell with the most intelligent AI available to me (Gemini Neon/Grok 4.7/GPT-6.2 SOL/Claude Fable 5.2). Hi, I'm Brandon. I make powerful IT tools accessible to every team, not just the ones with enterprise budgets. The point is the same one that changed consumer finance: a capable team should be able to take a serious idea, put it to work, and see the result without a specialist standing between them and their own systems. Server teams should be able to create that kind of working concept for themselves.

I believe in free tools when the job is visibility. I've also worked for IT security firms in the US and know the IT Security Engineers use mostly freeware and scripts when performing security tasks. An operations team should be able to look into its own environment, or its own domain, at any time and see the cryptography that is actually in use. Waiting on a license, a portal, or a scheduled engagement is the wrong default for a question as basic as what a server is trusting. BOMbshell runs locally. It does not upload the inventory, and it does not ask you to create an account.

## What a CBOM is

A CBOM is a **Cryptographic Bill of Materials**, also called a **Cryptography Bill of Materials**. It is a structured inventory of the cryptographic assets on a system:

- **Algorithms** such as RSA, ECDSA, AES, and SHA-256, including key size and whether the algorithm is still considered sound
- **Certificates**, including subject, issuer, validity dates, signature algorithm, and public key
- **Protocols** such as TLS, SSH, SMB, and RDP, including the versions and cipher suites a host is willing to use
- **Related key material**, such as public keys and the presence of private keys, without copying the private key itself

That inventory is the starting point for **post-quantum cryptography** work. Many certificates and protocols still depend on RSA, elliptic-curve, or Diffie-Hellman keys. Those algorithms protect systems today, and they are also the algorithms a future quantum computer is expected to weaken. A CBOM tells a team which assets would need to move to post-quantum algorithms, which certificates are about to expire, and which legacy protocols are still enabled.

BOMbshell collects that CBOM inventory on the local server and writes it as an operations BOM, an OBOM: a point-in-time picture of what is running now.

## See it run

These captures are from Windows Server 2022 Datacenter with IIS installed. The inventory ran in elevated Windows PowerShell 5.1 and wrote `C:\Temp\WINDOWS-RFG7K17-20261219-022337-OBOM`.

![Finished BOMbshell inventory in Windows PowerShell](docs/media/screenshot-powershell-inventory.jpg)

![OBOM folder with the CBOM, report, findings, and summary](docs/media/screenshot-obom-folder.jpg)

![HTML report showing the IIS finding for the Default Web Site](docs/media/screenshot-html-report.jpg)

The same module is written for Windows Server 2016, Windows Server 2019, and Windows Server 2025. Those three releases were not available for a live run here. The collectors use Windows PowerShell 5.1 and read IIS from `applicationHost.config`, which is the same configuration file on all four releases. An elevated prompt is required to read that file.

## What it collects

| CBOM asset | Windows sources |
| --- | --- |
| Certificates | `LocalMachine` stores, optional `CurrentUser` and service stores, certificate files on disk |
| Public keys | Subject public key, size, curve, and the public certificate |
| Private keys | Presence, provider, exportable flag, and protection mechanism. Key material stays on the server. |
| Algorithms | Signature, public-key, hash, cipher, and key-agreement algorithms observed in certificates, cipher suites, BitLocker, SMB, and SSH |
| Protocols | TLS, cipher suites, SMB, RDP, SSH, IIS HTTPS and FTPS, and IKE when present |
| IIS | IIS version, site bindings, host headers, HTTPS certificate thumbprints and stores, SNI and central certificate store flags, SSL requirements, and FTP SSL policy |
| Related configuration | FIPS policy, .NET TLS switches, Kerberos encryption types, HTTP.sys bindings, WinRM listeners, TPM, BitLocker method and protector types, cryptographic providers |
| Findings | Expired and soon-to-expire certificates, SHA-1 and MD5, RSA under 2048 bits, exportable private keys, legacy protocols, weak cipher suites, SMB1, IIS sites without HTTPS, HTTPS bindings with no certificate, and private key files |

Each run writes a folder under `C:\ProgramData\BOMbshell` named `ServerName-yyyyMMdd-HHmmss-OBOM`. Pass `-OutputRoot C:\Temp` to write the same folder under `C:\Temp`:

- `ServerName-yyyyMMdd-HHmmss-OBOM.cbom.json` — the CBOM inventory
- `ServerName-yyyyMMdd-HHmmss-OBOM.html` — a readable report
- `ServerName-yyyyMMdd-HHmmss-OBOM-findings.csv`
- `ServerName-yyyyMMdd-HHmmss-OBOM-summary.json`

## Supported servers

BOMbshell is written for these Microsoft server releases, including Server Core:

- Windows Server 2016
- Windows Server 2019
- Windows Server 2022
- Windows Server 2025

The collectors use Windows PowerShell 5.1, which ships with those releases, and they also run on PowerShell 7. A 32-bit PowerShell session on a 64-bit server still reads the 64-bit IIS configuration.

## Microsoft IIS

On an IIS server the inventory is scoped to the web role as well as the rest of the host. BOMbshell reads `applicationHost.config` and records:

- IIS version and the W3SVC service state
- Every site binding, including HTTP, HTTPS, FTP, host header, and port
- The certificate thumbprint and store on each HTTPS or FTPS binding
- SNI, central certificate store, HTTP/2, OCSP stapling, QUIC, TLS 1.3, and legacy TLS binding flags
- Whether the site requires SSL and 128-bit SSL
- Central certificate store path, and the names of PKCS#12 files in that store, without opening them
- FTP control-channel and data-channel SSL policy

IIS terminates TLS through Schannel and HTTP.sys, so the same run also inventories those protocol settings and the certificate the binding points at. `applicationHost.config` is usually readable only from an elevated prompt. The module does not copy that file, and it does not open site certificates or central-store passwords.

TLS 1.3 is inventoried on Windows Server 2022 and Windows Server 2025. On Windows Server 2016 and Windows Server 2019 the module records that Schannel does not provide TLS 1.3, unless the protocol key is present.

## Requirements

- Windows Server 2016, Windows Server 2019, Windows Server 2022, or Windows Server 2025
- Microsoft IIS when the server is a web server. Servers without IIS are still inventoried, and the run records that IIS is not installed.
- Windows PowerShell 5.1 or PowerShell 7
- An elevated session for machine certificate stores, BitLocker, HTTP.sys bindings, and `applicationHost.config`
- `C:\ProgramData\BOMbshell` is created if it does not exist. Use `-OutputRoot C:\Temp` to keep the earlier lab folder.

On a non-Windows host the module still runs. It inventories certificate files, SSH public host keys, and OpenSSL, and it skips the Windows collectors.

## Quick start

From an elevated PowerShell prompt:

```powershell
cd C:\Tools\BOMbshell
Import-Module .\BOMbshell\BOMbshell.psd1 -Force
Invoke-BombshellInventory
```

Or run the wrapper:

```powershell
.\Invoke-BOMbshell.ps1
```

A wider scan:

```powershell
Invoke-BombshellInventory -IncludeCurrentUser -IncludeServiceStores -PassThru
Get-BombshellInventory -Findings
```

Point it at extra certificate folders:

```powershell
Invoke-BombshellInventory -CertificatePath 'D:\certs','C:\inetpub'
```

Open the HTML report from the folder printed at the end of the run.

## Local IIS Hi site

Use this lab on Windows 11 Pro, including 26H2, or on Windows Server when you want a local IIS site for the inventory. Run Windows PowerShell as Administrator from the extracted repository folder.

The function in [`Testing/Install-BombshellIisLab.ps1`](Testing/Install-BombshellIisLab.ps1) installs the IIS features and services, creates the site **BOMbshell Hi**, writes a page that says `hi`, and adds a certificate to the local computer store `LocalMachine\My`. It also trusts that certificate in `LocalMachine\Root` and maps `hi.local` to `127.0.0.1`.

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\Testing\Install-BombshellIisLab.ps1
```

Or load the function and call it:

```powershell
. .\Testing\Install-BombshellIisLab.ps1
Install-BombshellIisLab
```

On Windows 11 the function enables the IIS optional features. On Windows Server it installs the `Web-Server` role. When it finishes, open `https://hi.local`. The page says **hi**.

Then run the inventory and send the report to `C:\Temp\Bombshell`:

```powershell
Import-Module .\BOMbshell\BOMbshell.psd1 -Force
Invoke-BombshellInventory -OutputRoot "C:\Temp\Bombshell"
```

The module creates `C:\Temp\Bombshell` if it does not exist and writes a new `ServerName-yyyyMMdd-HHmmss-OBOM` folder there. The Hi site is new to the inventory, so the report adds IIS assets and new findings for that site. One finding from that lab is the HTTPS binding on `hi.local`:

![IIS HTTPS binding has no certificate for the BOMbshell Hi site](docs/media/iis-hi-https-finding.png)

That row is a High IIS finding. It says the `BOMbshell Hi` binding `*:443:hi.local` has no certificate hash and is not using the central certificate store. Open the HTML report in the new OBOM folder to see the Hi site findings with the rest of the inventory.

Remove the lab from an elevated prompt with [`Testing/Uninstall-BombshellIisLab.ps1`](Testing/Uninstall-BombshellIisLab.ps1). It deletes the Hi site, the lab certificate, the `hi.local` hosts entry, and the IIS features the lab enabled.

```powershell
.\Testing\Uninstall-BombshellIisLab.ps1
```

## Install for the current user

```powershell
$dest = Join-Path ([Environment]::GetFolderPath('MyDocuments')) 'WindowsPowerShell\Modules\BOMbshell\1.3.0'
New-Item -ItemType Directory -Force -Path $dest | Out-Null
Copy-Item -Recurse -Force .\BOMbshell\* $dest
Import-Module BOMbshell
Invoke-BombshellInventory
```

## Commands

| Command | Purpose |
| --- | --- |
| `Invoke-BombshellInventory` | Collect the local CBOM and write the OBOM folder |
| `Invoke-OBOM` | Alias for `Invoke-BombshellInventory` |
| `Get-BombshellInventory` | Read the newest summary, or the findings with `-Findings` |
| `Import-BombshellFleet` | Read copied CBOM, HTML, CSV, and summary files from many servers |
| `New-BombshellDashboard` | Build the full-server HTML dashboard |
| `Compare-BombshellReport` | Compare the findings in two HTML reports |
| `Compare-BombshellInventory` | Compare assets and findings in two CBOM inventories |
| `Export-BombshellWorkbook` | Import a local directory of inventory files into an Excel workbook |

## Full server dashboard

After each server writes its OBOM folder, copy the four files into these collection folders. Keep the original file names. BOMbshell matches a server by the shared base name `ServerName-yyyyMMdd-HHmmss-OBOM`.

```
C:\Temp\CBOM JSON\ServerName-yyyyMMdd-HHmmss-OBOM.cbom.json
C:\Temp\HTML\ServerName-yyyyMMdd-HHmmss-OBOM.html
C:\Temp\CSV\ServerName-yyyyMMdd-HHmmss-OBOM-findings.csv
C:\Temp\Summary JSON\ServerName-yyyyMMdd-HHmmss-OBOM-summary.json
```

From an elevated PowerShell prompt:

```powershell
Import-Module .\BOMbshell\BOMbshell.psd1 -Force
Import-BombshellFleet
New-BombshellDashboard
```

`Import-BombshellFleet` reads every matching file in those four folders and returns one record per inventory. `New-BombshellDashboard` collects that data and writes a new HTML file under `C:\Temp` named `BOMbshell-Servers-yyyyMMdd-HHmmss.html`. The page shows the date and time it was generated.

The dashboard is a single HTML file. Open it in a browser. The cards count servers, assets, findings, and high or critical findings. Use the search box and the server, severity, and category filters to narrow the tables. Each table keeps its header in place and scrolls when the result set is longer than the window.

These pictures are from a local lab collection. One BOMbshell inventory was copied into the four folders under four server names, then `New-BombshellDashboard` built the page. The generated time on the page is the local date and time of the machine that wrote the file.

![Full server dashboard with summary cards and filters](docs/media/screenshot-servers-dashboard.jpg)

![Findings table on the full server dashboard](docs/media/screenshot-servers-findings.jpg)

![Asset table on the full server dashboard](docs/media/screenshot-servers-assets.jpg)

![Dashboard filtered to one server and high findings](docs/media/screenshot-servers-filtered.jpg)

To write the dashboard somewhere else:

```powershell
New-BombshellDashboard -OutputRoot C:\Temp\Bombshell -PassThru
```

## Compare two HTML reports

`Compare-BombshellReport` reads two BOMbshell HTML reports and lists findings that were added or removed. It writes `BOMbshell-Compare-yyyyMMdd-HHmmss.html` beside the second report and prints the same differences in the PowerShell window.

```powershell
Compare-BombshellReport `
  -ReferencePath C:\Temp\HTML\SERVER01-20261219-010000-OBOM.html `
  -DifferencePath C:\Temp\HTML\SERVER01-20261219-020000-OBOM.html
```

![Comparison of two BOMbshell HTML reports](docs/media/screenshot-report-compare.jpg)

Use the earlier report as the baseline. A finding is the same when the severity, category, title, and asset match. The comparison does not change either source report.

## Excel workbook

`Export-BombshellWorkbook` reads one local directory, including its subfolders, and writes an Excel workbook. Excel does not need to be installed. Put the copied CBOM JSON, summary JSON, findings CSV, and HTML reports in that directory, then run:

```powershell
Export-BombshellWorkbook -Path C:\Temp\BOMbshell-Collection
```

The workbook is named `BOMbshell-Workbook-yyyyMMdd-HHmmss.xlsx` and is written in the same directory. To choose the file name:

```powershell
Export-BombshellWorkbook -Path C:\Temp\BOMbshell-Collection -OutputPath C:\Temp\BOMbshell-Servers.xlsx -PassThru
```

The first sheet, **Files by extension**, lists every file and sorts it by extension. The other sheets hold the imported data:

- **JSON summary** from `*-summary.json`
- **JSON CBOM assets** from `*.cbom.json`
- **CSV findings** from `*-findings.csv`
- **HTML reports** from `*-OBOM.html`

The first column on every sheet is **Server**. BOMbshell takes that name from the file name `ServerName-yyyyMMdd-HHmmss-OBOM`. If a file does not use that name, the workbook uses the host recorded inside the file. Header rows are color coded, data rows alternate, and finding severities use their own colors. Each sheet has a filter and a frozen header so a long server list stays readable. A workbook written back into the same directory is left out of the next import.

## Enterprise run

The default Windows output folder is `C:\ProgramData\BOMbshell`. The folder is created for Administrators and SYSTEM when the session can set that permission.

```powershell
Invoke-BombshellInventory -MinimumSeverity High -PassThru
Invoke-BombshellInventory -SkipFileScan -Quiet
Invoke-BombshellInventory -Redact -OutputRoot C:\Temp\Bombshell-Share
Invoke-BombshellInventory -ExpiryWarningDays 14 -ExpiryNoticeDays 45
```

`-MinimumSeverity High` sets exit code 1 when a High or Critical finding is present. Exit code 2 means a collector failed. Exit code 0 means the run finished without those conditions. `Invoke-BOMbshell.ps1` returns the same exit code to a scheduled task or a PDQ package.

`-Redact` replaces the host name and certificate subject and issuer before the files are written. Use it before a report leaves the server team.

Remote servers need this module installed and PowerShell remoting enabled:

```powershell
Invoke-BombshellInventory -ComputerName SRV01,SRV02 -OutputRoot C:\ProgramData\BOMbshell -PassThru
```

The remote run writes on the target, then BOMbshell copies the OBOM folder back to `-OutputRoot`. Pass `-Credential` when the current account cannot open the remote session. This release inventories remote servers one at a time.

Compare two CBOM folders when the finding text is not enough:

```powershell
Compare-BombshellInventory -ReferencePath C:\ProgramData\BOMbshell\SERVER01-20261219-010000-OBOM -DifferencePath C:\ProgramData\BOMbshell\SERVER01-20261219-020000-OBOM
```

The summary file includes `quantumReadiness`: classical public-key algorithms, post-quantum algorithms, and certificates that use classical public keys. Certificate findings use a stable id. The published document schema is [`docs/schema/cbom-1.1.schema.json`](docs/schema/cbom-1.1.schema.json). Collector sources and permissions are listed in [`docs/collectors.md`](docs/collectors.md).

A scheduled task can run the wrapper every night:

```powershell
$action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument '-NoProfile -File C:\Tools\BOMbshell\Invoke-BOMbshell.ps1 -MinimumSeverity High -Quiet'
$trigger = New-ScheduledTaskTrigger -Daily -At 2am
Register-ScheduledTask -TaskName 'BOMbshell inventory' -Action $action -Trigger $trigger -RunLevel Highest
```

For PDQ Deploy, copy the module to the target and run `Invoke-BOMbshell.ps1 -OutputRoot C:\ProgramData\BOMbshell -Quiet`. Collect the OBOM folders afterward and build the dashboard.

Build a versioned zip with `.\scripts\New-BombshellRelease.ps1`. Sign the module only with your own code-signing certificate. The steps are in [`docs/signing.md`](docs/signing.md).

## Output layout

```
C:\ProgramData\BOMbshell\APPSRV01-20261219-044700-OBOM\
  APPSRV01-20261219-044700-OBOM.cbom.json
  APPSRV01-20261219-044700-OBOM.html
  APPSRV01-20261219-044700-OBOM-findings.csv
  APPSRV01-20261219-044700-OBOM-summary.json
```

A redacted sample inventory is in [`samples/`](samples/).

## Safety

- The module does not change certificate stores, TLS policy, BitLocker, or services.
- PKCS#12 files are recorded by path. They are not opened.
- Private key files are recorded by path and whether the key file is encrypted. The key text is not copied into the BOM.
- Credential Manager is counted. Targets, user names, and secrets are not exported.
- Review the OBOM before sharing it. Certificate subjects, host names, and public keys are inventory data.

This project is an independent inventory tool. The collectors, the CBOM document, and this documentation are original to this repository. They do not include third-party guides, specifications, logos, or commercial product materials.

## Lab certificates

```powershell
.\scripts\New-BombshellLab.ps1
Invoke-BombshellInventory -CertificatePath C:\Temp\BOMbshell-Lab
```

The lab script adds short-lived self-signed certificates so a fresh server has identity certificates to inventory. An elevated session writes them to `LocalMachine\My`. Without elevation, the script writes them to `CurrentUser\My`, and the inventory should be run with `-IncludeCurrentUser`. Remove the lab certificates when the demo is finished. On an IIS server, bind HTTPS yourself if you want the lab certificate to appear on a site. The inventory does not change IIS bindings.

## Tests

```powershell
pwsh -File .\tests\Invoke-Bombshell.Tests.ps1
pwsh -File .\tests\Invoke-BombshellFleet.Tests.ps1
pwsh -File .\tests\Export-BombshellWorkbook.Tests.ps1
```

The first test builds disposable certificates, runs an inventory, and checks the CBOM document, findings, and the absence of private key material. The fleet test copies inventory files into the four collection folders, builds the dashboard, and compares two HTML reports. The workbook test imports that collection into an Excel workbook and checks the sheets, the Server column, and the severity colors.

## Author

Brandon Stevens ([btstevens1984az](https://github.com/btstevens1984az))

## License

MIT © 2026 Brandon Stevens (Your IT Robinhood Hero)
