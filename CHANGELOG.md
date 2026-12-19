# Changelog

## 1.3.0

- `Export-BombshellWorkbook` imports a local directory of inventory files into a color-coded Excel workbook organized by file extension, with Server as the first column.

## 1.2.0

- Default Windows output is `C:\ProgramData\BOMbshell`.
- `Invoke-BombshellInventory` can run against remote servers, redact host and certificate names, skip the file scan, and return exit code 1 or 2 for findings or collector failures.
- Certificate findings use configurable expiry windows and flag long-lived certificates.
- Findings carry a stable id.
- The summary includes a quantum-readiness count.
- Collectors record directory services, certificate services, SQL Server, Remote Desktop certificates, IPsec, WSUS, AD FS, and Network Policy Server when those roles are present.
- `Compare-BombshellInventory` compares two CBOM documents.
- The fleet dashboard shows asset dependencies.
- The CBOM document version is 1.1 and has a published schema.

## 1.1.0

- Added the full-server dashboard and HTML report comparison.

## 1.0.0

- First release of the local CBOM inventory.
