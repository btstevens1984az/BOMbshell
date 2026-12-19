# Sign the BOMbshell module

Code signing is optional for a lab. A Windows server team should sign the module before a wide deployment. Signing needs a code-signing certificate that you control. This repository does not include a certificate or a private key.

1. Obtain a code-signing certificate from your organization's certificate authority, or from a public certificate authority.
2. Install the certificate, with its private key, in `Cert:\CurrentUser\My` on the signing workstation.
3. Find the thumbprint:

```powershell
Get-ChildItem Cert:\CurrentUser\My -CodeSigningCert | Format-List Subject, Thumbprint, NotAfter
```

4. Sign the module files from the repository root:

```powershell
.\scripts\Sign-Bombshell.ps1 -Thumbprint 'PASTE_THE_THUMBPRINT'
```

5. Confirm the signature:

```powershell
Get-AuthenticodeSignature .\BOMbshell\BOMbshell.psd1, .\BOMbshell\BOMbshell.psm1
```

`Set-AuthenticodeSignature` must report `Valid`. If the status is `UnknownError` or `NotSigned`, the certificate is missing, expired, or not a code-signing certificate.

To publish on the PowerShell Gallery, create a Gallery account, store the API key outside the repository, and run:

```powershell
Publish-Module -Path .\BOMbshell -NuGetApiKey $env:PSGALLERY_API_KEY
```

Do not commit the API key.
