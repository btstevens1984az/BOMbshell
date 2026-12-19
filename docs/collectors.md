# BOMbshell collectors

Each collector records `collected`, `skipped`, or `failed` in the summary file. A missing role is skipped. A read error is failed and the rest of the inventory still runs.

| Collector | What it reads | Permission |
| --- | --- | --- |
| host | Operating system, hostname, architecture | Local read |
| certificate-stores | Local machine stores, optional user and service stores | Elevated session for machine stores |
| certificate-files | Certificate and key files. Key text is not exported | Read access to the folders |
| schannel | TLS protocols, ciphers, hashes, key-exchange settings | Registry read |
| policy | FIPS policy, .NET TLS switches, Kerberos encryption types | Registry read |
| endpoints | HTTP.sys bindings, SMB, WinRM, RDP protocol settings | Elevated session for HTTP.sys |
| iis | Sites, bindings, HTTPS certificates, SSL flags, FTP SSL | Elevated read of `applicationHost.config` |
| platform | TPM, BitLocker method and protectors, cryptographic providers | Elevated session for BitLocker and TPM |
| directory | Domain controller presence and LDAPS certificate thumbprint | Domain controller |
| adcs | Certificate authority configuration and cached templates | Certificate Services server |
| sql | SQL Server instances, certificate thumbprint, force encryption | Local SQL Server registry |
| rdp | Remote Desktop certificate thumbprint and security layer | Registry read |
| ipsec | IPsec cryptographic sets and enabled rules | IPsec cmdlets |
| optional-roles | WSUS, AD FS, and Network Policy Server when the service exists | Service query |
| ssh | OpenSSH host public keys and cryptographic settings | File read |
| openssl | OpenSSL version and provider algorithms when OpenSSL is installed | Command execution |

Private keys, passwords, BitLocker recovery keys, and credential secrets are not written to the inventory.
