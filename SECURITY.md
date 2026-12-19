# Security

BOMbshell is a read-only inventory module. It does not change certificate stores, TLS policy, BitLocker, or services.

The inventory can contain host names, certificate subjects, and public keys. Store the output where only the server team can read it. Use `-Redact` before a report leaves that team.

Private keys, passwords, BitLocker recovery keys, and credential secrets are not exported.

Report a security problem through a private GitHub security advisory on the BOMbshell repository. Do not attach an unredacted inventory to a public issue.
