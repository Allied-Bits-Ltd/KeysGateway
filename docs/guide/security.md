# Security

This page describes the security model of KeysGateway: what each component can see, which threats are handled, which
risks are accepted, and how to harden a production deployment. Read [concepts.md](concepts.md) first for the terms used
here. Setting names are in the form used in `appsettings.json` under the `KeysGateway` section; see
[configuration.md](configuration.md).

This page is based on the gateway's threat model, the security review done before release 1.0, and the code.

## Protected assets

- client key material and KV secret values;
- data keys (DEKs) and the namespace root keys;
- access to the key-encryption key (KEK) and the cloud credentials that grant it;
- the gateway's TLS private keys;
- Vault tokens, KMIP header credentials and the pepper that keys their hashes;
- metadata: names and paths can reveal database topology;
- the audit trail.

## Trust boundaries

1. **Clients to gateway:** the network. KMIP uses mutual TLS; the Vault API uses HTTPS and a token.
2. **Gateway to cloud:** the AWS and Azure SDKs over TLS, with workload identity.
3. **Gateway host:** process memory, configuration files, logs, dumps.
4. **Administrators:** the configuration and the cloud IAM or RBAC settings.

## What each component can see

| Component | Sees | Does not see |
|---|---|---|
| Gateway process | plaintext key material while serving a request (clients need raw keys); the namespace root keys and derived keys in memory; with the plaintext cache on, decrypted material for up to 1.25 × `Cache:PlaintextTtl` (until the next sweep after expiry) | nothing is hidden from a compromised gateway process |
| Metadata store (SQLite) | names, KV mount and paths, attributes, states and dates in clear inside each document; the wrapped root key; keyed MACs of the material; record identifiers | key material; DEKs; the unwrapped root key. Storage keys use keyed hashes, so a listing does not confirm guessed names |
| Material store (Secrets Manager, Key Vault secrets, SQLite material) | one record per object or KV version: a cleartext header (namespace, object and record identifiers, kind, algorithm, length), the wrapped DEK and the AES-GCM ciphertext; store-side names and tags such as `kg:ns` | key material; names given at creation (they are inside the encrypted descriptor) |
| KEK (AWS KMS key or Azure Key Vault key) | wrap and unwrap requests for 32-byte DEKs and root keys, with their context | the material records |
| Configuration | token hashes, credential hashes, client rules, `RootKeyCheck` values, paths to certificates and keys | tokens, passwords and the pepper (the pepper comes from a file or an environment variable) |

Reading plaintext needs read access to the material store **and** unwrap rights on the KEK. Every KMS `Decrypt` and Key
Vault `UnwrapKey` call is visible in the cloud provider's own audit log (CloudTrail, Azure Monitor).

For Azure keys with RSA-OAEP-256, the SDK wraps locally with the public key; unwrap always runs in the vault.

## Threat model summary

| Threat | Mitigation | Status |
|---|---|---|
| Malformed or malicious TTLV (huge lengths, deep nesting, slow senders) | strict, bounded parser; size checked from the header before allocation (1 MiB); depth and item limits; 64 batch items; 30-second message timeout; whole-engine fuzz tests (1,000,000 inputs before release 1.0) | mitigated; parser bugs remain possible |
| Handshake floods on the KMIP port | at most 256 handshakes in progress and 8 per source address (IPv6 per /64); a quarter of them reserved for addresses of clients that authenticated in the last 24 hours, where new addresses cannot push out established ones; connections whose ClientHello has not arrived in full are closed after 5 seconds, and connections that send anything other than a ClientHello at once; a client that sent its ClientHello has 10 seconds to finish the handshake; a connection slot is taken only after the handshake and only by a certificate that matches a client rule; failed handshakes and refused connections are logged once per address and 10 seconds, and beyond 100 addresses once for all | partly: an attacker with many source addresses can keep clients from new addresses out, and every client right after a restart or a change of the client rules; the reserve has further limits (see [Accepted risks](#accepted-risks)); allow port 5696 only from the database hosts |
| Connection floods on the Vault port | at most `Vault:MaxConnections` (default 1024) connections on the Vault URL and `Vault:MaxConnectionsPerAddress` (default 64) per client address (IPv6 per /64), refused at once before the TLS handshake and logged once per address and 10 seconds; the probe listener on `Health:Url` has limits of its own; at most `Vault:MaxConcurrentRequestsPerToken` (default 32) requests per token in progress; 10-second request-header timeout and 30-second keep-alive timeout | partly: an attacker with many source addresses can still fill the Vault listener; allow the Vault port only from its clients |
| Malformed JSON, path traversal in Vault paths | raw request target parsed and decoded once; `.` and `..` refused with 400; body size limit 1 MiB; wrong-shape JSON gets 400; a token without the permission an endpoint needs gets 403 before its body is read | mitigated |
| Access or enumeration across tenants | namespace-partitioned storage; default-deny permissions; Locate and LIST scoped to one namespace; `X-Vault-Namespace` selects only within a token's own mounts | mitigated; misconfigured rules remain an operator risk (validated at start-up) |
| Certificate rule confusion | CN rules compare only the CN attribute; blank criteria are refused; an unmatched certificate gets one denial and the connection closes | mitigated |
| Token theft | HTTPS only in Production; 256-bit random tokens; only peppered HMAC hashes stored; scope per mount; rotation without restart | partly; a token file on the database host is readable by the database user |
| Gateway compromise | least-privilege cloud roles; envelope encryption, so every unwrap is audited by the cloud; no plaintext persisted; plaintext cache off by default | **accepted (inherent):** clients need raw keys, so a compromised gateway sees keys in transit |
| Cloud administrator abuse | store rights and KEK rights are separate; customer-managed KEK | partly; an administrator with both rights can decrypt |
| Accidental destruction | `AllowDestroy` false by default; `Destroy` permission; grace period and backend recovery window; audit | mitigated |
| Destroy reported while material still exists | explicit `DestroyPolicy`; deletion date exposed as `x-kg-material-deletion-date` | accepted by design: material is recoverable by privileged administrators until the backend window ends, unless `Purge` is used |
| Duplicate or overwritten keys | create-if-absent name index entries with generations; immutable material verified by HMAC; `WriteOnce` mounts | mitigated |
| Tampering with metadata by someone with store-write rights only | MACs under `K_meta` on every document and index entry, fail-closed; keyed name hashes; decisions only on verified documents; AWS unwrap pinned to the configured key ARN plus `AllowedKeyArns`; Azure unwrap pinned to the configured key; root-key check value | mitigated, with the residual risks below |
| Concurrent modification | compare-and-swap on metadata; state transitions checked inside the CAS loop | mitigated; SQLite allows one active host only |
| Loss of the metadata store | backups; sealed descriptors and `admin rebuild-metadata` | partly; changes made after creation are lost on rebuild |
| KEK deletion or disablement | start-up and readiness checks; Azure purge protection required in Production | partly; cloud account administrators can still delete the key |
| Information disclosure in errors and logs | fixed error messages; integrity and backend failures return a generic error; logs never contain material, tokens or credentials | mitigated (checked by tests and searches of real logs) |
| Man in the middle against pg_tde's KMIP client | valid, hostname-correct server certificates; network segmentation | **open upstream:** the KMIP client of pg_tde 2.3.0 does not verify the server certificate (upstream change kmipclient#56 pending). A MITM could capture keys |

## Accepted risks

These risks are accepted for release 1.0.

**Rollback of signed documents.** Someone who can write to the metadata store can put back an older,
correctly signed version of a document. Destroy is covered: every material store refuses a record tagged destroyed, so
metadata rolled back to before a Destroy cannot reach the material. Not detected:

- rolling back other changes, for example a Revoke, attribute or name changes, or a KV soft delete;
- another gateway instance serving a copy it cached before a Destroy: until it restarts or evicts the record (ciphertext
  cache), or for at most 5 minutes (plaintext cache).

A signed per-namespace epoch outside the metadata store would close this. It is not implemented.

**Root-key substitution when `RootKeyCheck` is not set.** The root-key document cannot carry a MAC. With an
Azure RSA KEK, the public key is enough to wrap a root key of one's choosing. Someone with that public key and write
access to the metadata store could then replace the root key and re-sign every document. The material itself stays
protected by the KEK. Mitigations:

- set `Namespaces:<id>:RootKeyCheck`; a mismatching or missing root-key document then stops the namespace;
- on Azure, use A256KW, which needs the key's wrap right in the vault;
- on AWS, a substituted root key must be wrapped by the pinned key, which needs `kms:Encrypt` on it.

**Unwrapped Transit keys in memory.** The Transit engine encrypts in the gateway process, so it keeps unwrapped key
versions in a cache (`Cache:TransitKeyTtl`, 15 minutes by default, up to 24 hours; `Cache:TransitKeyCapacity`). Like the
plaintext cache, it holds key material in process memory, in pinned arrays that are zeroed on eviction and at shutdown.
Unlike the plaintext cache it is on by default and logs no start-up warning. A cached version is used only while the key
document, which is read fresh for every request, still lists it with the same material MAC, so a rotation, a raised
`min_decryption_version`, a deleted key or a destroyed version takes effect at once on every instance. What the cache
widens is the time during which a memory dump of the process, or of the host, can expose a key version. Set
`Cache:TransitKeyTtl` to `00:00:00` to turn it off; every request then unwraps the version with a KEK call.

**Limits of the reserve for known KMIP clients.** A quarter of the KMIP handshake slots is kept for source addresses
from which a client with a matching certificate connected in the last 24 hours and had a request processed. The list
holds 4,096 addresses. An address seen again in a session an hour or more after it was first added is *established*;
when the list is full, a new address replaces the recent address used longest ago, never an established one. At most
three quarters of the list (3,072 addresses) are established; beyond that, the established address used longest ago
becomes recent again. So a burst of new addresses replaces only other recent addresses, however large it is. The
reserve helps only within these limits:

- The list of known addresses is kept in memory. After a restart it is empty, so every client counts as unknown until
  it has connected once. A reload that changes the client rules, the trusted client CAs or intermediates, or the
  revocation mode empties it too.
- Any certificate that matches any client rule, for any namespace, makes its source address known once it has sent a
  request. The holder of one valid client certificate can use the reserve from every address it connects from, and can
  keep clients that are not yet established (in their first hour, or after a restart) out of the list. To push out
  established clients it must keep more than 3,072 addresses working with the gateway for more than an hour.
- The list is kept by address, an IPv6 /64 network counting as one. Unknown clients behind a known address, for example
  behind the same NAT gateway or in the same /64 network, use the reserve too.

**Other accepted behaviour (low impact):**

- Get on a Compromised key succeeds by default, so pg_tde can still decrypt existing data. Revocation stops new use.
  `AllowGetWhenDeactivated: false` turns this off for a namespace.
- Register and Create with an Activation Date at or before now make the new key Active without the `Lifecycle`
  permission. It affects only the client's own new key.
- The destroyed marker on a material record stops someone who can write only the metadata store. Someone who can also
  write the material store (for `SqliteMaterial` usually the same account) can remove the marker. Keep the material
  store writable by the gateway's account only.
- Allowed in Production by design, and worth a review before go-live: `RateLimit:PermitsPerSecond` 0,
  `Kmip:RevocationMode` `NoCheck`, issuer-only client rules, plain TCP or UDP syslog for the audit trail,
  `Kmip:IdleTimeoutSeconds` 0. On Windows the cipher-suite check runs after the TLS handshake, so a client's first
  request may already have been sent under a suite the gateway then refuses. The TLS private key is imported into the
  service account's key store while the gateway runs; a crash can leave it there.
- The reconciler decides only on verified documents: an index entry that claims a committed object is provisional is
  reported (event 1005) and the object is left unchanged.
  The material of an abandoned registration is deleted with the backend's recovery window
  (`DestroyPolicy:BackendRecoveryDays`, but at least 7 days, also when it is 0 or the mode is `Purge`), not purged,
  so an old signed Provisional document written back (a rollback, see above) cannot make a key unrecoverable. A
  deletion the material store refuses is logged (event 1390), not taken as done.
- Issuer rules compare the distinguished name only; certificates without an EKU extension are accepted; the first
  matching rule wins.
- Duplicate JSON keys in Vault bodies are accepted, and the last value wins, as in Vault.
- There is no per-token KV path-prefix constraint; scope is per mount. The Object Group and name-prefix constraints are
  not implemented either.
- The AES-GCM additional data of a material record joins its fields with `|`. Every field has a fixed syntax that cannot
  contain `|`.
- Destroy with `AllowDestroy` removes a value from a `WriteOnce` mount. `WriteOnce` prevents overwriting, not
  destruction.
- The SQLite path guard does not resolve every symbolic link. The service account's file-system rights are the real
  boundary.
- `admin rebuild-metadata` has a short window in which a record destroyed after its tombstone was written, but before it
  was tagged, can be recovered.
- `admin rebuild-metadata` cannot tell a record that someone put back into the material store from one that was never
  removed. Putting back a purged record, or removing a destroyed tag, needs write access to the material store but no
  KEK right; the destroyed key or version then comes back after a rebuild. Keep write access to the material store to
  the gateway, and review the rebuild report (see [operations.md](operations.md#metadata-rebuild)).

## TLS

| Rule | KMIP listener | Vault API |
|---|---|---|
| Protocol versions | TLS 1.2 and 1.3 | TLS 1.2 and 1.3 (plain HTTP only in Development mode) |
| Cipher suites | TLS 1.3 AES-GCM and ChaCha20-Poly1305 suites; TLS 1.2 ECDHE with AES-GCM or ChaCha20-Poly1305 only | same |
| Linux | the policy is enforced during the handshake | same |
| Windows | SChannel uses the operating system's policy; a connection whose negotiated suite is outside the list is dropped after the handshake and counted in `keysgateway.tls.rejected` | same |
| Server certificate | PEM files `Kmip:CertificatePath`, `Kmip:CertificateKeyPath` | PEM files `Vault:CertificatePath`, `Vault:CertificateKeyPath` |
| Client certificate | required | not supported |
| Certificate reload | without restart; files are polled every 30 seconds | same |

TLS 1.3 on Windows needs Windows Server 2022 or Windows 11.

Certificate, key and CA files (the KMIP and Vault server certificates, the KMIP client CAs and the syslog TLS files)
must be regular files: a directory, device, pipe or empty file is refused, and so is a key file over 64 KiB or a
certificate or CA file over 1 MiB. On Linux and macOS a private key file that its group or other users can read or
change gives a start-up warning (event 5302; for the syslog client key, on standard error); restrict it to the service account (`chmod 600`).
On Linux the owner of the file that was read is checked too: a pepper file or a server or Azure private key file owned
by another user than the service account or root gives a start-up warning (event 5302), because that user can change
the file's mode and replace its content (`chown` it to the service account or root).

**Client certificates (KMIP).**

- The chain is built against the CAs in `Kmip:TrustedClientCaPaths` only (custom root trust). The operating system's
  trust store is not used. At least one client CA is required.
- The certificate must allow client authentication (EKU 1.3.6.1.5.5.7.3.2) when it has an EKU extension.
- Expired, not-yet-valid, untrusted and wrong-EKU certificates are refused at the handshake.
- `Kmip:RevocationMode` is `NoCheck` (default), `Online` or `Offline`. With `Online` the gateway may download CRLs or
  OCSP responses named in the certificate; with the other modes it downloads nothing. With `Online` or `Offline`, a
  certificate whose status cannot be determined is refused.
- With `NoCheck`, you revoke a client by removing its rule, or by pinning rules to `CertificateSha256` or `SpkiSha256`.
  After a reload, open connections re-match their rule from the next request. A connection also closes when its
  certificate expires.
- Header credentials (`CredentialUsername`, `CredentialPasswordHash`) add a second factor for clients that always send
  one. A rule without a credential refuses header credentials with Feature Not Supported.

## Tokens, credentials and the pepper

- **Vault tokens** are `kgt.` followed by 43 base64url characters (256 random bits). `KeysGateway.Server token create`
  prints the token once and the hash to configure. Only HMAC-SHA-256(pepper, token) is stored, in
  `Vault:Tokens:<n>:TokenHash`. Every configured hash is compared in constant time.
- **KMIP header credentials** are created with `KeysGateway.Server kmip-credential create <username>`. Only a peppered,
  length-prefixed HMAC of username and password is stored.
- **The pepper** is a random secret of at least 32 bytes, in base64, created with `KeysGateway.Server pepper create`. It
  is read from a file (`Vault:TokenPepperFile`, `Kmip:CredentialPepperFile`) or, if no file is set, from an environment
  variable (`Vault:TokenPepperEnvironmentVariable` and `Kmip:CredentialPepperEnvironmentVariable`, both
  `KEYSGATEWAY_TOKEN_PEPPER` by default). Its value is never in the configuration file. Without it, a leaked
  configuration does not let anyone test token guesses offline.
- **Pepper file permissions.** Prefer the file. `KeysGateway.Server pepper create --out <file>` creates it exclusively
  and with mode 0600 on Linux and macOS. On Windows a file inherits the ACL of its directory, so keep it in a directory
  that only `SYSTEM`, the Administrators and the service account can read (see [Deployment](deployment.md)). Do not use the
  service's `Environment` registry value for the pepper: that key can be read by every local user. Under systemd,
  `LoadCredential=` gives the service a private copy that no other user can read. The pepper is read once at start-up
  (and again for `Kmip:CredentialPepperFile` when it changes); a file that is world-readable, or a backup of it, exposes
  every token hash to offline guessing.
- **Rotation.** Add the new token hash, give the client the new token, then remove the old hash. The change applies
  without a restart. A configuration that fails validation is refused as a whole, and the previous set stays active.

See [cli.md](cli.md) for the commands.

## Key pinning

- **AWS KMS.** Unwrap accepts only the configured key, resolved to its ARN with `DescribeKey`, plus the full key ARNs in
  `Backends:<n>:Protector:AllowedKeyArns`. Any other ARN named in a record is refused before KMS is called. Use
  `AllowedKeyArns` only for a previous KEK during a migration.
- **Azure Key Vault.** Unwrap accepts only versions of the configured key in the configured vault. A tampered record
  cannot point the gateway's credential at another vault or key.
- **Root key.** `Namespaces:<id>:RootKeyCheck` pins each namespace's root key (see above).

## Production mode

`Mode` is `Production` unless set to `Development`. Production mode refuses to start with:

- the `InMemory` metadata or material store, or the `Development` protector;
- plain-HTTP Vault endpoints;
- a missing, short or invalid token pepper;
- missing KMIP or Vault certificates, or no client CA;
- client rules, mounts or tokens that point at unknown namespaces;
- development Azure credential kinds (`AzureCli`, `Default`);
- a `SqliteMaterial` store without `BackupDirectory`;
- a backend whose start-up check reports it unsafe: for example a disabled, expired or wrongly typed KEK, a KMS key with
  expiring imported material, or an Azure vault without purge protection.

All problems are reported together. Cloud credentials come only from the SDK chains (AWS default chain including IRSA;
Azure managed identity, workload identity or client certificate). There is no setting for static cloud keys or client
secrets.

## Logs, audit and metrics

- **Hygiene.** Logs never contain key material, secret values, tokens, passwords or the pepper. Errors returned to
  clients use fixed messages; exception text is not sent to clients. This was checked by tests and by searching the logs
  of the real executable, the pg_tde end-to-end runs and the container smoke test.
- **Audit events** go to the logging category `KeysGateway.Audit`, event 9001, at Information level. There is one per KMIP
  batch item (denials included) and one per Vault request (not for the unauthenticated status probes). Each records
  protocol, principal, remote address, namespace, operation, target (KMIP object identifier, or Vault mount and path),
  outcome and the protocol-level result. KMIP names are not recorded as targets.
- **Refusal floods.** Refusals are cheap for a client to cause, so their warnings are limited: KMIP failed handshakes
  and refused connections, Vault refused connections, and Vault requests without a valid token are logged once per
  client address (or token) and 10 seconds, and the number left out follows in a later event. Beyond 100 clients in 10
  seconds, further clients share one event, and their count shows `(many clients)`. A client counted there gets an
  event of its own when it is refused again later (up to 10 such clients per 10 seconds), so a flood from many
  addresses cannot hide one client for good.
- **Readiness** responses are opaque: `namespace-N` and `backend-N` with Healthy or Unhealthy. Details go to the log.
- **Metrics** are on the .NET `Meter` named `KeysGateway`: `keysgateway.requests`, `keysgateway.request.duration`,
  `keysgateway.kmip.connections.active`, `keysgateway.tls.rejected` and `keysgateway.ratelimit.rejected`. Tags never
  contain names, identifiers or principals.

## Memory

Plaintext key material and envelope plaintext are held in pinned arrays and zeroed after use. KMIP request and response
buffers and Vault request and response bodies are zeroed too. The Vault API parses a request body in place in its
zeroed buffer and writes the secret data, also the result of a merge patch, from there into another zeroed buffer; it
makes no string copies of secret values. Copies remain that managed code cannot zero:

- Kestrel's and `SslStream`'s own buffers, which hold the request and response bytes in transit and are reused, not
  cleared;
- the names of the fields in secret data (not their values), and custom metadata, which become strings;
- string conversions in the KMIP and Vault encodings (base64), and copies made by the cloud SDKs.

With the plaintext cache on, decrypted material stays in memory for at most 1.25 × `Cache:PlaintextTtl` (the sweep runs
every quarter of the TTL).

The Transit key cache keeps unwrapped key versions in pinned memory for at most 1.25 × `Cache:TransitKeyTtl` (a sweep
runs every quarter of the TTL), as the plaintext cache does for its material. Transit decryption writes the plaintext
straight into a pinned buffer. Transit request bodies are parsed in place in their zeroed buffer, like KV bodies. The
Base64 plaintext and context are decoded from there into zeroed buffers, with no string copy. Ciphertexts, which are not
secret, are still read as strings. A Base64 value written with JSON escapes is unescaped into a buffer that is cleared
after use.

## File permissions

On Linux and macOS the gateway creates databases, backups and admin reports with mode 0600, and directories with mode
0700. New files are created exclusively, which defeats symbolic-link planting. Admin reports never overwrite an existing
file. On Windows, files inherit the ACL of their directory: put them in a directory only the service account can read.

The SQLite databases must be on a local disk. Known network file systems are refused where they can be detected.

The installers set these permissions for you:

| What | Windows installer | Linux packages |
|---|---|---|
| Programs | SYSTEM and Administrators full control; Users and the service read | `/opt/keysgateway`, owner root, read-only |
| Configuration | `C:\ProgramData\KeysGateway\config`: SYSTEM, Administrators and the service only | `/etc/keysgateway`: `root:keysgateway` 0750 |
| Token pepper | `config\secrets\token-pepper`, in a folder with the same restriction | `/etc/keysgateway/secrets/token-pepper`, root 0600; the service gets a private copy through `LoadCredential=` |
| Certificates copied by the installer | `config\certs` | `/etc/keysgateway/certs`, `root:keysgateway` 0640 |
| Data | the data folder: SYSTEM, Administrators and the service only | `/var/lib/keysgateway`, `keysgateway` 0700 |

No installer puts a secret on a command line, in a log or in a temporary file; the installers pass only paths. They
never delete the data directory, and they never overwrite an existing configuration or pepper. The Windows installer
refuses folders that contain links or items owned by other users, and custom folders whose parents other users could
change. The only secret an installer writes outside a file with these permissions is the development key of an
evaluation installation on Windows, which is stored in the service's registry `Environment` value and readable by local
users (on Linux it is in `/etc/keysgateway/secrets/development.env`, root 0600). Never keep production keys with the
Development backend. See [Installation](installation.md).

## Verifying a download

Check a release before you install it. Every release comes with a `SHA256SUMS` file over all of its packages and with
`SHA256SUMS.asc`, an OpenPGP signature of that file. The Linux packages are signed as well (each `.deb` has a detached
`<file>.asc`, each `.rpm` is signed in place), and the Windows programs and installers carry an Authenticode
signature.

### The OpenPGP keys

| Key | User ID | Fingerprint | Use |
| --- | --- | --- | --- |
| Allied Bits master key | `Allied Bits Ltd. <info@alliedbits.com>` | `BF632A6C09720E18D8E009B567D0FEEFFDEB44E4` | certifies the release signing key; signs nothing else |
| KeysGateway release signing key | `Allied Bits Ltd. (KeysGateway release signing) <info@alliedbits.com>` | `4E78F7F6E8E8E007EA759C5052DCEAAFB007635F` | signs `SHA256SUMS`, the `.deb` and the `.rpm` files |

Both are RSA 4096 keys. The release signing key expires in December 2029; it is renewed or replaced (and certified
again by the master key) before then. The public keys are in the repository: `setup/keys/allied-bits-master.asc` and
`setup/keys/keysgateway-release.asc`. Compare the fingerprints with the ones on this page, which are published in more
than one place, before you trust a key.

1. **Import the keys and check them.**

   ```sh
   gpg --import allied-bits-master.asc keysgateway-release.asc
   gpg --fingerprint BF632A6C09720E18D8E009B567D0FEEFFDEB44E4 4E78F7F6E8E8E007EA759C5052DCEAAFB007635F
   gpg --check-signatures 4E78F7F6E8E8E007EA759C5052DCEAAFB007635F
   ```

   `gpg --fingerprint` must show the two fingerprints from the table (gpg prints them in groups of four). The output
   of `--check-signatures` must have a `sig!` line by `67D0FEEFFDEB44E4 Allied Bits Ltd. <info@alliedbits.com>`:
   the master key has certified the release signing key, and `!` means gpg has checked that certification.

2. **Check the signature of the checksums, then the checksums.** Download `SHA256SUMS` and `SHA256SUMS.asc` next to the
   packages:

   ```sh
   gpg --verify SHA256SUMS.asc SHA256SUMS
   sha256sum --ignore-missing -c SHA256SUMS
   ```

   gpg must report `using RSA key 4E78F7F6E8E8E007EA759C5052DCEAAFB007635F`,
   `Good signature from "Allied Bits Ltd. (KeysGateway release signing) <info@alliedbits.com>"` and
   `Primary key fingerprint: 4E78 F7F6 E8E8 E007 EA75  9C50 52DC EAAF B007 635F`. Check the signer, not only "Good
   signature": any key in your keyring can make a good signature. The warning that the key is not certified with a
   trusted signature only means that you have not certified the key yourself; the fingerprint check above takes its
   place. Stricter, `gpgv` accepts only signatures by the keys in the keyring you give it, here the release key alone:

   ```sh
   gpg --dearmor < keysgateway-release.asc > keysgateway-release.gpg
   gpgv --keyring ./keysgateway-release.gpg SHA256SUMS.asc SHA256SUMS
   ```

   Every file you downloaded must then be `OK` in the `sha256sum` output. On Windows, without gpg, compare the hash yourself (and check the signature of `SHA256SUMS` on a machine that has gpg):

   ```powershell
   (Get-FileHash .\KeysGateway-<version>-win-x64-setup.exe -Algorithm SHA256).Hash   # compare with the line in SHA256SUMS
   ```

3. **Windows programs and installers** carry an Authenticode signature with a timestamp. Check it:

   ```powershell
   Get-AuthenticodeSignature .\KeysGateway-<version>-win-x64-setup.exe | Format-List Status, SignerCertificate
   ```

   `Status` must be `Valid` and the signer must be Allied Bits Ltd.

4. **Linux packages** can also be checked one by one, for example when they were copied without `SHA256SUMS`:

   ```sh
   gpgv --keyring ./keysgateway-release.gpg keysgateway_<version>-1_amd64.deb.asc keysgateway_<version>-1_amd64.deb
   sudo rpm --import keysgateway-release.asc
   rpm -Kv keysgateway-<version>-1.x86_64.rpm
   rpm -qpi keysgateway-<version>-1.x86_64.rpm | grep Signature
   ```

   For the `.deb` the same applies as for `SHA256SUMS`: `gpgv` with the release key alone, or `gpg --verify` with the
   line `using RSA key 4E78F7F6E8E8E007EA759C5052DCEAAFB007635F`. `rpm --import` adds the release key to the keys the
   system's rpm trusts, so `dnf` and `rpm -i` check the package signature too. `rpm -K` must report
   `digests signatures OK`; any other result means that the key is not imported or that the package was not signed
   with it (or was changed after signing). Because rpm accepts a signature by any key it trusts, check that the
   signature is by the release key: `rpm -Kv` names it as `key ID b007635f` (for example rpm 4.18) or
   `key fingerprint: 4e78f7f6e8e8e007ea759c5052dceaafb007635f` (newer rpm, for example rpm 6), with `OK`, and on rpm
   4.x `rpm -qpi` shows `Key ID 52dceaafb007635f`.

The installer bundle of the Linux packages holds its own `SHA256SUMS`, which only catches a damaged download, not
tampered scripts. Verify the bundle itself against the release `SHA256SUMS` (and that file against its signature) first,
then unpack it in a directory that only root can write to, because root runs the scripts in it. CI builds are unsigned
and exist only as workflow artifacts; they are not release packages.

## Rate limits

`RateLimit:PermitsPerSecond` (default 50) and `RateLimit:Burst` (default 100) set a token bucket per KMIP client rule and
per Vault token. Requests without a valid identity share a bucket per remote address. A KMIP batch takes one permit per
item, and the limit is checked before the header credential, which also slows password guessing. Over the limit, KMIP
answers General Failure and the Vault API answers 429 with `Retry-After: 1`. Health probes are not limited. 0 turns the
limit off.

## Hardening checklist

Each item names the setting or behaviour it relies on.

| # | Item | Setting or behaviour |
|---|---|---|
| 1 | Run in Production mode. | `Mode` unset or `Production` |
| 2 | Pin every namespace's root key. Take the value from the start-up warning (event 1010) or `admin check`. | `Namespaces:<id>:RootKeyCheck` |
| 3 | On Azure, wrap with A256KW instead of RSA-OAEP-256. This needs a key of type `oct` or `oct-HSM`; the start-up check refuses a mismatching key type. | `Backends:<n>:Protector:Algorithm: A256KW` |
| 4 | Serve health probes on their own port, bound to a network only the orchestrator reaches. That port serves only `/health/*`. | `Health:Url` (port different from `Vault:Url`) |
| 5 | Bind each endpoint to the intended interface. | `Kmip:Address`, `Vault:Url`, `Health:Url` |
| 6 | Give the gateway's AWS role only the calls it makes: `kms:Encrypt`, `kms:Decrypt`, `kms:DescribeKey` on the KEK; `secretsmanager:CreateSecret`, `GetSecretValue`, `DeleteSecret`, `RestoreSecret`, `DescribeSecret`, `ListSecrets`, `TagResource` and `UpdateSecretVersionStage` on the record prefix. If you set `Store:KmsKeyId`, add what Secrets Manager needs for that key. | `Backends:<n>:Store`, `Backends:<n>:Protector` |
| 7 | In the KMS key policy, deny `ScheduleKeyDeletion` and `DisableKey` to the gateway's roles. A disabled KEK fails the start-up and readiness checks. | KMS key policy; readiness check |
| 8 | Keep `AllowedKeyArns` empty except during a KEK migration. | `Backends:<n>:Protector:AllowedKeyArns` |
| 9 | Enable purge protection on the Azure KEK vault (required in Production). Use a production credential kind. | `Backends:<n>:AzureCredential:Kind` (`ManagedIdentity`, `WorkloadIdentity` or `ClientCertificate`) |
| 10 | Grant clients only what they need. pg_tde needs `DatabaseClient`. Do not grant `Destroy` to database clients. An application that encrypts and decrypts with Transit keys needs `TransitClient`, a preset of `Encrypt`, `Decrypt` and `ReadMetadata`. `Encrypt` and `Decrypt` are separate permissions: a producer can get `Encrypt` only. Give `Create` (which also lets `encrypt` create a missing key), `Lifecycle` (rotate, config) and `Destroy` to administrators only. | `Kmip:ClientRules:<n>:Permissions`, `Vault:Tokens:<n>:Permissions` |
| 11 | Leave destruction off unless a client needs it; if on, choose the destroy policy on purpose. | `Namespaces:<id>:AllowDestroy`, `Namespaces:<id>:DestroyPolicy` |
| 12 | Use `WriteOnce` for pg_tde mounts. | `Vault:Mounts:<n>:WritePolicy` |
| 13 | Scope each Vault token to its own mounts, one token per client host. Name the mounts in every token: an empty mount list covers all KV mounts of the namespace (Transit mounts must always be named). | `Vault:Tokens:<n>:Mounts` |
| 14 | Use a dedicated CA for gateway clients, or pin rules to key fingerprints. Turn on revocation checking if the CA publishes CRLs or OCSP. | `Kmip:TrustedClientCaPaths`, `SpkiSha256` / `CertificateSha256`, `Kmip:RevocationMode` |
| 15 | Give each client host its own certificate and rule (pg_tde standbys included). | `Kmip:ClientRules` |
| 16 | Use server certificates whose names match the address clients use. | `Kmip:CertificatePath`, `Vault:CertificatePath` |
| 17 | Keep the pepper in your secret store and give it to the service as a file only it can read (or as an environment variable). | `Vault:TokenPepperFile` (or `KEYSGATEWAY_TOKEN_PEPPER`, or the variable named in `Vault:TokenPepperEnvironmentVariable`) |
| 18 | Keep the rate limit on. | `RateLimit:PermitsPerSecond`, `RateLimit:Burst` |
| 19 | Keep the plaintext cache off unless KEK latency or availability needs it. Shorten or turn off the Transit key cache if holding unwrapped Transit keys in memory for 15 minutes is too long for you. | `Cache:PlaintextTtl: 00:00:00`; `Cache:TransitKeyTtl`, `Cache:TransitKeyCapacity` |
| 20 | Keep the audit category at Information or lower, and ship it to a log store that the gateway's host cannot alter. | `Logging:LogLevel:KeysGateway.Audit` |
| 21 | In a container, run with a read-only root file system and all capabilities dropped; mount the configuration read-only at `/etc/keysgateway` and data at `/var/lib/keysgateway`. The image runs as the non-root user `app` (UID 1654). This set-up passed the container smoke test; `no-new-privileges` has not been tested. | `docker run --read-only --cap-drop ALL`; see [deployment.md](deployment.md) |
| 22 | Put SQLite databases on a local disk, in a directory only the service account can read (on Windows, set the directory ACL). | `MetadataStores:<n>:Path`, `Backends:<n>:Store:Path` |
| 23 | Back up the metadata store, and the SQLite material store if used, to another disk. Test a restore before going live. | `admin backup`; `Backends:<n>:Store:BackupDirectory`, `BackupInterval`, `BackupRetention` |
| 24 | Run the consistency check regularly; `--deep` also decrypts every live record. | `admin check --deep` |
| 25 | Alert on readiness failures, TLS rejections and rate-limit rejections. | `/health/ready`; `keysgateway.tls.rejected`, `keysgateway.ratelimit.rejected` |
| 26 | Verify the checksum and signature of every package before you install it. Use the Development backend of an evaluation installation for throw-away data only. | [Verifying a download](#verifying-a-download) |

Host recommendations that are not gateway settings: disable core dumps on gateway hosts, and use encrypted swap or no
swap. Plaintext keys pass through process memory, more so with the plaintext cache on.

See [deployment.md](deployment.md) and [operations.md](operations.md) for the procedures.
