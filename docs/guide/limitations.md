# Limitations

This page lists what KeysGateway 1.0 does not support, and what has not been verified. KeysGateway implements a subset
of KMIP and of the Vault API. It makes no KMIP conformance or profile claim. Unsupported requests get a proper protocol
error; they never get a fabricated success.

For background, see [concepts.md](concepts.md). For accepted security risks, see
[security.md](security.md#accepted-risks).

## Live cloud services

The AWS and Azure backends have been run against the real services, with the opt-in live tests and the pg_tde
end-to-end suite:

- AWS: Secrets Manager and KMS conformance, and a disabled KMS key and a key pending deletion (both reported as Unsafe,
  unwrap refused). pg_tde end to end, with the gateway restricted to the IAM actions in the deployment guide: 72 of 72
  checks (all except the SQLite backup check).
- Azure: Key Vault secrets and key conformance, and a disabled, a deleted and recovered, and a rotated key. pg_tde end
  to end, with the gateway signed in as a service principal with a certificate, holding Key Vault Crypto Service
  Encryption User on the key only and a custom role with seven secret data actions: 72 of 72 checks.

These points still need a live check:

- two Azure error shapes: the 403 for a disabled secret is recognised by its message text, and the refusal of a purge
  under purge protection is assumed to be a 403;
- AWS and Azure behaviour under throttling and outages.

**Time to notice a KEK change.** The gateway learns about a disabled, deleted or rotated KEK from the cloud service,
which applies such changes with a delay. Measured: AWS KMS took about 60 seconds to refuse a disabled key or a key
scheduled for deletion; Azure Key Vault took about 5 seconds. Re-enabling or recovering took effect within about 40
seconds on AWS and at once on Azure.

**Azure local wrapping.** For RSA keys the gateway wraps locally with the public key of the KEK version it fetched, so
a wrap succeeds even when the key is disabled or deleted. To avoid creating keys that could not be read, the gateway
refuses wraps once a readiness check (`Health:Interval`, default 30 seconds) finds the KEK unusable: disabled, deleted,
expired, not yet valid, without the wrapKey or unwrapKey operation, or of the wrong type. Wraps resume after a check
finds it usable again. Between the change and the next check, wraps still succeed; a shorter `Health:Interval` makes
that window smaller. Access denied, purge protection off and outages do not stop wraps. The readiness checks run
whether or not the health endpoints are served.

**Azure KEK rotation.** After you rotate the KEK, new wraps move to the new version at the next readiness check, if the
configured `KeyId` has no version; until then they use the previous version. Unwrapping old and new records is not
affected.

## KMIP

### Versions

| Version | Status |
|---|---|
| 1.0, 1.1, 1.2, 1.3, 1.4 | supported |
| 2.0 | supported |
| 2.1 | not supported. A request with version 2.1 (or a higher 2.x minor) is answered as KMIP 2.0, the highest supported minor of the same major version |
| 3.0 and later majors | not supported; refused with an error |

A KMIP 2.x request that contains 1.x structures (Template-Attribute, Attribute, Attribute Name and Index), or a 1.x
request with 2.x structures (Attributes, Attribute Reference, New or Current Attribute, Protection Storage Masks), is
refused with Invalid Field.

### Operations

| Implemented | Not implemented (Operation Not Supported) |
|---|---|
| Create (symmetric keys only), Register, Locate, Get, Get Attributes, Get Attribute List, Add Attribute, Modify Attribute, Delete Attribute, Set Attribute (2.0 only), Activate, Revoke, Destroy, Query, Discover Versions | every other operation, including Adjust Attribute, Check, Re-key, Create Key Pair, Derive Key, Certify, Encrypt, Decrypt, Sign, Signature Verify, MAC, MAC Verify, Get Usage Allocation, Obtain Lease, Archive, Recover, Poll, Cancel, Export, Import |

### Message features

- **Batches:** ordered, with Stop (default) or Continue. Undo is refused. At most 64 batch items per request; larger
  requests get Invalid Message.
- **ID Placeholder:** as KMIP 2.1 section 6.1 says, only an operation that succeeds sets it. With Continue, a failed
  item leaves the placeholder of an earlier item in place, and a later item without a Unique Identifier acts on that
  object. Give the Unique Identifier explicitly in batches that continue after errors.
- **Tolerant parsing:** request fields that the gateway does not use are ignored rather than refused: further
  payload fields and Template-Attribute children beyond the first, unknown Storage Status Mask bits, the Name Type of a
  Name filter, a key-block Algorithm or Length of the wrong type, and the 2.0 Ephemeral flag. When Locate gets the
  same single-valued filter (Object Type, State, Cryptographic Algorithm or Length) twice, the last one counts.
- **Asynchronous requests** and server-to-client operations are not supported.
- **Critical message extensions** are refused.
- **Header credentials:** only Username and Password, and only for client rules that require one. Other credential types
  are refused.
- **Response size:** at most 4 MiB per response, and the client's Maximum Response Size is honoured. Larger responses get
  Response Too Large.
- **Request size:** at most 1 MiB per message.

### Objects, formats and attributes

- **Object types:** Symmetric Key, Secret Data and Opaque Object. Not supported: public and private keys, certificates,
  split keys, PGP keys and templates.
- **Create** generates AES keys of 128, 192 or 256 bits only.
- **Key formats:** symmetric keys in Raw or Transparent Symmetric Key format; Secret Data in Opaque format; Opaque
  Objects have no key format. Key wrapping and key compression on Get are not supported. The only Key Wrap Type is As
  Registered.
- **Material is immutable.** There is no Re-key or other operation that changes an object's bytes.
- **Changeable attributes:** Name, Object Group, Contact Information, Description, Comment, Application Specific
  Information, Alternative Name, Link, Object Group Member, and custom `x-` attributes. The Activation Date can be
  changed while Pre-Active and the Deactivation Date while Pre-Active or Active (needs `ModifyAttributes` and
  `Lifecycle`). Every other attribute is read-only or refused with Feature Not Supported.
- **Reserved attributes:** clients cannot set attributes whose names start with `x-kg-` (in any case) or `y-`.
- **Limits per object:** 16 names and 64 object groups of at most 1,024 characters each; 128 protocol attributes of at
  most 4 KiB each.
- **Locate** filters on Name, Object Type, Object Group, State, Cryptographic Algorithm and Cryptographic Length only.
  Filtering on Object Group Member, dates or any other attribute is refused. At most 1,000 results per request. At most
  4 Locate operations without a Name filter per request (each reads every matching object); further ones get Feature
  Not Supported.
- **Names of destroyed objects stay in the name index.** A name can be re-used after its object is destroyed (or after
  the object removed the name): the new object gets the name at the next "generation" of the name's index entry. The
  entry of the destroyed object stays, so that Locate with a Destroyed state filter still finds it by name. What you
  see: each re-use adds a generation, and Locate by name, Register and Create with that name read every generation of
  it, so they get slower when one name was re-used very often (thousands of times). After 10,000 generations a name
  cannot be given to a new object ("The name has too many generations"); use a new name.
- **Query** reports operations, object types and server information. Query functions for features the gateway does not
  have (profiles, capabilities, attestation, RNGs, extensions and others) return no items.

### Interoperability not run

- **SecureBlackbox with KMIP 2.0.** The SecureBlackbox client sends 1.x payloads under protocol version 2.0 and does not
  read 2.0 responses, so only KMIP 1.2 to 1.4 were run with it.
- **kmipclient built from source.** The pg_tde runs used the real client inside the pg_tde binaries, but kmipclient was
  not built and tested on its own.
- **MongoDB Enterprise** was not tested: the licence of its free images does not allow testing. Percona Server for MongoDB
  was tested (see [clients.md](clients.md#percona-server-for-mongodb)).
- **External Secrets Operator** was not run: it needs a Kubernetes cluster. Other clients that read KV v2 with a static token
  were tested (see [clients.md](clients.md#other-kv-v2-readers-with-a-static-token)).

### Clients that cannot use the gateway

- **MinIO KES** with the Vault keystore: KES authenticates to Vault with AppRole or Kubernetes only, and the gateway has
  neither (a login call to `auth/approle/login` is refused with 403). KES has no static-token setting.
- **The Terraform Vault provider with its default settings** creates a child token (`auth/token/create`), which the gateway
  does not implement. Set `skip_child_token = true`.

## Vault API coverage

Only the following is implemented. Everything else gets a Vault-style error.

| Area | Implemented |
|---|---|
| KV v2 data | `GET data/<path>` (with `?version=N`), `POST`/`PUT data/<path>` (with `options.cas`), `PATCH data/<path>` (`application/merge-patch+json` only), `DELETE data/<path>` |
| KV v2 metadata | `GET metadata/<path>`, `LIST` (method or `?list=true`), `POST`/`PUT metadata/<path>`, `DELETE metadata/<path>` |
| KV v2 versions | `POST delete/<path>`, `undelete/<path>`, `destroy/<path>` |
| KV v2 config | `GET config` only |
| Transit | `keys/<name>` (create, read, delete), `LIST keys`, `keys/<name>/config`, `keys/<name>/rotate`, `encrypt`, `decrypt`, `rewrap`, `datakey/plaintext` and `datakey/wrapped` (single and batch), with `aes256-gcm96` keys |
| System | `GET sys/mounts`, `GET sys/mounts/<path>`, `GET sys/internal/ui/mounts[/<path>]`, `GET auth/token/lookup-self`, `POST`/`PUT auth/token/renew-self` |
| Unauthenticated | `sys/health`, `sys/seal-status`, `sys/leader` |

Not implemented:

- **Auth methods** other than the static gateway tokens: no AppRole, certificate, Kubernetes, userpass or other methods.
  Tokens cannot be created or revoked through the API; `renew-self` is answered but renews nothing. Tokens live in the
  configuration.
- **Transit beyond encryption with `aes256-gcm96` keys:** no other key types (RSA, ECDSA, Ed25519, ChaCha20, HMAC keys),
  no derived or convergent keys, no automatic rotation, and none of the endpoints `hmac`, `sign`, `verify`, `hash`,
  `random`, `export`, `backup`, `restore`, `trim`, `cache-config` and `keys/<name>/import`.
- **Policies, leases, the KV v1 engine, subkeys, `PATCH metadata/`, `POST config`.**
- **Response wrapping:** a request with `X-Vault-Wrap-TTL` or `X-Vault-Wrap-Format` (for example `vault kv get
  -wrap-ttl=5m`) gets 400 `response wrapping is not supported`, on KV and Transit paths alike, never the plain secret
  or data key.
- **Mount management:** mounts come from the configuration (`Vault:Mounts`); they cannot be enabled, tuned or disabled
  through the API.
- **`delete_version_after`** is reported as `0s`. Setting it to anything but `0s` (or 0) gets 400.
- **`cas_required`** applies to `PATCH` too: a patch without `options.cas` is refused where check-and-set is required.
- **Actor attribution** (`created_by`, `deleted_by`, `last_updated_by` in metadata) is not reported.
- **Per-token KV path-prefix constraints** are not implemented; a token's scope is a list of mounts.
- **HTTPS client certificates** on the Vault endpoint are not supported.
- **HA and replication** information: `sys/leader` reports that the gateway is not an HA cluster; replication modes are
  reported as disabled.
- **Request bodies** are limited to 1 MiB. A secret must also fit the material store's record size (65,535 bytes on
  Secrets Manager and 18 KiB on Key Vault, including envelope overhead).

One known status difference from HashiCorp Vault: malformed JSON gets 400 (as OpenBao does), where Vault answers 500.

### Transit: deliberate differences from Vault

The Transit engine was compared request by request with HashiCorp Vault 2.2.2 and OpenBao 2.7.3
(`interop/vault-clients/transit-compare`). Statuses, error texts and response fields match, except:

- **Features not implemented** are refused with 400 and a short reason, where Vault accepts them: key types other than
  `aes256-gcm96`, `derived`, `exportable`, `allow_plaintext_backup`, a non-zero `auto_rotate_period` (also in
  `keys/<name>/config`), a `nonce`, a non-empty `associated_data` or `padding_scheme` (in the body or in any
  `batch_input` item), and an encrypt that would auto-create a derived key
  (a context in its first item). Endpoints the gateway does not serve (`hmac`, `sign`, `export`, `backup` and the others)
  answer 404 `unsupported path`.
- **Ciphertext versions** must be written as Vault writes them: `vault:v0:` and versions with leading zeros
  (`vault:v01:`) are refused, where Vault reads them as version 1.
- **A batch item without its `plaintext` or `ciphertext`** fails on its own (400 with the item's error), where Vault and
  OpenBao refuse the whole request with 500.
- **Texts on which Vault and OpenBao disagree** keep the gateway's text: a ciphertext version that is negative
  (`vault:v-1:`), not a number, or not followed by a colon (`invalid ciphertext: version number could not be decoded`),
  and a `nonce` on a key that does not use one.
- **A request with both `type` and `key_size`** is checked for `key_size` first, so the error text can differ from
  Vault's.
- **Key names** must match Vault's name pattern: ASCII letters, digits and `_`, with `-` and `.` allowed inside the
  name. A create with any other name (a space, a quote, `=`) answers 404 `unsupported path`, as Vault's router does,
  and `encrypt` does not create such a key. A key with such a name that a pre-release build created can still be read,
  used, rotated, configured and deleted, where Vault would refuse every request to it. Move its data to a key with a
  valid name and delete it.
- **A request body with a duplicated field name** (in the body or in a batch item) is refused with 400 `invalid value in
  request body`, where Vault uses the last value.
- **Key information** has neither Vault's `key_usages` and `latest_version_type` nor OpenBao's `soft_deleted`.
- **`config` with `min_decryption_version: 0`** sets 1 without the warning Vault adds.
- **`renew-self`** answers like `lookup-self` (`data`, no `auth` block): tokens are configured, so there is nothing to
  renew.
- **Router errors** (`permission denied`, `unsupported path`, `unsupported operation`) are sent as the bare text, as on
  KV mounts, without Vault's `1 error occurred:` wrapping.
- **`sys/mounts`** entries have no plugin metadata (`plugin_version`, `running_plugin_version`, `running_sha256`,
  `deprecation_status`) and no `uuid`, as for KV mounts.

## Destroy and deletion

- **Versions removed by `max_versions`** leave the secret at once, but their material follows the namespace's destroy
  policy, as for a Vault destroy: with `Grace` it is kept for the grace period, with `Immediate` it is deleted with the
  backend's recovery window, and only with `Purge` is it purged at once. `AllowDestroy` and the `Destroy` permission
  do not apply to this trimming, so a token that may write to a `Versioned` mount (or set `max_versions` with
  `ModifyAttributes`) can remove older versions from the secret. Use `WriteOnce` mounts for keys that must never be
  lost, and a `Grace` policy where an administrator must be able to recover them. At most 100 trimmed versions of
  one secret wait out the grace period; beyond that the oldest are deleted at once with the backend's recovery window.
- **Backend windows** are fixed by the backend: Secrets Manager 7 to 30 days; Key Vault uses the vault's soft-delete
  retention (7 to 90 days). With `Grace` or `Immediate`, destroyed material is recoverable by cloud administrators until
  the window ends.
- **The reconciler** does not delete unreferenced material records in general; `admin check` reports them as warnings. It
  has no lease and runs in every instance; its work is idempotent.

## Storage

- **Metadata store:** SQLite only (plus `InMemory` for development). There is no PostgreSQL metadata store yet, and no
  DynamoDB or Azure Table Storage store.
- **Topology:** the SQLite metadata store lives on one host's local disk. Several processes on the same host can share
  the file, but across hosts the deployment is active-passive. Multi-writer high availability is not available.
- **Network file systems** (NFS, SMB and similar) are not supported for SQLite. Detection is best effort.
- **Protection mode:** only envelope encryption. Store-native and remote-crypto protection modes are not
  implemented. There is no remote-crypto access to non-exportable cloud keys.
- **SQLite material store** is a single copy of every key. Losing the file and its backups loses the keys, and
  `admin rebuild-metadata` cannot help, because it rebuilds metadata from the material store. It needs
  `AcknowledgeSingleCopy: true` and, in Production mode, a `BackupDirectory`.
- **No S3 or Azure Blob Storage** material store.
- **No export or import.** There is no gateway-level encrypted export for migrating between stores, for example from
  SQLite to a future PostgreSQL store.
- **No KEK re-wrap job.** Records keep the KEK version they were wrapped with. AWS automatic rotation and Azure key
  versions keep old records readable; there is no tool to re-wrap them under a new key.
- **Metadata rebuild is lossy.** `admin rebuild-metadata` restores objects, names, KV versions and Transit key versions
  as they were created. Later changes (Activate, added names, Object Group changes, KV soft deletes, custom metadata,
  `max_versions`, the Transit settings `min_decryption_version`, `min_encryption_version` and `deletion_allowed`) are lost.
  Because `min_decryption_version` is back at 1, retired Transit key versions decrypt again until you set it again; the
  rebuild report lists every key concerned under `Warnings`.
- **Rebuild and deleted Transit keys.** Each Transit key version record carries the generation of its key (a deleted key
  and a later key with the same name are different generations). When the records of a deleted key were never retired,
  a rebuild restores only the newest generation of each name and reports the earlier generations' records as conflicts;
  they remain in the material store as orphans. If the newest generation was itself deleted and retired, an earlier
  generation whose records were never retired comes back.
- **Metadata rebuild trusts the material store.** Between competing records it decides by their contents (creation
  time, KV or Transit version, Transit generation) and reports each choice; someone who can write the store and
  encrypt under the KEK can forge records that win. Someone who can only write the store, with no KEK right, can put
  back a purged record or remove a destroyed tag, and the rebuild cannot tell such a record from one that was never
  removed. See [operations.md](operations.md#metadata-rebuild).
- **Records left by failed writes.** When a KV write, a Transit create or a rotation fails in the metadata store and the
  gateway cannot tell whether the write took effect, it keeps the new record and lets the reconciler decide later. This
  list is kept in memory, so after a restart such a record stays until you delete it; `admin check` reports it as
  `MATERIAL_ORPHANED`, and a metadata rebuild could restore it as a competing record of its version. A record that the
  gateway had already tagged as destroyed (its write could no longer take effect, but its purge failed) does not stay:
  the reconciler's daily sweep finds it in the material store and requests its deletion, and `admin check` reports it
  as `MATERIAL_LEFTOVER` until then.
- **Version numbers.** A KV secret can reach version 1,073,741,824 and a Transit key version 1,000; later writes and
  rotations are refused. A metadata rebuild refuses records with higher numbers, and Transit generations above
  536,870,912, as failed verification.

## Security residuals

These are summarized here; details are in [security.md](security.md#accepted-risks).

- Rollback of non-destroy changes in the metadata store is not detected.
- Caches are per instance: another instance can serve a copy cached before a Destroy until restart or eviction
  (ciphertext cache) or for at most 5 minutes (plaintext cache).
- Transit keys are held unwrapped in process memory while they are cached (15 minutes by default). The key document is
  read fresh for every request, so a rotation, a deletion or a raised `min_decryption_version` still applies at once.
- Without `RootKeyCheck`, an Azure RSA KEK allows root-key substitution by someone with store-write access and the public
  key.
- The KMIP client of pg_tde 2.3.0 does not verify the server certificate.

## Fixed limits

These values are not configurable in 1.0:

| Limit | Value |
|---|---|
| KMIP batch items per request | 64 |
| KMIP response size | 4 MiB |
| KMIP request size | 1 MiB |
| KMIP handshakes in progress | 256 in total, 8 per source address (IPv6: per /64 network); 64 of them reserved for addresses of clients that authenticated in the last 24 hours (at most 4,096 addresses, of which 3,072 established) |
| KMIP time until the whole ClientHello has arrived | 5 seconds |
| KMIP ClientHello size | 16 KiB, in at most 32 KiB of TLS records; a larger one is refused |
| KMIP handshake timeout | 10 seconds |
| KMIP message read timeout | 30 seconds |
| Vault request body | 1 MiB |
| Locate results per request | 1,000 |
| Names per object | 16, each at most 1,024 characters |
| Object groups per object | 64, each at most 1,024 characters. An object stored with more by an earlier release keeps them and can lose them, but gains none until it is below the limit |
| Symmetric key material | AES keys, and Symmetric Keys without a Cryptographic Algorithm, have 16, 24 or 32 bytes; a Symmetric Key cannot have an asymmetric algorithm (RSA, DSA, EC, ...) |
| Custom attribute names | clients may set `x-` names; `x-kg-` (in any case) is reserved for the gateway and `y-` for servers. Such attributes stored by an earlier release are still returned and can be deleted, but not added or changed |
| Provisional registration timeout | 15 minutes |
| Plaintext cache TTL | at most 5 minutes |
| Certificate and CA file polling for reload | 30 seconds |

## pg_tde coverage

pg_tde 2.2.2 (official Percona image) and 2.3.0 (built from the tagged source) passed 73 of 73 end-to-end checks with the
development backends. pg_tde 2.2.2 also passed 72 of 72 with the AWS backends and with the Azure backends (the one
check left out applies only to the SQLite store). Not exercised:

- pg_tde 2.3.0 from an official Percona build (none was published at the time of testing);
- a standby during a gateway outage, failover and promotion, and `pg_tde_rewind`.

## MySQL and MongoDB coverage

Percona Server for MySQL 8.4.11 (official image `percona/percona-server:8.4.11-12`) passed 104 of 104 end-to-end
checks with `component_keyring_kmip` and `component_keyring_vault`, and Percona Server for MongoDB 8.0.38 (official
image `percona/percona-server-mongodb:8.0.38-16`) passed 62 of 62 over KMIP and Vault, all with the development
backends (`interop/mysql`, `interop/mongodb`). Both cover start-up with the key store, encrypted data, master key
rotation, restarts of the database and of the gateway, a gateway outage and wrong credentials; see the READMEs there.

What these clients need from the configuration (details in [clients.md](clients.md#percona-server-for-mysql)):

- The MySQL KMIP keyring keeps one connection open and does not reconnect before a request, so
  `Kmip:IdleTimeoutSeconds` must be 0 or longer than any pause between its key operations. With the default of 120
  seconds, the first key operation after a pause fails.
- MySQL binary log master key rotation destroys keys and registers a key under a destroyed name again: the KMIP client
  rule needs `Destroy` and the namespace `AllowDestroy`. Without them the rotation fails, and in the test the
  half-done rotation left mysqld unable to start. The MySQL Vault keyring rewrites deleted paths, so its mount must be
  `Versioned`.
- Both MySQL and MongoDB activate the KMIP keys they register (`Lifecycle`). MongoDB's KMIP keys have no name.

Not exercised: Percona Server for MySQL 8.0 and 9.x, MongoDB 6.0, 7.0 and 8.3, MongoDB Enterprise, replication and
replica sets, the MySQL `object_group` setting and `keyring_udf` functions, revoking MongoDB's key while it runs, and
the AWS and Azure backends with these clients.

## Platform notes

- **Windows:** SChannel applies the operating system's cipher policy during the handshake. The gateway drops connections
  whose negotiated suite is outside its policy after the handshake, so a misconfigured OS shows up as dropped
  connections rather than failed handshakes. TLS 1.3 needs Windows Server 2022 or Windows 11.
- **Linux:** the cipher-suite policy is enforced during the handshake, on both the KMIP and Vault endpoints.
- **File permissions:** owner-only modes (0600 and 0700) are set on Linux and macOS only. On Windows, files inherit their
  directory's ACL.
- **Service managers:** systemd (`Type=notify`) and the Windows service manager are supported; outside them the
  integration does nothing.

## Container image

- The runtime image has no shell, so there is no Docker `HEALTHCHECK`. Probe `/health/live` and `/health/ready` from the
  orchestrator.
- The smoke test passed with a read-only root file system and `--cap-drop ALL`. `--security-opt no-new-privileges` has
  not been tested: the Docker installation used for testing refused `exec` for every image under that option.
- The image was smoke-tested on one Docker host only.

## Licensing

KeysGateway is source-available, not open source. It is offered under the PolyForm Noncommercial License 1.0.0, the
PolyForm Free Trial License 1.0.0 (evaluation for less than 32 consecutive days), or a commercial license from Allied Bits
Ltd., which is required for any other use, in particular commercial deployment. See `LICENSE.md`. Third-party components
are listed in `THIRD-PARTY-NOTICES.md`.
