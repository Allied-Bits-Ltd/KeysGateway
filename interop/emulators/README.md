# Cloud emulator tests

The AWS and Azure backends are tested against emulators, so their behaviour is checked against an API that behaves
like the cloud service, without cloud accounts:

| Service | Emulator | Image | License |
|---|---|---|---|
| AWS KMS, AWS Secrets Manager | moto (server mode) | `motoserver/moto:5.2.5` | Apache-2.0 |
| Azure Key Vault keys and secrets | Lowkey Vault | `nagyesta/lowkey-vault:7.4.0` | MIT |

Both are **test tools only**. They are never referenced by, linked into, or shipped with KeysGateway, and the gateway
gets no setting for custom endpoints: the endpoint override exists only in the test code.

## What runs

The same conformance tests run against every material store and key protector (`tests/Shared`):

- material stores (in-memory, SQLite, Secrets Manager, Key Vault secrets): put and get, idempotent retry, conflict,
  partition isolation, deletion window and cancel, destroyed tag, purge, listing, health;
- key protectors (KMS, Key Vault keys): wrap and unwrap, fresh ciphertext per wrap, context binding, tampering,
  health;
- KEK safety: a disabled KMS key or one pending deletion, and a disabled Key Vault key, make the backend unsafe;
- TLS: the Key Vault client trusts only the emulator's test CA (host name still checked); a client that trusts
  another CA is refused.

## Running

```bash
bash interop/emulators/run-emulators.sh start
. .emulators/env.sh
dotnet test --project tests/KeysGateway.Backends.Aws.Tests
dotnet test --project tests/KeysGateway.Backends.Azure.Tests
bash interop/emulators/run-emulators.sh stop
```

With a Docker engine on another machine, set `DOCKER_CONTEXT` (or `DOCKER_HOST`) and `KG_EMU_HOST` to the host
whose published ports are reachable from here. Without the environment from `env.sh` the emulator tests are skipped;
CI sets `KEYSGATEWAY_REQUIRE_EMULATORS=1`, which turns a missing emulator into a failure.

The script creates a throw-away test CA and a server certificate for Lowkey Vault in `.emulators/` (ignored by git),
and two vaults: a purgeable one for secrets and a purge-protected one for the key-encryption key, which the key
protector requires.

## Differences from the real services

These are emulator behaviours; the tests work around them, and the live cloud runs check the real behaviour:

- moto accepts only the bare key ID, not the key ARN, in `DisableKey`, `EnableKey` and `ScheduleKeyDeletion`. The
  gateway itself uses the ARN.
- moto removes a force-deleted secret at once. Real Secrets Manager deletes it asynchronously, and `RestoreSecret` can
  bring it back meanwhile; the store marks a record before purging it so that a restored copy is purged again (unit
  tests cover this with the fake client, and the live tests against real AWS).
- moto applies KMS key state changes at once. Real KMS is eventually consistent: after disabling a key or scheduling
  its deletion, `DescribeKey` and `Decrypt` showed the old state for up to about a minute in the live tests.
- Lowkey Vault runs `unwrapKey` through its decrypt routine and requires the key's `decrypt` operation; real Key Vault
  needs only `wrapKey` and `unwrapKey`. The test KEK is given both.
- Lowkey Vault answers a failed RSA-OAEP unwrap (tampered key) with HTTP 500, which the gateway reports as an
  unavailable backend; real Key Vault answers 400, reported as a cryptographic failure.
- Lowkey Vault's built-in vaults are purge-protected and answer a purge with HTTP 500 (real Key Vault: 403); the script
  creates its own vaults instead.
