# Spring Vault interoperability tool

A small Java program that drives the gateway's Transit endpoints with Spring Vault's `VaultTransitTemplate`, and
records how Spring Vault's session management and vault-java-driver treat `auth/token/renew-self`. It is a test tool
only: nothing here is a gateway dependency, and it is built and run in a container, so no JVM is needed on the host.

| Component | Version |
|---|---|
| Base image | `maven:3.9.11-eclipse-temurin-21@sha256:6fdc855a6ed81d288ca7ca37ac6ff5e9308b612485c0801d70b25a858c83d237` (Maven 3.9.11, Temurin JDK 21) |
| Spring Vault | `org.springframework.vault:spring-vault-core` 4.1.2 (Spring Framework 7.0.11) |
| Jackson | `tools.jackson.core:jackson-databind` 3.1.8 (Spring Vault needs Jackson 2 or 3; it is an optional dependency) |
| vault-java-driver | `com.bettercloud:vault-java-driver` 5.1.0 |

## Scenarios

`--scenario transit` (17 steps) on the mount `transit`: `createKey` (POST without a body), `getKey` (into
`VaultTransitKey`), `getKeys` (`GET keys?list=true`), `encrypt`, `decrypt`, `decrypt` with a context on a non-derived
key, `rotate`, `encrypt` and `rewrap` with a `VaultTransitContext` key version (Spring Vault sends `"key_version": "1"`,
a JSON string), `rewrap`, batch `encrypt`, `decrypt` and `rewrap`, a batch with a tampered item, a tampered ciphertext,
`configureKey` (`min_decryption_version`, then `deletion_allowed`) and `deleteKey`.

`--scenario renew` reports, step by step:

- `spring_self_lookup`: what `LoginTokenAdapter` learns from `lookup-self` (renewable, lease, type);
- `spring_default_session`: a `LifecycleAwareSessionManager` with `TokenAuthentication` (self-lookup on, as by
  default): whether it schedules a renewal, and the authentication events;
- `spring_renewToken_explicit`: `renewToken()` (POST `auth/token/renew-self`), its result and events, and whether the
  template still works afterwards;
- `spring_scheduled_renewal`: a session manager given a renewable token with a 6-second lease, so that the scheduler
  renews it; whether the template still works 8 seconds later;
- `driver_lookupSelf`, `driver_renewSelf`: vault-java-driver's `auth().lookupSelf()` and `auth().renewSelf()`.

Warnings the libraries log are reported as `log: <logger>` lines. Each step prints its name, whether it passed and a
short detail; the token, plaintexts and ciphertexts are never printed. The renew scenario records behaviour rather than
asserting it: a step fails when the library call throws, for example `renewSelf()` with a token that is not renewable,
also against Vault. So `run.sh renew` exits 1 when `renewSelf()` throws; that is expected, and the report says why.

`dotnet test` never covers Spring Vault: it needs Docker and a JVM image, so it is run by hand with `run.sh`.

## Build and run

The container needs to reach the gateway, so give it the host's LAN address (not `127.0.0.1`) and put that address in
the gateway certificate's subject alternative names. The token goes into the container through the environment; the CA
certificate is streamed in on stdin, which also works with a remote Docker engine.

```bash
docker build -t kg-spring-vault-interop:1 interop/spring-vault
export KG_VAULT_TOKEN=<a token with Create, Encrypt, Decrypt, ReadMetadata, Lifecycle and Destroy on the mount transit>
interop/spring-vault/run.sh transit gateway https://<host-ip>:8200 ca.pem
interop/spring-vault/run.sh renew gateway https://<host-ip>:8200 ca.pem
# Against a reference dev server (plain HTTP, Transit enabled with `bao secrets enable transit`):
interop/spring-vault/run.sh transit openbao http://<host-ip>:8240
```

`DOCKER` selects the docker executable and `DOCKER_CONTEXT` a remote engine; `KG_SPRING_VAULT_IMAGE` another image tag.
Remove the image afterwards (`docker image rm kg-spring-vault-interop:1`).

## Findings

Against the gateway, HashiCorp Vault 2.2.2 and OpenBao 2.7.3 dev servers:

- **Transit:** all 17 steps pass on all three. `key_version` as a JSON string is accepted; a batch with a failed item
  answers 400, which `VaultTransitTemplate` raises as an exception (it does not return per-item results then), as with
  Vault.
- **Token renewal:** the gateway's `lookup-self` reports `renewable: false` and `ttl: 0`, so Spring Vault's session
  manager never schedules a renewal. A renewal requested anyway fails in the client: the gateway answers 200 without an
  `auth` block, where Vault and OpenBao answer a token that is not renewable with 400 `lease is not renewable`. In both
  cases Spring Vault logs `Cannot renew token`, drops the token, logs in again with the same token, and keeps working.
  vault-java-driver's `renewSelf()` throws a `VaultException` in both cases. See
  [Limitations](../../docs/guide/limitations.md).
