# Transit reference comparison and known-answer vectors

`transit_compare.py` sends one suite of Transit requests (`suite.json`) to HashiCorp Vault, OpenBao and the gateway and
compares their answers. It also records the known-answer vectors in
`tests/KeysGateway.Core.Tests/Fixtures/transit-vectors.json` and checks the reverse direction. Test tool only; it needs
`requests` (the `interop\vault-clients\.venv` of the KV interop tests has it).

## The suite

`suite.json` covers every Transit endpoint the gateway serves: key create (POST and PUT, existing key, unsupported
settings), read, list, config (every version rule), rotate, delete (with and without `deletion_allowed`), encrypt,
decrypt, rewrap and datakey, single and batch. It includes every error case: missing keys, malformed, truncated and
tampered ciphertext, Base64 errors with their offsets, versions that are too old, too new or negative, partial and total
batch failures with and without `partial_failure_response_code`, an encrypt to a missing key with a token that may not
create keys, and `sys/mounts`, `sys/internal/ui/mounts` and `auth/token/renew-self`.

For each case the result file records the HTTP status, the error and warning texts, and the shape of the response: field
names and JSON types, recursively. Values (keys, plaintext, ciphertext, tokens) are never recorded. Key names get a
per-run prefix, written as `{p}` in the texts so that results compare.

## Run

Tokens are passed in the environment, never on the command line: `KG_TRANSIT_TOKEN` may create, configure, rotate and
delete keys on the mount `transit`; `KG_TRANSIT_NOCREATE_TOKEN` may only encrypt, decrypt and read keys (Vault policy:
`update` on `transit/encrypt/*` and `transit/decrypt/*`, `read` on `transit/keys/*`; gateway permissions: `Encrypt`,
`Decrypt`, `ReadMetadata`).

```powershell
$py = "interop\vault-clients\.venv\Scripts\python.exe"
# Reference dev servers: see ..\openbao-dev.ps1; then enable the engine with `bao secrets enable transit`.
& $py -I interop\vault-clients\transit-compare\transit_compare.py run --addr http://127.0.0.1:8250 --name vault --out vault.json
& $py -I interop\vault-clients\transit-compare\transit_compare.py run --addr http://127.0.0.1:8260 --name openbao --out openbao.json
& $py -I interop\vault-clients\transit-compare\transit_compare.py run --addr https://127.0.0.1:8200 --cacert ca.pem --name gateway --out gateway.json
& $py -I interop\vault-clients\transit-compare\transit_compare.py diff vault.json openbao.json gateway.json --ignore mount_type --table
```

`diff` without `--table` lists, per differing case, each target's status and texts and the shape differences.
`--ignore` leaves a field out of the shape comparison (OpenBao has no `mount_type`).

## Known-answer vectors

```powershell
# On each reference server: an exportable test-only key, five encryptions (0, 1, 16, 32 and 1000 bytes), one export.
& $py -I interop\vault-clients\transit-compare\transit_compare.py vectors --addr http://127.0.0.1:8260 --name openbao --out openbao-vectors.json
# The reverse direction: TransitVectorTests writes the gateway's ciphertexts under the same keys ...
$env:KEYSGATEWAY_TRANSIT_VECTOR_OUT = "$PWD\gateway-ciphertexts.json"
dotnet test --project tests\KeysGateway.Core.Tests -- --filter-class "*TransitVectorTests"
# ... and the reference server imports each key with the CLI's `transit import` and decrypts them.
& $py -I interop\vault-clients\transit-compare\transit_compare.py reverse --addr http://127.0.0.1:8260 --cli $env:LOCALAPPDATA\Programs\openbao\bao.exe --gateway-ciphertexts gateway-ciphertexts.json
```

The gateway's ciphertext file names each key only by its `source`; `reverse` reads the key itself from the fixture
(`--fixture` points it at another file).

The fixture combines the `vectors` output of both servers. Its keys are throw-away test keys, marked as such; never use
them for anything else.

## Findings

Run against Vault 2.2.2 and OpenBao 2.7.3. The gateway now matches both in:

- **Create** answers 200 with the key's information (not 204), also for a key that exists.
- **Key information** lists only the versions from `min_decryption_version` up (older versions are archived).
- **Encrypt to a missing key** with a token that may not create keys: 403 `permission denied` (the request is a create).
- **Base64**: line breaks inside Base64 are skipped, other white space is an error; plaintext and context errors are the
  decoder's `illegal base64 data at input byte N`.
- **Ciphertext**: `invalid ciphertext: version is too new`; a payload shorter than a nonce is `invalid ciphertext length`.
- **Errors with Vault's texts**: `unknown key type ...`, `convergent encryption requires derivation to be enabled`,
  `key_size is not valid for algorithm ...`, `invalid bit length` (also for `bits: 0`), `key not found` (rotate),
  `no existing key named ... could be found` (config, checked before the settings), the config version rules, and
  `error deleting policy <name>: ...` (delete).
- **Batches**: a failed decrypt item has `"plaintext": ""`; a rewrap batch answers 200 whatever its items; a context in
  some items only is refused with `context should be set either in all the request blocks or in none`.
- **Routing**: LIST on any path but `keys` is 404 `unsupported path`; `datakey/<other>/<name>` is 400; `GET
  auth/token/renew-self` is 405.

The remaining differences are deliberate and listed in [Limitations](../../../docs/guide/limitations.md).
