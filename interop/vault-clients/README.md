# Vault client interoperability

Real Vault clients run one KV v2 scenario against the gateway's Vault-compatible API over HTTPS. Every client also
passes the same scenario against reference HashiCorp Vault 2.2.2 and OpenBao 2.7.3 dev servers, so the scenario reflects
real Vault behaviour, not the gateway's assumptions. These are test tools only; none of them is a gateway dependency.

| Client | Driver | Version tested |
|---|---|---|
| HashiCorp `vault` CLI | `bao_cli_interop.py --bao <vault.exe>` (the two CLIs share their commands) | Vault 2.2.2 |
| OpenBao `bao` CLI | `bao_cli_interop.py` (runs `bao kv ...`, `bao read`, `bao token lookup`, `bao status`) | OpenBao 2.7.3 |
| hvac (Python) | `hvac_interop.py` | hvac 2.4.0 |
| VaultSharp (.NET) | `interop/vaultsharp` console tool | VaultSharp 1.17.5.1 |

The Transit engine has its own reference comparison and known-answer vectors: see
[transit-compare](transit-compare/README.md).

## The scenario (21 steps)

| Steps | What they cover |
|---|---|
| `health`, `seal_status`, `lookup_self`, `mount_info` | `sys/health`; `sys/seal-status` (the CLIs' `status` also reads `sys/leader`); `auth/token/lookup-self`; `sys/mounts/secret` (KV v2 detection) |
| `create_cas0`, `read`, `cas_conflict_refused`, `update_cas1`, `read_version_1` | writes with check-and-set, reads by version |
| `patch` | the CLI and VaultSharp send HTTP PATCH (merge patch); hvac reads and rewrites with CAS |
| `list`, `metadata` | LIST on metadata, version metadata |
| `soft_delete_latest`, `undelete`, `delete_versions`, `destroy_versions` | KV v2 version lifecycle |
| `config`, `delete_metadata` | mount configuration; delete the secret with all versions |
| `scoped_token_denied`, `bad_token_denied` | a token limited to another mount; an unknown token |
| `write_once_mount` (gateway only) | the gateway's write-once mount refuses a second write |

Steps report only their name, pass/fail and a short, non-secret detail. Tokens are passed in the environment
(`KG_VAULT_TOKEN`, `KG_VAULT_SCOPED_TOKEN`), never on a command line.

## Response diff

`response_diff.py` sends 34 raw requests (the supported endpoint set, including error cases) to the gateway and to a
reference server, OpenBao or HashiCorp Vault (`--reference-name`), and compares status codes, JSON structure (keys and
value types) and the values clients act on. Every difference must be listed, with a reason, in `diff-allowlist.json`
(entries can be limited to one reference); anything else fails the run. Error message wording is reported as a note only.
The only accepted status difference: Vault 2.2.2 answers malformed JSON with 500, where OpenBao and the gateway answer 400.

## Setup

```powershell
# bao CLI: OpenBao release zip (checksum-verified), extracted to %LOCALAPPDATA%\Programs\openbao
# vault CLI: HashiCorp release zip from releases.hashicorp.com (checksum-verified), extracted to %LOCALAPPDATA%\Programs\vault
python -m venv interop\vault-clients\.venv
interop\vault-clients\.venv\Scripts\python.exe -m pip install --only-binary=:all: hvac==2.4.0
dotnet build interop\vaultsharp\VaultSharpInterop.csproj -o interop\vaultsharp\bin
```

## Run

Through the test suite. Each case starts the Vault API over HTTPS with a fresh test PKI; the diff also starts its own
reference dev server (OpenBao and Vault):

```powershell
$env:KEYSGATEWAY_VAULT_PYTHON = "$PWD\interop\vault-clients\.venv\Scripts\python.exe"
$env:KEYSGATEWAY_BAO = "$env:LOCALAPPDATA\Programs\openbao\bao.exe"
$env:KEYSGATEWAY_VAULT = "$env:LOCALAPPDATA\Programs\vault\vault.exe"
$env:KEYSGATEWAY_VAULTSHARP_CLIENT = "$PWD\interop\vaultsharp\bin\VaultSharpInterop.exe"
dotnet test --project tests\KeysGateway.Vault.Tests -- --filter-class "*VaultClientInteropTests"
```

`KEYSGATEWAY_INTEROP_REPORT_DIR` saves each run's JSON lines. Without the variables, the cases are reported as skipped.

Against the reference server directly:

```powershell
. interop\vault-clients\openbao-dev.ps1          # OpenBao dev on 127.0.0.1:8210; sets KG_OPENBAO_*
# or: . interop\vault-clients\openbao-dev.ps1 -Port 8230 -Bao "$env:LOCALAPPDATA\Programs\vault\vault.exe"
$env:KG_VAULT_TOKEN = $env:KG_OPENBAO_TOKEN; $env:KG_VAULT_SCOPED_TOKEN = $env:KG_OPENBAO_SCOPED_TOKEN
interop\vault-clients\.venv\Scripts\python.exe -I interop\vault-clients\hvac_interop.py --addr $env:KG_OPENBAO_ADDR --target openbao
Stop-Process -Id $env:KG_OPENBAO_PID
```

## Findings

- **CLI preflight:** `bao kv` first reads `sys/internal/ui/mounts/<path>`. OpenBao answers 403 for any path the token
  cannot use, existing or not; the gateway answered 400 "No secret engine mount", so the CLI showed the wrong error for
  a token limited to other mounts. Fixed. `sys/mounts/<path>` keeps 400 for an unknown mount, as Vault (pg_tde relies on
  it).
- **`oldest_version`:** the gateway reported 1 for a new secret; Vault reports 0 until versions are pruned by
  `max_versions`. Fixed.
- **Mount info shape:** `sys/mounts/<path>` now copies every mount field to the top level, as Vault's responses
  do; `sys/internal/ui/mounts/<path>` no longer copies `type` and `options` there (OpenBao does not).
- **Health and lookup-self:** added `replication_performance_mode` / `replication_dr_mode` ("disabled") and the
  truthful static token fields (`num_uses` 0, `explicit_max_ttl` 0, `creation_ttl` 0, `expire_time` null,
  `orphan` true, `meta` null). Token id, accessor, entity and times are not reported: tokens are configured, and only
  their hashes are stored.
- **`vault status` / `bao status`:** both CLIs read `sys/seal-status` and then `sys/leader`; the gateway had neither.
  Both are now answered, unauthenticated as in Vault, with only true facts: initialized, unsealed, no key shares
  (`t`/`n` 0), seal type `keysgateway` (never `shamir`), and not an HA cluster.
- **`mount_type`:** confirmed against HashiCorp Vault 2.2.2 (OpenBao omits it): `kv` on KV responses, `token` on
  lookup-self, `system` on `sys/mounts`, empty on the UI mounts endpoint. The gateway now matches all four.
- **Not implemented (accepted in the diff):** Vault's actor attribution in metadata (`created_by`, `deleted_by`,
  `last_updated_by`). The gateway's log records the principal for KV reads, writes and metadata deletion, not in responses.
