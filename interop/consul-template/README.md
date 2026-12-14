# consul-template end-to-end test

`run-e2e.sh` runs the real `KeysGateway.Server` on this machine and consul-template (`hashicorp/consul-template:0.41`)
in Docker. consul-template authenticates with a static Vault token and renders KV v2 secrets into files. It needs no
Consul server for Vault secrets. Each run creates a fresh PKI, token, pepper and development key, and scans the
gateway log for them at the end.

## What it checks (20 checks)

| Area | Checks |
|---|---|
| Render once (`-once`) | a template reads `kv/data/app` (user, password, KV version) and another lists `kv/metadata/other/`; the rendered files are correct |
| Errors | a wrong token is refused with 403 |
| Daemon mode | a new KV version of `kv/app` is rendered (password and version 2) within 60 seconds (`default_lease_duration = 3s`) |
| Hygiene | no token, pepper or development key in the gateway log |

## Findings

`calls.txt` lists every call. consul-template made nothing the gateway lacks:

- `GET <mount>/data/<path>` for secrets, and the folder listing (`GET <mount>/metadata/<folder>`, the gateway's `kv-list` operation);
- `GET sys/internal/ui/mounts/<path>` before each read, to see whether the mount is KV v2 (implemented);
- `PUT auth/token/renew-self` (implemented; the gateway answers it without renewing anything, because tokens are
  configured and never expire). consul-template calls it for its token (default `renew_token`).

## Run

```powershell
bash interop/consul-template/run-e2e.sh
```

Requirements and environment variables are as for `interop/mysql`; `KG_E2E_IMAGE` selects the consul-template image.
Results: `last-run.txt`, `calls.txt`.
