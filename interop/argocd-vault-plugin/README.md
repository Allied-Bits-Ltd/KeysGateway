# Argo CD Vault Plugin end-to-end test

`run-e2e.sh` runs the real `KeysGateway.Server` on this machine and `argocd-vault-plugin` in Docker with a static Vault
token (`AVP_AUTH_TYPE=token`) and KV v2 (`AVP_KV_VERSION=2`). The plugin's command line (`generate`) is what Argo CD runs
as a config management plugin; **Argo CD itself and a Kubernetes cluster were not used.** Each run creates a fresh PKI,
token, pepper and development key, and scans the gateway log for them at the end.

The `Dockerfile` builds the plugin from the tagged source (`go install github.com/argoproj-labs/argocd-vault-plugin@v1.18.1`
in the `golang` image; the module download is the only download).

## What it checks (17 checks)

| Area | Checks |
|---|---|
| Annotation path | `avp.kubernetes.io/path: kv/data/app` and `<username>`, `<password>` placeholders are replaced by the latest KV version |
| Inline placeholders | `<path:kv/data/app#password#1>` reads a pinned old version; `<path:kv/data/other/db#host>` reads another path; no placeholder is left |
| Errors | a wrong token is refused with 403 |
| Hygiene | no token, pepper or development key in the gateway log |

`calls.txt` lists the Vault calls made: only `GET <mount>/data/<path>` (`kv/data/app` is read twice: the latest version and the pinned one). The
plugin made no call the gateway lacks, and no `lookup-self`.

## Run

```powershell
bash interop/argocd-vault-plugin/run-e2e.sh
```

Requirements and environment variables are as for `interop/mysql`; `KG_E2E_IMAGE` selects an existing plugin image
(default `kg-avp:e2e`, built from the `Dockerfile` on first use). Results: `last-run.txt`, `calls.txt`.
