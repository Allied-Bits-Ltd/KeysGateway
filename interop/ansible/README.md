# Ansible `community.hashi_vault` end-to-end test

`run-e2e.sh` runs the real `KeysGateway.Server` on this machine and Ansible with the `community.hashi_vault` collection
and its Python client `hvac` in Docker (`Dockerfile`: `python:3.13-slim` plus `pip install ansible hvac`; the versions
are printed at the start of the run: ansible-core 2.22.1, community.hashi_vault 7.1.0, hvac 2.4.0 when this was
written). Authentication is a static Vault token. Each run creates a fresh PKI, token, pepper and development key, and
scans the gateway log for them at the end.

## What it checks (13 checks)

| Area | Checks |
|---|---|
| Lookups | `vault_kv2_get` (secret and metadata version), `vault_read` (raw path `kv/data/app`), `vault_list` (`kv/metadata/other`), and the legacy `hashi_vault` lookup with `secret=kv/data/app:password` |
| Modules | `vault_kv2_write` writes a secret; with `read_before_write` the same data is not written again; other data creates a new version (KV version 2); `vault_kv2_delete` soft-deletes it |
| Errors | a wrong token is refused with 403 |
| Hygiene | no token, pepper or development key in the gateway log |

## Findings

- `calls.txt`: only `GET` and `POST` of `<mount>/data/<path>`, `DELETE <mount>/data/<path>`, `GET <mount>/metadata/<path>` and
  the folder listing (`GET <mount>/metadata/<folder>`, the gateway's `kv-list` operation). None was refused; no `lookup-self` call was made.
- The **modules do not read the `ANSIBLE_HASHI_VAULT_*` variables** that the lookups use; the playbook sets the
  connection options with `module_defaults`.
- `vault_kv2_write` without `read_before_write` always reports `changed` and writes a new version. HashiCorp-compatible
  servers behave the same way (checked against an OpenBao 2.7.3 dev server), so this is not a gateway difference.

## Run

```powershell
bash interop/ansible/run-e2e.sh
```

Requirements and environment variables are as for `interop/mysql`; `KG_E2E_IMAGE` selects a prebuilt image (default
`kg-ansible:e2e`, built from the `Dockerfile` on first use). Results: `last-run.txt`, `calls.txt`.
