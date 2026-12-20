# Terraform Vault provider end-to-end test

`run-e2e.sh` runs the real `KeysGateway.Server` on this machine and Terraform (`hashicorp/terraform:1.13`) in Docker.
The `hashicorp/vault` provider is configured with a static token and `skip_child_token = true`. Each run creates a fresh
PKI, token, pepper and development key, and scans the gateway log for them at the end. Shared helpers are in
`../common/e2e-lib.sh`.

`terraform init` downloads the provider from the Terraform registry (a test tool inside the container; nothing is installed
on the host or added to the gateway).

## What it checks (20 checks)

| Area | Checks |
|---|---|
| Read | the `vault_kv_secret_v2` data source reads `kv/app` through the gateway; its value is used in an output |
| Write | the `vault_kv_secret_v2` resource writes `kv/written-by-terraform` (KV version 1); the gateway returns it |
| Plan | a second plan has no changes (the provider reads the secret back and it matches) |
| Change | an apply with a changed value writes KV version 2 |
| Destroy | `terraform destroy` deletes the secret (a soft delete); the gateway no longer returns it |
| Errors | a wrong token is refused with 403; with the provider's default (`skip_child_token = false`) the provider fails, because it asks for a child token with `POST auth/token/create` |
| Hygiene | no token, pepper or development key in the gateway log |

`calls.txt` lists the Vault calls the provider made and every request the gateway refused (see "Findings").

## Findings

- **`skip_child_token = true` is required.** By default the provider creates a limited child token
  (`POST /v1/auth/token/create`). The gateway has no token creation: the request is refused with 403 and the provider
  stops with "failed to create limited child token". This is a documented limit (static tokens only), not a bug.
- **The token needs `ModifyAttributes`.** After each KV write the provider also writes the secret's metadata
  (`PUT kv/metadata/<name>`). Without `ModifyAttributes` that call is refused with 403 and the apply fails, although the
  data was written. The test token has `DatabaseClient`, `Lifecycle` and `ModifyAttributes`.
- The provider calls `GET auth/token/lookup-self` (implemented) each time it is configured (8 times in one run); it made no other
  call that the gateway lacks. Every call in `calls.txt` other than the child-token request succeeded.
- The data source `vault_kv_secret_v2` is marked deprecated in favour of an ephemeral resource in this provider
  version. It works with the gateway; the ephemeral resource was not tested.

## Run

```powershell
bash interop/terraform/run-e2e.sh
```

Requirements and environment variables are as for `interop/mysql` (a Docker CLI that reaches this machine, `openssl`,
`curl`, a built `KeysGateway.Server`); `KG_E2E_IMAGE` selects the Terraform image. Results: `last-run.txt`, `calls.txt`.
The gateway runs in Development mode with the SQLite material store and the development key protector.
