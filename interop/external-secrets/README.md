# External Secrets Operator (Vault provider, token auth): not run

**Status: not run, and no script exists.** No compatibility claim is made for the External Secrets Operator.

## Why

The External Secrets Operator (ESO) is a Kubernetes controller. It reads secrets through its custom resources
(`SecretStore`, `ExternalSecret`), so there is no command line or container that exercises the Vault provider without a
cluster. A run needs:

- a Kubernetes cluster (the repository has a kind-based precedent in `interop/kubernetes-kms`, which runs on the Docker
  host);
- the ESO controller images (from `ghcr.io`, not Docker Hub) and its custom resource definitions, installed with its Helm
  chart or release manifests. That is a download of new tools beyond standard Docker Hub images and was not approved for
  this work.

## What to expect (not verified)

Nothing about ESO's Vault calls has been observed. From its documentation, the `token` auth method of the Vault provider
reads `<mount>/data/<path>` (KV v2) with the token from a Kubernetes Secret. The same pattern is covered by the
other static-token KV v2 readers that were run (`interop/terraform`, `interop/consul-template`, `interop/ansible`,
`interop/argocd-vault-plugin`), so no gateway gap is expected, but that is an expectation, not a result.

## To run it later

A script in the style of `interop/kubernetes-kms/run.sh`: kind cluster on the Docker host, install ESO, a `SecretStore`
with `provider.vault` (`server`, `path`, `version: v2`, `caBundle`, `auth.tokenSecretRef`), an `ExternalSecret`, and
checks that the synced Kubernetes Secret has the value and follows a new KV version at the next `refreshInterval`. Record
the Vault calls from the gateway log (`vault_calls` in `interop/common/e2e-lib.sh`).
