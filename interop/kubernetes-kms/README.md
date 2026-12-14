# Kubernetes KMS v2 interoperability

Kubernetes encrypts Secrets at rest through a KMS v2 plugin. This run uses the community
[vault-kubernetes-kms](https://github.com/FalcoSuessgott/vault-kubernetes-kms) plugin, which wraps kube-apiserver's
DEK seeds with a Vault Transit key, against the gateway's Transit engine. These are test tools only; nothing here is a
gateway dependency, and everything runs in containers on the Docker host.

| Component | Version |
|---|---|
| vault-kubernetes-kms | `v1.4.0`, commit `a4ce7ca04aa211fefa6610dd2d695b89f9c65a32` (HashiCorp Vault Go client 1.23.0, `k8s.io/kms` 0.35.3, gRPC 1.83.0), built from source by the `Dockerfile` here |
| Build image | `golang:1.25@sha256:699337d620559a59b4a2bb298ad59611e535d2ee755a34cf2d2a98f37578dc80` (Go 1.25.14) |
| Runtime image | `gcr.io/distroless/static-debian12@sha256:6447365a6337c3732f412d1b74357b30a633831955b2bc45552b0086be907687` (the plugin's own pin) |
| kind | `v0.33.0` (`kind-linux-amd64`, SHA-256 `aee6151561422756b764a4ae28e7f44cda5af5a9eead3cc9985112b1de8d8e0d`) |
| Node image | `kindest/node:v1.37.0@sha256:a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5` (Kubernetes 1.37.0) |

## Files

- `Dockerfile`: clones the plugin at the pinned tag (and checks the commit), builds it and `kmscheck` with the plugin's
  own module versions, and puts both into one image.
- `kmscheck/main.go`: a gRPC client for the plugin's KMS v2 socket. It calls `Status`, then `Encrypt` and `Decrypt` of a
  random 32-byte value (the size of kube-apiserver's DEK seed), and checks the key ID with `-expect-key-id`. It prints
  lengths, key IDs and the key version from the ciphertext's `vault:v<N>:` header, never the data.
- `kind-config.yaml`: a one-node cluster whose API server gets the two host directories it needs later.
- `encryption-config.yaml`: Secrets encrypted with the KMS v2 provider `vault-kubernetes-kms`, `identity` as fallback.
- `run.sh`: the runs below. It runs on the Docker host, because kind and the static pod use paths there.

## What the gateway needs

A Transit mount `transit` with a key `kms` (`POST transit/keys/kms`), and a token for the plugin with `Encrypt`,
`Decrypt` and `ReadMetadata` on that mount: the plugin calls `auth/token/lookup-self` at start-up and then, per
request, `PUT transit/encrypt/kms`, `PUT transit/decrypt/kms` and `GET transit/keys/kms` (it uses `latest_version` as
the KMS key ID). The rotation step needs a second token with `Lifecycle`. The containers reach the gateway over the
LAN, so give `run.sh` the host's LAN address and put that address in the gateway certificate's subject alternative
names.

## Run

```bash
docker build -t kg-vault-kubernetes-kms:v1.4.0 interop/kubernetes-kms
export KG_VAULT_ADDR=https://<host-ip>:8200 KG_CA_FILE=<ca.pem>
export VAULT_KMS_TOKEN=<plugin token> KG_ADMIN_TOKEN=<token with Lifecycle>
interop/kubernetes-kms/run.sh grpc     # the plugin's gRPC socket, without Kubernetes
interop/kubernetes-kms/run.sh kind     # the cluster run
interop/kubernetes-kms/run.sh down     # removes the plugin container, the socket volume and the cluster
docker image rm kg-vault-kubernetes-kms:v1.4.0
```

Tokens come from the environment only. For the static pod, the plugin token goes into a manifest that `run.sh` writes
at run time to a private temporary file, copies into the node and deletes; the plugin reads its token only from a flag
or the environment, so the pod's environment carries it, in the static pod's manifest inside the node, for the life of
the throwaway cluster (`run.sh down` removes it). A run that fails removes the cluster and containers it made. The
failure traps remove them by their fixed names (`kg-kms-plugin`, `kg-kms-extract`, the volume `kg-kms-sock` and the
cluster `kg-kms`), so when a creation fails because one of that name is left from an earlier run, that leftover is
removed too. With a snap-installed Docker, set `TMPDIR` to a directory under your home (kind's `docker save` cannot write to the system `/tmp` there), and set `KUBECONFIG` to a scratch file
if kind should not add a context to `~/.kube/config`.

`run.sh grpc` starts the plugin in a container with its socket on a volume and runs `kmscheck` against it.

`run.sh kind`:

1. creates the cluster without encryption at rest, loads the plugin image, and writes a Secret `kg-before`;
2. starts the plugin as a static pod and checks its socket with `kmscheck` (key ID `1`);
3. adds `--encryption-provider-config` to the API server's manifest, as for an existing cluster, and waits for
   `/readyz/kms-providers`;
4. writes a Secret `kg-secret`, reads it back, and checks etcd: `kg-secret` starts with
   `k8s:enc:kms:v2:vault-kubernetes-kms:` and holds a DEK seed wrapped with Transit key version 1, without the
   plaintext; `kg-before` is still unencrypted;
5. rotates the key on the gateway; `kmscheck` sees key ID `2`; `kg-secret` still reads; new writes use a DEK seed
   wrapped with key version 2 once kube-apiserver has polled the plugin's status;
6. rewrites every Secret (`kubectl get secrets -A -o json | kubectl replace -f -`) and checks etcd again: both Secrets
   are KMS v2 values wrapped with key version 2, and both read back unchanged.

## Results

Against the gateway (real server over HTTPS, in-memory stores), every step passed:

| Step | Result |
|---|---|
| gRPC `Status` | `version=v2 healthz=ok key_id="1"` |
| gRPC `Encrypt` | key ID `1`, 89-byte ciphertext, key version 1 |
| gRPC `Decrypt` | 32 bytes, equal to the plaintext |
| Static pod in kind | socket answers; `Status`/`Encrypt`/`Decrypt` as above |
| Encryption enabled | `/readyz/kms-providers` ok |
| Secret round trip | `kg-secret` written and read back |
| etcd | `kg-secret`: `k8s:enc:kms:v2:vault-kubernetes-kms:`, DEK seed wrapped with key version 1, plaintext absent; `kg-before`: not encrypted |
| Rotate | `POST transit/keys/kms/rotate` 200; plugin `Status` and `Encrypt` report key ID `2`; the old Secret still reads |
| kube-apiserver picks up key ID 2 | new writes use a DEK seed wrapped with key version 2 |
| `kubectl replace` of all Secrets | both Secrets are KMS v2 values wrapped with key version 2, plaintext absent, and read back unchanged |

The plugin sends `PUT` for encrypt and decrypt and reads `latest_version` as a JSON number; the gateway answers both as
Vault does. No difference from Vault was found.
