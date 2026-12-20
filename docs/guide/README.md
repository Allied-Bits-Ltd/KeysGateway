![KeysGateway logo](images/keysgateway.png)

# KeysGateway user guide

This guide is for people who deploy, configure and operate KeysGateway, and for people who connect clients to it.

| Page | Read it when you want to |
|---|---|
| [Concepts](concepts.md) | understand namespaces, principals, envelope encryption, the metadata/material split and the root key |
| [Deployment](deployment.md) | compare the deployment methods, run the server as a service or a container, prepare certificates and cloud permissions |
| [Installation](installation.md) | install the XCOPY package, the Windows installer or the Linux packages, and upgrade or remove them |
| [Building the packages](building.md) | build, sign and test the release packages yourself |
| [Live cloud tests](testing.md) | run the opt-in tests against real Azure Key Vault |
| [Configuration reference](configuration.md) | look up a setting, its default, its validation and whether it reloads |
| [Security](security.md) | understand the trust boundaries and harden a production deployment |
| [Clients](clients.md) | connect pg_tde, another KMIP client or a Vault client |
| [Operations](operations.md) | monitor health and metrics, read audit events, reload, back up, check and rebuild |
| [Command-line reference](cli.md) | run `pepper create`, `token create`, `kmip-credential create` and the `admin` commands |
| [Troubleshooting](troubleshooting.md) | find the cause of an error message or a failing client |
| [Localization](localization.md) | choose the language of the messages, or add a translation |
| [Limitations](limitations.md) | check what is not supported or not yet verified |

## A first deployment, step by step

1. Read [Concepts](concepts.md), at least the parts on namespaces and backends.
2. Choose a backend (AWS, Azure or local SQLite) and a metadata store, and prepare the cloud permissions
   ([Deployment](deployment.md)). Choose how to install it: the Windows installer, the Linux packages, the XCOPY package
   or the container ([Installation](installation.md)), and [verify the download](security.md#verifying-a-download).
3. Create the TLS certificates, the token pepper and the client credentials ([Deployment](deployment.md),
   [Command-line reference](cli.md)).
4. Write the configuration ([Configuration reference](configuration.md)).
5. Start the server, then pin the root key: copy the check value from the log or `admin check` into
   `Namespaces:<id>:RootKeyCheck` ([Operations](operations.md)).
6. Connect the clients ([Clients](clients.md)).
7. Work through the [security checklist](security.md) and set up monitoring and backups ([Operations](operations.md)).
