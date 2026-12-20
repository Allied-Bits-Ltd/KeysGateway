# Live cloud tests

The AWS and Azure backends have opt-in tests against the real services. They are skipped unless their environment
variables are set, so `dotnet test` without them never touches a cloud account. This page describes the Azure tests;
use test resources that nothing else uses, never a production vault.

## Azure

### Environment variables

| Variable | Used by | Value |
|---|---|---|
| `KEYSGATEWAY_AZURE_IT_VAULT_URI` | the secrets store tests (`AzureSecretsLiveConformanceTests`, `AzureSecretsLiveSafetyTests`) | `https://<test-vault>.vault.azure.net/` of a vault **without** purge protection that nothing else uses; the tests create, disable and purge secrets named `kgit-*` |
| `KEYSGATEWAY_AZURE_IT_KEY_ID` | the key tests (`AzureKeyLiveConformanceTests`, `AzureKeyLiveSafetyTests`) | the **versionless** identifier `https://<kek-vault>.vault.azure.net/keys/<kek-name>` of an RSA test key with `wrapKey` and `unwrapKey`, in a vault **with** purge protection |
| `KEYSGATEWAY_AZURE_IT_KEY_STATE_CHANGES` | the key tests that disable, delete (then recover) and rotate the key | `1` to allow them; a rotation leaves a new current version behind |
| `KEYSGATEWAY_AZURE_IT_CREDENTIAL` | all | the credential kind; default `AzureCli`, the identity of `az login` |

### Resources and roles

- A resource group, and two vaults with Azure RBAC authorization:
  - the secrets vault, purge protection off (the default), soft-delete retention 7 days;
  - the KEK vault, purge protection on, with an RSA key (`az keyvault key create --kty RSA --size 3072 --ops wrapKey unwrapKey`).
- Role assignments for the identity that runs the tests, scoped to each vault:
  - secrets vault: **Key Vault Secrets Officer** (get, set, update, delete, recover and purge secrets);
  - KEK vault: **Key Vault Crypto User** (wrap, unwrap, read the key) and, for the state-change tests, **Key Vault
    Crypto Officer** (update, delete, recover and rotate the key).
- To create role assignments you need Owner or User Access Administrator on the resource group. Assignments can take
  a few minutes to apply.

```bash
az login
RG=kg-it LOC=westeurope SECRETS=kgit-secrets-$RANDOM KEKS=kgit-keks-$RANDOM
az group create -n $RG -l $LOC
az keyvault create -n $SECRETS -g $RG -l $LOC --enable-rbac-authorization true --retention-days 7
az keyvault create -n $KEKS -g $RG -l $LOC --enable-rbac-authorization true --retention-days 7 --enable-purge-protection true
ME=$(az ad signed-in-user show --query id -o tsv)
az role assignment create --assignee $ME --role "Key Vault Secrets Officer" --scope $(az keyvault show -n $SECRETS --query id -o tsv)
az role assignment create --assignee $ME --role "Key Vault Crypto Officer" --scope $(az keyvault show -n $KEKS --query id -o tsv)
az role assignment create --assignee $ME --role "Key Vault Crypto User" --scope $(az keyvault show -n $KEKS --query id -o tsv)
az keyvault key create --vault-name $KEKS -n kek --kty RSA --size 3072 --ops wrapKey unwrapKey
```

### Running

```bash
export KEYSGATEWAY_AZURE_IT_VAULT_URI=https://$SECRETS.vault.azure.net/
export KEYSGATEWAY_AZURE_IT_KEY_ID=https://$KEKS.vault.azure.net/keys/kek
dotnet test --project tests/KeysGateway.Backends.Azure.Tests
```

In PowerShell, set the variables with `$env:KEYSGATEWAY_AZURE_IT_VAULT_URI = "https://<test-vault>.vault.azure.net/"`.
Add `KEYSGATEWAY_AZURE_IT_KEY_STATE_CHANGES=1` to run the tests that change the key's state.

### Confirming how Key Vault reports a disabled secret

The secrets store recognizes a disabled secret by Key Vault's answer to `GetSecret`: HTTP 403, error code
`Forbidden`, inner error code `SecretDisabled` (`error.innererror.code` in the response body). The message text is
not used: other 403 answers, such as "public network access is disabled", contain the same word. A 403 without that
inner code is treated as access denied, so the gateway refuses the operation rather than reporting the record as
disabled or gone.

To confirm the codes against a real vault, run the live test with the secrets vault set:

```bash
dotnet test --project tests/KeysGateway.Backends.Azure.Tests -- --filter-class "*AzureSecretsLiveSafetyTests" --show-live-output on
```

It stores a record, disables its secret with `UpdateSecretProperties`, reads it directly with the SDK, and then
through the store. The test passes, and its output shows:

```text
GetSecret on a disabled secret: HTTP 403, error code Forbidden, inner error code SecretDisabled
MarkDestroyed on a disabled secret: conflict (Refused)
Purge of the disabled secret: reported gone at <time>
```

A failure on `Assert.Equal(AzureKeyVaultSecretsMaterialStore.DisabledSecretCode, innerCode)` means Key Vault answers
with another inner code (the output line shows which one); report it, with the line, to the maintainers.

The same answer can be seen without the test, with the Azure CLI:

```bash
az keyvault secret set --vault-name $SECRETS -n kgit-probe --value probe
az keyvault secret set-attributes --vault-name $SECRETS -n kgit-probe --enabled false
az rest --method get --resource https://vault.azure.net \
  --url "https://$SECRETS.vault.azure.net/secrets/kgit-probe?api-version=7.4"
# expected: Forbidden({"error":{"code":"Forbidden","message":"Operation get is not allowed on a disabled secret.","innererror":{"code":"SecretDisabled"}}})
az keyvault secret delete --vault-name $SECRETS -n kgit-probe
az keyvault secret purge --vault-name $SECRETS -n kgit-probe
```

A purge refused by purge protection does not depend on any code: every 403 on purge is reported as refused, and the
record as recoverable until the vault's purge date (event 8120). To see that answer, repeat the last four commands in
the KEK vault (purge protection on, with **Key Vault Secrets Officer** assigned there for the duration); the purge
fails with HTTP 403, and the secret stays deleted until the retention period ends.

### Cleaning up

```bash
az group delete -n $RG
```

The KEK vault has purge protection, so its name stays reserved, and its key recoverable, until the retention period
ends.
