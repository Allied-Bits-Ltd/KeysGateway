using System.Diagnostics;
using System.Globalization;

using Azure;
using Azure.Security.KeyVault.Secrets;

using KeysGateway.Storage;

namespace KeysGateway.Backends.Azure.Tests;

/// <summary>
/// How real Key Vault answers for a disabled secret (opt-in, see <see cref="AzureLive"/>).
/// The store recognizes a disabled secret by the inner error code <c>SecretDisabled</c> of a 403 answer, not by
/// the message text. This test confirms the code against the service and writes the observed status and codes to the
/// test output.
/// </summary>
public sealed class AzureSecretsLiveSafetyTests
{
    private static readonly TimeSpan PropagationLimit = TimeSpan.FromMinutes(1);

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task A_disabled_secret_is_recognized_by_its_error_code_and_can_still_be_deleted()
    {
        if (AzureLive.StoreSkipReason is { } reason)
        {
            Assert.Skip(reason);
        }

        AzureKeyVaultSecretsMaterialStore store = new(
            new AzureKeyVaultSecretsStoreOptions { VaultUri = AzureLive.VaultUri!, Prefix = AzureLive.Prefix, OperationTimeout = TimeSpan.FromSeconds(30) },
            AzureLive.Credential);
        SecretClient secrets = AzureLive.Secrets();
        MaterialPartition partition = new(NamespaceId.Parse("it-disabled"));
        MaterialRecordId id = MaterialRecordId.New();
        string name = $"{AzureLive.Prefix}-it-disabled-{id.Value}";
        await store.PutAsync(partition, id, new ProtectedRecord(1, new byte[] { 1, 2, 3 }), Ct);
        try
        {
            KeyVaultSecret secret = await secrets.GetSecretAsync(name, cancellationToken: Ct);
            secret.Properties.Enabled = false;
            _ = await secrets.UpdateSecretPropertiesAsync(secret.Properties, Ct);

            // The raw answer of the service: what the store's detection relies on.
            RequestFailedException refused = await EventuallyRefusedAsync(secrets, name);
            string? innerCode = AzureErrors.InnerErrorCode(refused);
            Write($"GetSecret on a disabled secret: HTTP {refused.Status}, error code {refused.ErrorCode}, inner error code {innerCode}");
            Assert.Equal(403, refused.Status);
            Assert.Equal("Forbidden", refused.ErrorCode);
            Assert.Equal(AzureKeyVaultSecretsMaterialStore.DisabledSecretCode, innerCode);
            Assert.True(AzureKeyVaultSecretsMaterialStore.IsDisabledSecret(refused));

            // The store's handling of it.
            Assert.Null(await store.GetAsync(partition, id, Ct));
            StorageConflictException mark = await Assert.ThrowsAsync<StorageConflictException>(() => store.MarkDestroyedAsync(partition, id, Ct));
            Write($"MarkDestroyed on a disabled secret: conflict ({mark.Reason})");
            _ = await Assert.ThrowsAsync<StorageConflictException>(() => store.PutAsync(partition, id, new ProtectedRecord(1, new byte[] { 1, 2, 3 }), Ct));
        }
        finally
        {
            // Deleting and purging do not depend on the enabled flag; the test vault has no purge protection.
            DateTimeOffset? gone = await store.ScheduleDeletionAsync(partition, id, DeletionMode.Purge, CancellationToken.None);
            Write($"Purge of the disabled secret: reported gone at {gone?.ToString("O", CultureInfo.InvariantCulture)}");
        }
    }

    private static async Task<RequestFailedException> EventuallyRefusedAsync(SecretClient secrets, string name)
    {
        Stopwatch watch = Stopwatch.StartNew();
        while (true)
        {
            try
            {
                _ = await secrets.GetSecretAsync(name, cancellationToken: Ct);
            }
            catch (RequestFailedException ex)
            {
                Write($"disable: refused after {watch.Elapsed.TotalSeconds:F1} s");
                return ex;
            }

            Assert.True(watch.Elapsed < PropagationLimit, $"disable: GetSecret still served the secret after {PropagationLimit.TotalSeconds} s");
            await Task.Delay(TimeSpan.FromSeconds(1), Ct);
        }
    }

    private static void Write(string line) => TestContext.Current.TestOutputHelper?.WriteLine(line);
}
