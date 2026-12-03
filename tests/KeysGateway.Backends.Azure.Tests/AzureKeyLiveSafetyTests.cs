using System.Diagnostics;
using System.Security.Cryptography;

using Azure.Security.KeyVault.Keys;

using KeysGateway.Health;
using KeysGateway.Protection;

namespace KeysGateway.Backends.Azure.Tests;

/// <summary>
/// KEK safety, refusal mapping and rotation against a real Key Vault key (opt-in, see <see cref="AzureLive"/>). The
/// test key must be healthy as configured: enabled, wrapKey and unwrapKey permitted, in a vault with purge protection.
/// The tests that disable, delete or rotate the key also need KEYSGATEWAY_AZURE_IT_KEY_STATE_CHANGES=1; they undo the
/// disable and the delete, while a rotation leaves a new current version behind.
/// </summary>
/// <remarks>
/// A state change may take effect after a delay; the tests wait for each change (at most <see cref="PropagationLimit"/>)
/// and report how long it took.
/// </remarks>
[Collection(AzureLive.KeyCollection)]
public sealed class AzureKeyLiveSafetyTests
{
    private static readonly TimeSpan PropagationLimit = TimeSpan.FromMinutes(2);

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static ProtectionContext Context { get; } = new(NamespaceId.Parse("it"), "safety");

    [Fact]
    public async Task The_test_key_is_healthy()
    {
        if (AzureLive.KeySkipReason is { } reason)
        {
            Assert.Skip(reason);
        }

        BackendHealth health = await AzureLive.Protector().CheckHealthAsync(Ct);

        Assert.True(health.Status == BackendHealthStatus.Healthy, string.Join("; ", health.Problems));
    }

    [Fact]
    public async Task Disabled_key_is_unsafe_and_refuses_to_unwrap()
    {
        PrepareForStateChanges();
        KeyClient keys = AzureLive.Keys();
        AzureKeyVaultKeyProtector protector = AzureLive.Protector();
        byte[] dek = RandomNumberGenerator.GetBytes(32);
        WrappedKey wrapped = await protector.WrapAsync(dek, Context, Ct);

        await SetEnabledAsync(keys, false, Ct);
        try
        {
            await EventuallyAsync("disable: health unsafe", async () => (await protector.CheckHealthAsync(Ct)).Status == BackendHealthStatus.Unsafe);
            await EventuallyAsync("disable: unwrap refused", () => UnwrapIsRefusedAsync(protector, wrapped));
            await ReportWrapWhileUnsafeAsync(protector, "disabled");
        }
        finally
        {
            await SetEnabledAsync(keys, true, CancellationToken.None);
        }

        await EventuallyAsync("enable: health healthy", async () => (await protector.CheckHealthAsync(Ct)).Status == BackendHealthStatus.Healthy);
        await EventuallyAsync("enable: unwrap works", async () => !await UnwrapIsRefusedAsync(protector, wrapped));
        using KeyMaterial unwrapped = await protector.UnwrapAsync(wrapped, Context, Ct);
        Assert.True(unwrapped.FixedTimeEquals(dek));
    }

    [Fact]
    public async Task Deleted_key_is_unsafe_and_refuses_to_unwrap_until_recovered()
    {
        PrepareForStateChanges();
        KeyClient keys = AzureLive.Keys();
        AzureKeyVaultKeyProtector protector = AzureLive.Protector();
        byte[] dek = RandomNumberGenerator.GetBytes(32);
        WrappedKey wrapped = await protector.WrapAsync(dek, Context, Ct);

        // Purge protection keeps the deleted key recoverable for the vault's retention period.
        DeleteKeyOperation delete = await keys.StartDeleteKeyAsync(AzureLive.KeyName, Ct);
        try
        {
            _ = await delete.WaitForCompletionAsync(Ct);
            await EventuallyAsync("deleted: health unsafe", async () => (await protector.CheckHealthAsync(Ct)).Status == BackendHealthStatus.Unsafe);
            await EventuallyAsync("deleted: unwrap refused", () => UnwrapIsRefusedAsync(protector, wrapped));
            await ReportWrapWhileUnsafeAsync(protector, "deleted");
        }
        finally
        {
            RecoverDeletedKeyOperation recover = await keys.StartRecoverDeletedKeyAsync(AzureLive.KeyName, CancellationToken.None);
            _ = await recover.WaitForCompletionAsync(CancellationToken.None);
        }

        await EventuallyAsync("recovered: health healthy", async () => (await protector.CheckHealthAsync(Ct)).Status == BackendHealthStatus.Healthy);
        await EventuallyAsync("recovered: unwrap works", async () => !await UnwrapIsRefusedAsync(protector, wrapped));
        using KeyMaterial unwrapped = await protector.UnwrapAsync(wrapped, Context, Ct);
        Assert.True(unwrapped.FixedTimeEquals(dek));
    }

    [Fact]
    public async Task After_rotation_new_wraps_use_the_new_version_and_old_ones_still_unwrap()
    {
        PrepareForStateChanges();
        KeyClient keys = AzureLive.Keys();
        AzureKeyVaultKeyProtector protector = AzureLive.Protector();
        byte[] oldDek = RandomNumberGenerator.GetBytes(32);
        WrappedKey oldWrapped = await protector.WrapAsync(oldDek, Context, Ct);

        KeyVaultKey rotated = await keys.RotateKeyAsync(AzureLive.KeyName, Ct);
        string newVersion = rotated.Properties.Version;
        Assert.DoesNotContain(newVersion, oldWrapped.KeyId, StringComparison.Ordinal);
        TestContext.Current.TestOutputHelper?.WriteLine(
            $"rotated version: operations {string.Join(",", rotated.KeyOperations)}, size {rotated.Key.N?.Length * 8} bits");

        // The health check notices the new version; the next wrap uses it.
        await EventuallyAsync("rotation: health healthy", async () => (await protector.CheckHealthAsync(Ct)).Status == BackendHealthStatus.Healthy);
        byte[] newDek = RandomNumberGenerator.GetBytes(32);
        WrappedKey newWrapped = await protector.WrapAsync(newDek, Context, Ct);
        Assert.Contains(newVersion, newWrapped.KeyId, StringComparison.Ordinal);

        using KeyMaterial oldPlain = await protector.UnwrapAsync(oldWrapped, Context, Ct);
        using KeyMaterial newPlain = await protector.UnwrapAsync(newWrapped, Context, Ct);
        Assert.True(oldPlain.FixedTimeEquals(oldDek));
        Assert.True(newPlain.FixedTimeEquals(newDek));
    }

    private static async Task SetEnabledAsync(KeyClient keys, bool enabled, CancellationToken cancellationToken)
    {
        KeyVaultKey key = await keys.GetKeyAsync(AzureLive.KeyName, cancellationToken: cancellationToken);
        key.Properties.Enabled = enabled;
        _ = await keys.UpdateKeyPropertiesAsync(key.Properties, cancellationToken: cancellationToken);
    }

    // Wrapping RSA keys happens locally with the cached public key, so it may succeed while the key is unusable (new
    // material could then not be read until the key is usable again). Recorded, not asserted.
    private static async Task ReportWrapWhileUnsafeAsync(AzureKeyVaultKeyProtector protector, string state)
    {
        string outcome;
        try
        {
            _ = await protector.WrapAsync(RandomNumberGenerator.GetBytes(32), Context, Ct);
            outcome = "succeeded (local wrap)";
        }
        catch (CryptographicException)
        {
            outcome = "refused";
        }

        TestContext.Current.TestOutputHelper?.WriteLine($"{state}: wrap {outcome}");
    }

    // True when unwrap fails as a cryptographic refusal, false when it succeeds; any other failure (an outage) fails the test.
    private static async Task<bool> UnwrapIsRefusedAsync(AzureKeyVaultKeyProtector protector, WrappedKey wrapped)
    {
        try
        {
            using KeyMaterial unwrapped = await protector.UnwrapAsync(wrapped, Context, Ct);
            return false;
        }
        catch (CryptographicException)
        {
            return true;
        }
    }

    private static async Task EventuallyAsync(string what, Func<Task<bool>> condition)
    {
        Stopwatch watch = Stopwatch.StartNew();
        while (!await condition())
        {
            Assert.True(watch.Elapsed < PropagationLimit, $"{what}: not reached within {PropagationLimit.TotalSeconds} s");
            await Task.Delay(TimeSpan.FromSeconds(1), Ct);
        }

        TestContext.Current.TestOutputHelper?.WriteLine($"{what}: after {watch.Elapsed.TotalSeconds:F1} s");
    }

    private static void PrepareForStateChanges()
    {
        if (AzureLive.KeySkipReason is { } reason)
        {
            Assert.Skip(reason);
        }

        if (!AzureLive.AllowsKeyStateChanges)
        {
            Assert.Skip("Not executed: set KEYSGATEWAY_AZURE_IT_KEY_STATE_CHANGES=1 to let the tests disable, delete (then recover) and rotate the test key.");
        }
    }
}
