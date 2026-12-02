using System.Diagnostics;
using System.Security.Cryptography;

using Amazon.KeyManagementService;
using Amazon.KeyManagementService.Model;

using KeysGateway.Health;
using KeysGateway.Protection;

namespace KeysGateway.Backends.Aws.Tests;

/// <summary>
/// KEK safety and refusal mapping against real KMS: a disabled key or one pending deletion is reported unsafe, and
/// unwrapping with it is a cryptographic failure, not an outage. These tests change the test key's state and restore
/// it, so they also need KEYSGATEWAY_AWS_IT_KEY_STATE_CHANGES=1 (see <see cref="AwsLive"/>).
/// </summary>
/// <remarks>
/// KMS is eventually consistent: a state change reaches <c>DescribeKey</c> and <c>Decrypt</c> after a short delay, during
/// which the old state still applies. The tests wait for each change (at most <see cref="PropagationLimit"/>) and report
/// how long it took.
/// </remarks>
[Collection(AwsLive.KeyCollection)]
public sealed class AwsKmsLiveSafetyTests
{
    private static readonly TimeSpan PropagationLimit = TimeSpan.FromMinutes(2);

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Disabled_key_is_unsafe_and_refuses_to_unwrap()
    {
        string keyArn = await PrepareAsync();
        using AmazonKeyManagementServiceClient kms = AwsLive.Kms();
        using AwsKmsKeyProtector protector = new(new AwsKmsProtectorOptions { Region = AwsLive.Region!, KeyId = AwsLive.KmsKeyId! });
        ProtectionContext context = new(NamespaceId.Parse("it"), "safety");
        byte[] dek = RandomNumberGenerator.GetBytes(32);
        WrappedKey wrapped = await protector.WrapAsync(dek, context, Ct);

        await kms.DisableKeyAsync(new DisableKeyRequest { KeyId = keyArn }, Ct);
        try
        {
            await EventuallyAsync("disable: health unsafe", async () => (await protector.CheckHealthAsync(Ct)).Status == BackendHealthStatus.Unsafe);
            await EventuallyAsync("disable: unwrap refused", () => UnwrapIsRefusedAsync(protector, wrapped, context));
        }
        finally
        {
            await kms.EnableKeyAsync(new EnableKeyRequest { KeyId = keyArn }, CancellationToken.None);
        }

        await EventuallyAsync("enable: health healthy", async () => (await protector.CheckHealthAsync(Ct)).Status == BackendHealthStatus.Healthy);
        await EventuallyAsync("enable: unwrap works", async () => !await UnwrapIsRefusedAsync(protector, wrapped, context));
        using KeyMaterial unwrapped = await protector.UnwrapAsync(wrapped, context, Ct);
        Assert.True(unwrapped.FixedTimeEquals(dek));
    }

    [Fact]
    public async Task Key_pending_deletion_is_unsafe_and_refuses_to_unwrap()
    {
        string keyArn = await PrepareAsync();
        using AmazonKeyManagementServiceClient kms = AwsLive.Kms();
        using AwsKmsKeyProtector protector = new(new AwsKmsProtectorOptions { Region = AwsLive.Region!, KeyId = AwsLive.KmsKeyId! });
        ProtectionContext context = new(NamespaceId.Parse("it"), "safety");
        WrappedKey wrapped = await protector.WrapAsync(RandomNumberGenerator.GetBytes(32), context, Ct);

        await kms.ScheduleKeyDeletionAsync(new ScheduleKeyDeletionRequest { KeyId = keyArn, PendingWindowInDays = 7 }, Ct);
        try
        {
            await EventuallyAsync("pending deletion: health unsafe", async () => (await protector.CheckHealthAsync(Ct)).Status == BackendHealthStatus.Unsafe);
            await EventuallyAsync("pending deletion: unwrap refused", () => UnwrapIsRefusedAsync(protector, wrapped, context));
        }
        finally
        {
            // Cancelling leaves the key disabled.
            await kms.CancelKeyDeletionAsync(new CancelKeyDeletionRequest { KeyId = keyArn }, CancellationToken.None);
            await kms.EnableKeyAsync(new EnableKeyRequest { KeyId = keyArn }, CancellationToken.None);
        }

        await EventuallyAsync("restored: health healthy", async () => (await protector.CheckHealthAsync(Ct)).Status == BackendHealthStatus.Healthy);
        await EventuallyAsync("restored: unwrap works", async () => !await UnwrapIsRefusedAsync(protector, wrapped, context));
    }

    // True when unwrap fails as a cryptographic refusal, false when it succeeds; any other failure (an outage) fails the test.
    private static async Task<bool> UnwrapIsRefusedAsync(AwsKmsKeyProtector protector, WrappedKey wrapped, ProtectionContext context)
    {
        try
        {
            using KeyMaterial unwrapped = await protector.UnwrapAsync(wrapped, context, Ct);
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

    // Skips unless the live tests and key state changes are enabled; returns the test key's ARN (DisableKey and the
    // other administrative calls do not accept an alias).
    private static async Task<string> PrepareAsync()
    {
        if (AwsLive.SkipReason is { } reason)
        {
            Assert.Skip(reason);
        }

        if (!AwsLive.AllowsKeyStateChanges)
        {
            Assert.Skip("Not executed: set KEYSGATEWAY_AWS_IT_KEY_STATE_CHANGES=1 to let the tests disable the test key and schedule its deletion (both are undone).");
        }

        using AmazonKeyManagementServiceClient kms = AwsLive.Kms();
        DescribeKeyResponse key = await kms.DescribeKeyAsync(new DescribeKeyRequest { KeyId = AwsLive.KmsKeyId }, Ct);
        return key.KeyMetadata.Arn;
    }
}
