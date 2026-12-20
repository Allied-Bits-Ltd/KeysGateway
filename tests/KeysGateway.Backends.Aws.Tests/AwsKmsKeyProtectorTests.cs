using System.Security.Cryptography;

using Amazon.KeyManagementService;
using Amazon.KeyManagementService.Model;

using KeysGateway.Health;
using KeysGateway.Protection;
using KeysGateway.Storage;

namespace KeysGateway.Backends.Aws.Tests;

public sealed class AwsKmsKeyProtectorTests : IDisposable
{
    private static readonly NamespaceId Ns = NamespaceId.Parse("pg-a");
    private static readonly ProtectionContext Ctx = new(Ns, "obj-1");

    private readonly FakeKms fake = new();

    public void Dispose() => fake.Dispose();

    private AwsKmsKeyProtector Protector(string keyId = FakeKms.Alias, TimeSpan? timeout = null)
        => new(new AwsKmsProtectorOptions { Region = "eu-central-1", KeyId = keyId, OperationTimeout = timeout ?? TimeSpan.FromSeconds(8) }, fake);

    [Fact]
    public async Task Wrap_then_unwrap_round_trips()
    {
        using AwsKmsKeyProtector protector = Protector();
        byte[] dek = RandomNumberGenerator.GetBytes(32);
        WrappedKey wrapped = await protector.WrapAsync(dek, Ctx, TestContext.Current.CancellationToken);

        Assert.Equal("aws-kms", wrapped.ProviderName);
        Assert.Equal(FakeKms.Arn, wrapped.KeyId); // the full ARN, not the alias
        Assert.Equal("SYMMETRIC_DEFAULT", wrapped.Algorithm);
        Assert.False(wrapped.Ciphertext.Span.IndexOf(dek.AsSpan(0, 16)) >= 0);

        using KeyMaterial unwrapped = await protector.UnwrapAsync(wrapped, Ctx, TestContext.Current.CancellationToken);
        Assert.True(unwrapped.FixedTimeEquals(dek));
    }

    [Fact]
    public async Task Unwrap_pins_the_key_and_passes_the_context()
    {
        using AwsKmsKeyProtector protector = Protector();
        WrappedKey wrapped = await protector.WrapAsync(RandomNumberGenerator.GetBytes(32), Ctx, TestContext.Current.CancellationToken);
        using KeyMaterial _ = await protector.UnwrapAsync(wrapped, Ctx, TestContext.Current.CancellationToken);

        DecryptRequest request = Assert.Single(fake.Decrypts);
        Assert.Equal(FakeKms.Arn, request.KeyId);
        Assert.Equal(EncryptionAlgorithmSpec.SYMMETRIC_DEFAULT, request.EncryptionAlgorithm);
        Assert.Equal("pg-a", request.EncryptionContext["kg:ns"]);
        Assert.Equal("obj-1", request.EncryptionContext["kg:purpose"]);
    }

    [Fact]
    public async Task Unwrap_zeroes_the_sdk_plaintext_buffer()
    {
        using AwsKmsKeyProtector protector = Protector();
        WrappedKey wrapped = await protector.WrapAsync(RandomNumberGenerator.GetBytes(32), Ctx, TestContext.Current.CancellationToken);
        using KeyMaterial _ = await protector.UnwrapAsync(wrapped, Ctx, TestContext.Current.CancellationToken);

        MemoryStream returned = Assert.Single(fake.ReturnedPlaintexts);
        Assert.True(returned.TryGetBuffer(out ArraySegment<byte> buffer));
        Assert.All(buffer, b => Assert.Equal(0, b));
    }

    [Theory]
    [InlineData("pg-b", "obj-1")]
    [InlineData("pg-a", "obj-2")]
    public async Task Context_mismatch_throws_cryptographic_exception(string ns, string purpose)
    {
        using AwsKmsKeyProtector protector = Protector();
        byte[] dek = RandomNumberGenerator.GetBytes(32);
        WrappedKey wrapped = await protector.WrapAsync(dek, Ctx, TestContext.Current.CancellationToken);

        CryptographicException ex = await Assert.ThrowsAsync<CryptographicException>(
            () => protector.UnwrapAsync(wrapped, new ProtectionContext(NamespaceId.Parse(ns), purpose), TestContext.Current.CancellationToken));
        Assert.Contains("InvalidCiphertext", ex.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(Convert.ToHexString(dek.AsSpan(0, 8)), ex.Message, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(Convert.ToBase64String(dek.AsSpan(0, 12)), ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Tampered_ciphertext_throws_cryptographic_exception()
    {
        using AwsKmsKeyProtector protector = Protector();
        WrappedKey wrapped = await protector.WrapAsync(RandomNumberGenerator.GetBytes(32), Ctx, TestContext.Current.CancellationToken);
        byte[] tampered = wrapped.Ciphertext.ToArray();
        tampered[^1] ^= 1;
        await Assert.ThrowsAsync<CryptographicException>(
            () => protector.UnwrapAsync(wrapped with { Ciphertext = tampered }, Ctx, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Wrapped_key_naming_another_kms_key_is_refused()
    {
        using AwsKmsKeyProtector protector = Protector();
        WrappedKey wrapped = await protector.WrapAsync(RandomNumberGenerator.GetBytes(32), Ctx, TestContext.Current.CancellationToken);
        WrappedKey other = wrapped with { KeyId = "arn:aws:kms:eu-central-1:111122223333:key/ffffffff-0000-0000-0000-000000000000" };
        await Assert.ThrowsAsync<CryptographicException>(() => protector.UnwrapAsync(other, Ctx, TestContext.Current.CancellationToken));
        Assert.Empty(fake.Decrypts); // refused by the gateway's pinning, before KMS is asked
    }

    [Fact]
    public async Task Allowed_key_arns_extend_the_pinned_set()
    {
        const string previous = "arn:aws:kms:eu-central-1:111122223333:key/ffffffff-0000-0000-0000-000000000000";
        using AwsKmsKeyProtector protector = new(new AwsKmsProtectorOptions { Region = "eu-central-1", KeyId = FakeKms.Arn, AllowedKeyArns = [previous] }, fake);
        WrappedKey wrapped = await protector.WrapAsync(RandomNumberGenerator.GetBytes(32), Ctx, TestContext.Current.CancellationToken);
        using (KeyMaterial unwrapped = await protector.UnwrapAsync(wrapped, Ctx, TestContext.Current.CancellationToken))
        {
            Assert.Equal(32, unwrapped.Length);
        }

        // The previous key passes the gateway's check, so KMS is asked (the fake has no such key and refuses).
        await Assert.ThrowsAsync<CryptographicException>(() => protector.UnwrapAsync(wrapped with { KeyId = previous }, Ctx, TestContext.Current.CancellationToken));
        Assert.Equal(previous, fake.Decrypts[^1].KeyId);
    }

    [Fact]
    public async Task Wrapped_key_from_another_provider_is_rejected_without_calling_kms()
    {
        using AwsKmsKeyProtector protector = Protector();
        WrappedKey foreign = new("development", "dev-key-1", "DEV-AES256-GCM", new byte[60]);
        await Assert.ThrowsAsync<CryptographicException>(() => protector.UnwrapAsync(foreign, Ctx, TestContext.Current.CancellationToken));
        await Assert.ThrowsAsync<CryptographicException>(
            () => protector.UnwrapAsync(foreign with { ProviderName = "aws-kms", Algorithm = "RSAES_OAEP_SHA_256" }, Ctx, TestContext.Current.CancellationToken));
        Assert.Empty(fake.Decrypts);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(4097)]
    public async Task Oversize_or_empty_dek_is_rejected(int length)
    {
        using AwsKmsKeyProtector protector = Protector();
        await Assert.ThrowsAsync<ArgumentException>(() => protector.WrapAsync(new byte[length], Ctx, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Max_size_dek_is_accepted()
    {
        using AwsKmsKeyProtector protector = Protector();
        WrappedKey wrapped = await protector.WrapAsync(new byte[4096], Ctx, TestContext.Current.CancellationToken);
        using KeyMaterial unwrapped = await protector.UnwrapAsync(wrapped, Ctx, TestContext.Current.CancellationToken);
        Assert.Equal(4096, unwrapped.Length);
    }

    [Fact]
    public async Task Disabled_or_pending_deletion_key_makes_unwrap_fail_with_cryptographic_exception()
    {
        using AwsKmsKeyProtector protector = Protector();
        WrappedKey wrapped = await protector.WrapAsync(RandomNumberGenerator.GetBytes(32), Ctx, TestContext.Current.CancellationToken);

        fake.State = KeyState.Disabled;
        await Assert.ThrowsAsync<CryptographicException>(() => protector.UnwrapAsync(wrapped, Ctx, TestContext.Current.CancellationToken));
        fake.State = KeyState.PendingDeletion;
        await Assert.ThrowsAsync<CryptographicException>(() => protector.UnwrapAsync(wrapped, Ctx, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Access_denied_on_unwrap_is_a_cryptographic_exception()
    {
        using AwsKmsKeyProtector protector = Protector();
        WrappedKey wrapped = await protector.WrapAsync(RandomNumberGenerator.GetBytes(32), Ctx, TestContext.Current.CancellationToken);
        fake.NextFailure = FakeKms.AccessDenied();
        await Assert.ThrowsAsync<CryptographicException>(() => protector.UnwrapAsync(wrapped, Ctx, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Throttling_maps_to_storage_unavailable()
    {
        using AwsKmsKeyProtector protector = Protector();
        WrappedKey wrapped = await protector.WrapAsync(RandomNumberGenerator.GetBytes(32), Ctx, TestContext.Current.CancellationToken);

        fake.NextFailure = FakeKms.Throttling();
        await Assert.ThrowsAsync<StorageUnavailableException>(() => protector.UnwrapAsync(wrapped, Ctx, TestContext.Current.CancellationToken));
        fake.NextFailure = new KeyUnavailableException("The request was rejected because the key is unavailable.");
        await Assert.ThrowsAsync<StorageUnavailableException>(() => protector.UnwrapAsync(wrapped, Ctx, TestContext.Current.CancellationToken));
        fake.NextFailure = FakeKms.Throttling();
        await Assert.ThrowsAsync<StorageUnavailableException>(() => protector.WrapAsync(new byte[32], Ctx, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Operation_timeout_maps_to_storage_unavailable()
    {
        using AwsKmsKeyProtector protector = Protector(timeout: TimeSpan.FromMilliseconds(100));
        fake.Delay = TimeSpan.FromSeconds(30);
        await Assert.ThrowsAsync<StorageUnavailableException>(() => protector.WrapAsync(new byte[32], Ctx, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Health_is_healthy_for_enabled_symmetric_key()
    {
        using AwsKmsKeyProtector protector = Protector();
        BackendHealth health = await protector.CheckHealthAsync(TestContext.Current.CancellationToken);
        Assert.Equal(BackendHealthStatus.Healthy, health.Status);
        Assert.Empty(health.Problems);
        Assert.Equal("aws-kms:" + FakeKms.Alias, health.Component);
    }

    [Theory]
    [InlineData("PendingDeletion")]
    [InlineData("Disabled")]
    [InlineData("PendingImport")]
    [InlineData("Unavailable")]
    public async Task Health_is_unsafe_when_key_is_not_enabled(string state)
    {
        using AwsKmsKeyProtector protector = Protector();
        fake.State = KeyState.FindValue(state);
        BackendHealth health = await protector.CheckHealthAsync(TestContext.Current.CancellationToken);
        Assert.Equal(BackendHealthStatus.Unsafe, health.Status);
        Assert.Contains(health.Problems, p => p.Contains(state, StringComparison.Ordinal));
    }

    [Fact]
    public async Task Health_is_unsafe_for_wrong_usage_or_spec()
    {
        using AwsKmsKeyProtector protector = Protector();
        fake.Usage = KeyUsageType.SIGN_VERIFY;
        fake.Spec = KeySpec.RSA_2048;
        BackendHealth health = await protector.CheckHealthAsync(TestContext.Current.CancellationToken);
        Assert.Equal(BackendHealthStatus.Unsafe, health.Status);
        Assert.Equal(2, health.Problems.Count);
    }

    [Fact]
    public async Task Health_is_unsafe_for_missing_key()
    {
        using AwsKmsKeyProtector protector = Protector("alias/does-not-exist");
        BackendHealth health = await protector.CheckHealthAsync(TestContext.Current.CancellationToken);
        Assert.Equal(BackendHealthStatus.Unsafe, health.Status);
    }

    [Fact]
    public async Task Health_is_degraded_on_throttling_and_unsafe_on_access_denied()
    {
        using AwsKmsKeyProtector protector = Protector();
        fake.NextFailure = FakeKms.Throttling();
        BackendHealth throttled = await protector.CheckHealthAsync(TestContext.Current.CancellationToken);
        Assert.Equal(BackendHealthStatus.Degraded, throttled.Status);
        Assert.NotEmpty(throttled.Problems);

        fake.NextFailure = FakeKms.AccessDenied();
        BackendHealth denied = await protector.CheckHealthAsync(TestContext.Current.CancellationToken);
        Assert.Equal(BackendHealthStatus.Unsafe, denied.Status); // the KEK checks cannot run
        Assert.DoesNotContain(denied.Problems, p => p.Contains("not authorized", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task Wrap_stays_on_the_resolved_key_when_the_alias_is_moved_and_health_reports_it()
    {
        // A principal with kms:UpdateAlias must not redirect new data keys.
        using AwsKmsKeyProtector protector = Protector(FakeKms.Alias);
        BackendHealth before = await protector.CheckHealthAsync(TestContext.Current.CancellationToken); // pins the key, as start-up does
        Assert.Equal(BackendHealthStatus.Healthy, before.Status);

        fake.AliasTarget = FakeKms.OtherArn;
        WrappedKey wrapped = await protector.WrapAsync(RandomNumberGenerator.GetBytes(32), Ctx, TestContext.Current.CancellationToken);
        Assert.Equal(FakeKms.Arn, wrapped.KeyId);
        Assert.All(fake.EncryptKeyIds, id => Assert.Equal(FakeKms.Arn, id)); // never the alias

        BackendHealth after = await protector.CheckHealthAsync(TestContext.Current.CancellationToken);
        Assert.Equal(BackendHealthStatus.Unsafe, after.Status);
        Assert.Contains(after.Problems, p => p.Contains(FakeKms.OtherArn, StringComparison.Ordinal) && p.Contains(FakeKms.Arn, StringComparison.Ordinal));
    }

    [Fact]
    public async Task Health_after_an_alias_move_ignores_the_state_of_the_new_target()
    {
        using AwsKmsKeyProtector protector = Protector(FakeKms.Alias);
        Assert.Equal(BackendHealthStatus.Healthy, (await protector.CheckHealthAsync(TestContext.Current.CancellationToken)).Status);

        fake.AliasTarget = FakeKms.OtherArn;
        fake.OtherState = KeyState.PendingDeletion; // the new target, which the gateway does not use
        BackendHealth health = await protector.CheckHealthAsync(TestContext.Current.CancellationToken);
        Assert.Equal(BackendHealthStatus.Unsafe, health.Status);
        string problem = Assert.Single(health.Problems); // only the moved alias: the pinned key is fine
        Assert.Contains(FakeKms.OtherArn, problem, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_wrap_answered_with_another_key_is_refused()
    {
        using AwsKmsKeyProtector protector = Protector(FakeKms.Alias);
        fake.EncryptReportsKeyId = FakeKms.OtherArn;
        await Assert.ThrowsAsync<CryptographicException>(() => protector.WrapAsync(RandomNumberGenerator.GetBytes(32), Ctx, TestContext.Current.CancellationToken));
    }

    // The log outputs write inner exceptions, and SDK exceptions can carry the raw
    // request or response; a mapped exception keeps only the safe classification.
    public static TheoryData<string> SdkFailures => ["throttling", "denied", "service", "transport"];

    [Theory]
    [MemberData(nameof(SdkFailures))]
    public async Task Mapped_failures_carry_no_sdk_exception_or_text(string kind)
    {
        using AwsKmsKeyProtector protector = Protector();
        WrappedKey wrapped = await protector.WrapAsync(RandomNumberGenerator.GetBytes(32), Ctx, TestContext.Current.CancellationToken);
        const string SdkText = "RAW-SDK-RESPONSE-TEXT";
        Exception Failure() => kind switch
        {
            "throttling" => new AmazonKeyManagementServiceException(SdkText, Amazon.Runtime.ErrorType.Sender, "ThrottlingException", "r", System.Net.HttpStatusCode.BadRequest),
            "denied" => new AmazonKeyManagementServiceException(SdkText, Amazon.Runtime.ErrorType.Sender, "AccessDeniedException", "r", System.Net.HttpStatusCode.BadRequest),
            "service" => new KMSInternalException(SdkText),
            _ => new HttpRequestException(SdkText),
        };

        List<Exception> errors = [];
        fake.NextFailure = Failure();
        errors.Add(await Assert.ThrowsAnyAsync<Exception>(() => protector.WrapAsync(RandomNumberGenerator.GetBytes(32), Ctx, TestContext.Current.CancellationToken)));
        fake.NextFailure = Failure();
        errors.Add(await Assert.ThrowsAnyAsync<Exception>(() => protector.UnwrapAsync(wrapped, Ctx, TestContext.Current.CancellationToken)));
        foreach (Exception error in errors)
        {
            Assert.True(error is StorageUnavailableException or CryptographicException, error.GetType().Name);
            Assert.Null(error.InnerException);
            Assert.DoesNotContain(SdkText, error.ToString(), StringComparison.Ordinal);
        }
    }

    [Fact]
    public void Capabilities_match_kms()
    {
        using AwsKmsKeyProtector protector = Protector();
        ProtectorCapabilities caps = protector.Capabilities;
        Assert.Equal("aws-kms", caps.ProviderName);
        Assert.Equal(4096, caps.MaxPlaintextLength);
        Assert.False(caps.WrapsLocally);
        Assert.True(caps.BindsContext);
        Assert.True(caps.IsProductionGrade);
    }

    [Fact]
    public void Options_are_validated()
    {
        Assert.Throws<ArgumentException>(() => new AwsKmsKeyProtector(new AwsKmsProtectorOptions { Region = "eu-central-1", KeyId = " " }, fake));
        Assert.Throws<ArgumentException>(() => new AwsKmsKeyProtector(
            new AwsKmsProtectorOptions { Region = "eu-central-1", KeyId = FakeKms.Alias, OperationTimeout = TimeSpan.Zero }, fake));
    }
}
