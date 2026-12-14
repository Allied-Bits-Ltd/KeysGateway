using System.Security.Cryptography;

using Azure.Security.KeyVault.Keys;

using KeysGateway.Backends.Azure.Tests.Fakes;
using KeysGateway.Health;
using KeysGateway.Protection;
using KeysGateway.Storage;

namespace KeysGateway.Backends.Azure.Tests;

public sealed class AzureKeyVaultKeyProtectorTests : IDisposable
{
    private static readonly NamespaceId Ns = NamespaceId.Parse("pg-a");
    private readonly FakeKeyVault vault = new();

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static ProtectionContext Context => new(Ns, "obj:abc");

    [Fact]
    public async Task Wrap_then_unwrap_round_trips_and_records_the_versioned_key()
    {
        AzureKeyVaultKeyProtector protector = Protector(vault);
        byte[] dek = RandomNumberGenerator.GetBytes(32);

        WrappedKey wrapped = await protector.WrapAsync(dek, Context, Ct);
        using KeyMaterial unwrapped = await protector.UnwrapAsync(wrapped, Context, Ct);

        Assert.True(unwrapped.FixedTimeEquals(dek));
        Assert.Equal("azure-key-vault", wrapped.ProviderName);
        Assert.Equal("RSA-OAEP-256", wrapped.Algorithm);
        Assert.Equal(FakeKeyVault.VersionedKeyId(vault.CurrentVersion).AbsoluteUri, wrapped.KeyId);
        Assert.Equal(256, wrapped.Ciphertext.Length);
    }

    [Fact]
    public async Task The_wrapped_plaintext_is_the_context_binding_followed_by_the_dek()
    {
        AzureKeyVaultKeyProtector protector = Protector(vault);
        byte[] dek = RandomNumberGenerator.GetBytes(32);

        WrappedKey wrapped = await protector.WrapAsync(dek, Context, Ct);
        byte[] plaintext = vault.DecryptDirect(vault.CurrentVersion, wrapped.Ciphertext.ToArray());
        byte[] binding = new byte[16];
        AzureKeyVaultKeyProtector.ComputeBinding(Context, binding);

        Assert.Equal(48, plaintext.Length);
        Assert.Equal(binding, plaintext[..16]);
        Assert.Equal(dek, plaintext[16..]);
    }

    [Theory]
    [InlineData("pg-a", "obj:other")]
    [InlineData("pg-b", "obj:abc")]
    public async Task Unwrap_under_a_different_context_fails(string ns, string purpose)
    {
        AzureKeyVaultKeyProtector protector = Protector(vault);
        byte[] dek = RandomNumberGenerator.GetBytes(32);
        WrappedKey wrapped = await protector.WrapAsync(dek, Context, Ct);

        CryptographicException ex = await Assert.ThrowsAsync<CryptographicException>(
            () => protector.UnwrapAsync(wrapped, new ProtectionContext(NamespaceId.Parse(ns), purpose), Ct));

        AssertNoSecretBytes(ex, dek);
    }

    [Fact]
    public void Context_binding_is_unambiguous()
    {
        byte[] a = new byte[16];
        byte[] b = new byte[16];
        AzureKeyVaultKeyProtector.ComputeBinding(new ProtectionContext(Ns, "x|kg:purpose=y"), a);
        AzureKeyVaultKeyProtector.ComputeBinding(new ProtectionContext(Ns, "x"), b);

        Assert.NotEqual(a, b);
    }

    [Fact]
    public async Task Unwrap_uses_the_version_that_wrapped_after_rotation()
    {
        AzureKeyVaultKeyProtector protector = Protector(vault);
        byte[] oldDek = RandomNumberGenerator.GetBytes(32);
        byte[] newDek = RandomNumberGenerator.GetBytes(32);
        string oldVersion = vault.CurrentVersion;
        WrappedKey oldWrapped = await protector.WrapAsync(oldDek, Context, Ct);
        string newVersion = vault.Rotate();
        WrappedKey newWrapped = await protector.WrapAsync(newDek, Context, Ct);

        using KeyMaterial oldPlain = await protector.UnwrapAsync(oldWrapped, Context, Ct);
        using KeyMaterial newPlain = await protector.UnwrapAsync(newWrapped, Context, Ct);

        Assert.True(oldPlain.FixedTimeEquals(oldDek));
        Assert.True(newPlain.FixedTimeEquals(newDek));
        Assert.Equal(
            [FakeKeyVault.VersionedKeyId(oldVersion), FakeKeyVault.VersionedKeyId(newVersion)],
            vault.UnwrapCalls);
        Assert.Contains(newVersion, newWrapped.KeyId, StringComparison.Ordinal);
    }

    [Fact]
    public async Task After_rotation_the_health_check_moves_new_wraps_to_the_new_version()
    {
        // A wrap client stuck on the first version, as the SDK's cached public key would be.
        string oldVersion = vault.CurrentVersion;
        List<Uri> created = [];
        AzureKeyVaultKeyProtector protector = new(
            new AzureKeyVaultKeyProtectorOptions { KeyId = FakeKeyVault.VersionlessKeyId },
            vault.Client(FakeKeyVault.VersionedKeyId(oldVersion)),
            new FakeKeyClient(vault),
            uri =>
            {
                created.Add(uri);
                return vault.Client(uri);
            });
        Assert.Contains(oldVersion, (await protector.WrapAsync(RandomNumberGenerator.GetBytes(32), Context, Ct)).KeyId, StringComparison.Ordinal);

        _ = await protector.CheckHealthAsync(Ct);
        Assert.Empty(created); // no rotation, no new client

        string newVersion = vault.Rotate();
        Assert.Contains(oldVersion, (await protector.WrapAsync(RandomNumberGenerator.GetBytes(32), Context, Ct)).KeyId, StringComparison.Ordinal);
        Assert.Equal(BackendHealthStatus.Healthy, (await protector.CheckHealthAsync(Ct)).Status);
        WrappedKey after = await protector.WrapAsync(RandomNumberGenerator.GetBytes(32), Context, Ct);

        Assert.Equal([FakeKeyVault.VersionlessKeyId], created);
        Assert.Contains(newVersion, after.KeyId, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_pinned_key_version_is_never_replaced()
    {
        string pinned = vault.CurrentVersion;
        List<Uri> created = [];
        AzureKeyVaultKeyProtector protector = new(
            new AzureKeyVaultKeyProtectorOptions { KeyId = FakeKeyVault.VersionedKeyId(pinned) },
            vault.Client(FakeKeyVault.VersionedKeyId(pinned)),
            new FakeKeyClient(vault),
            uri =>
            {
                created.Add(uri);
                return vault.Client(uri);
            });
        _ = await protector.WrapAsync(RandomNumberGenerator.GetBytes(32), Context, Ct);
        _ = vault.Rotate();
        _ = await protector.CheckHealthAsync(Ct);

        Assert.Empty(created);
        Assert.Contains(pinned, (await protector.WrapAsync(RandomNumberGenerator.GetBytes(32), Context, Ct)).KeyId, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_pinned_key_is_health_checked_at_its_own_version()
    {
        // The pinned version, not the current one, is what wraps use.
        string missing = new('a', 32);
        AzureKeyVaultKeyProtector protector = new(
            new AzureKeyVaultKeyProtectorOptions { KeyId = FakeKeyVault.VersionedKeyId(missing) },
            vault.Client(FakeKeyVault.VersionedKeyId(missing)),
            new FakeKeyClient(vault),
            vault.Client);

        BackendHealth health = await protector.CheckHealthAsync(Ct);

        Assert.Equal(BackendHealthStatus.Unsafe, health.Status);
    }

    [Fact]
    public async Task A_wrap_result_naming_another_version_than_the_pinned_one_is_refused()
    {
        // A wrap client that follows the current version (as a misbehaving service or
        // SDK would) must not move a pinned key to a new version.
        string pinned = vault.CurrentVersion;
        AzureKeyVaultKeyProtector protector = new(
            new AzureKeyVaultKeyProtectorOptions { KeyId = FakeKeyVault.VersionedKeyId(pinned) },
            vault.Client(FakeKeyVault.VersionlessKeyId),
            new FakeKeyClient(vault),
            vault.Client);
        Assert.Contains(pinned, (await protector.WrapAsync(RandomNumberGenerator.GetBytes(32), Context, Ct)).KeyId, StringComparison.Ordinal);
        _ = vault.Import(new string('b', 32));

        CryptographicException ex = await Assert.ThrowsAsync<CryptographicException>(() => protector.WrapAsync(RandomNumberGenerator.GetBytes(32), Context, Ct));

        Assert.Contains("pinned", ex.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("https://fake-kek.vault.azure.net/keys/kek/0123456789abcdef0123456789abcdef?api-version=7.4")]
    [InlineData("https://fake-kek.vault.azure.net/keys/kek/0123456789abcdef0123456789abcdef#x")]
    [InlineData("https://fake-kek.vault.azure.net/keys/kek/0123456789abcdef0123456789abcdef/extra")]
    [InlineData("https://fake-kek.vault.azure.net/keys/kek/not-a-version")]
    [InlineData("https://user@fake-kek.vault.azure.net/keys/kek")]
    public void A_configured_key_identifier_with_a_query_or_a_malformed_version_is_refused(string keyId)
    {
        Assert.Throws<ArgumentException>(() => new AzureKeyVaultKeyProtector(
            new AzureKeyVaultKeyProtectorOptions { KeyId = new Uri(keyId) },
            vault.Client(FakeKeyVault.VersionlessKeyId),
            new FakeKeyClient(vault),
            vault.Client));
    }

    [Theory]
    [InlineData("https://fake-kek.vault.azure.net/keys/kek")]
    [InlineData("https://evil.vault.azure.net/keys/kek/{v}")]
    [InlineData("https://fake-kek.vault.azure.net/keys/other/{v}")]
    [InlineData("http://fake-kek.vault.azure.net/keys/kek/{v}")]
    [InlineData("https://fake-kek.vault.azure.net:8443/keys/kek/{v}")]
    [InlineData("https://user@fake-kek.vault.azure.net/keys/kek/{v}")]
    [InlineData("https://fake-kek.vault.azure.net/keys/kek/{v}?api-version=1.0")]
    [InlineData("https://fake-kek.vault.azure.net/keys/kek/{v}#fragment")]
    [InlineData("https://fake-kek.vault.azure.net/keys/kek/{v}/extra")]
    [InlineData("https://fake-kek.vault.azure.net/keys/kek/0123456789abcdef")]
    [InlineData("https://fake-kek.vault.azure.net/keys/kek/0123456789abcdef0123456789abcdeg")]
    [InlineData("https://fake-kek.vault.azure.net/keys/kek/..%2F..%2Fsecrets%2Fx")]
    [InlineData("not a uri")]
    public async Task Unwrap_refuses_key_ids_outside_the_configured_key(string keyId)
    {
        AzureKeyVaultKeyProtector protector = Protector(vault);
        WrappedKey wrapped = await protector.WrapAsync(RandomNumberGenerator.GetBytes(32), Context, Ct);

        await Assert.ThrowsAsync<CryptographicException>(
            () => protector.UnwrapAsync(wrapped with { KeyId = keyId.Replace("{v}", vault.CurrentVersion, StringComparison.Ordinal) }, Context, Ct));

        Assert.Empty(vault.UnwrapCalls);
    }

    [Fact]
    public async Task Unwrap_calls_an_identifier_rebuilt_from_the_configuration()
    {
        // Only the validated version comes from the record.
        AzureKeyVaultKeyProtector protector = Protector(vault);
        byte[] dek = RandomNumberGenerator.GetBytes(32);
        WrappedKey wrapped = await protector.WrapAsync(dek, Context, Ct);
        string version = vault.CurrentVersion;

        using KeyMaterial plain = await protector.UnwrapAsync(wrapped with { KeyId = $"https://FAKE-KEK.vault.azure.net:443/keys/KEK/{version}/" }, Context, Ct);

        Assert.True(plain.FixedTimeEquals(dek));
        Assert.Equal([FakeKeyVault.VersionedKeyId(version)], vault.UnwrapCalls);
    }

    [Fact]
    public async Task Unwrap_refuses_other_providers_and_algorithms()
    {
        AzureKeyVaultKeyProtector protector = Protector(vault);
        WrappedKey wrapped = await protector.WrapAsync(RandomNumberGenerator.GetBytes(32), Context, Ct);

        await Assert.ThrowsAsync<CryptographicException>(() => protector.UnwrapAsync(wrapped with { ProviderName = "aws-kms" }, Context, Ct));
        await Assert.ThrowsAsync<CryptographicException>(() => protector.UnwrapAsync(wrapped with { Algorithm = "RSA1_5" }, Context, Ct));
        await Assert.ThrowsAsync<CryptographicException>(() => protector.UnwrapAsync(wrapped with { Ciphertext = new byte[256] }, Context, Ct));
    }

    [Fact]
    public async Task Unwrap_with_a_disabled_key_is_a_cryptographic_failure()
    {
        AzureKeyVaultKeyProtector protector = Protector(vault);
        WrappedKey wrapped = await protector.WrapAsync(RandomNumberGenerator.GetBytes(32), Context, Ct);
        vault.Enabled = false;

        CryptographicException ex = await Assert.ThrowsAsync<CryptographicException>(() => protector.UnwrapAsync(wrapped, Context, Ct));

        Assert.Contains("403", ex.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(429)]
    [InlineData(503)]
    public async Task Throttling_and_outages_map_to_unavailable(int status)
    {
        AzureKeyVaultKeyProtector protector = Protector(vault);
        byte[] dek = RandomNumberGenerator.GetBytes(32);
        WrappedKey wrapped = await protector.WrapAsync(dek, Context, Ct);
        vault.Faults.FailWithStatus = status;

        StorageUnavailableException ex = await Assert.ThrowsAsync<StorageUnavailableException>(() => protector.UnwrapAsync(wrapped, Context, Ct));
        await Assert.ThrowsAsync<StorageUnavailableException>(() => protector.WrapAsync(dek, Context, Ct));

        AssertNoSecretBytes(ex, dek);
    }

    [Fact]
    public async Task Hanging_unwrap_times_out_as_unavailable()
    {
        AzureKeyVaultKeyProtector protector = Protector(vault, timeout: TimeSpan.FromMilliseconds(100));
        WrappedKey wrapped = await protector.WrapAsync(RandomNumberGenerator.GetBytes(32), Context, Ct);
        vault.Faults.Hang = true;

        await Assert.ThrowsAsync<StorageUnavailableException>(() => protector.UnwrapAsync(wrapped, Context, Ct));
    }

    [Fact]
    public async Task Dek_length_is_validated()
    {
        AzureKeyVaultKeyProtector protector = Protector(vault);

        await Assert.ThrowsAsync<ArgumentException>(() => protector.WrapAsync(ReadOnlyMemory<byte>.Empty, Context, Ct));
        await Assert.ThrowsAsync<ArgumentException>(() => protector.WrapAsync(new byte[129], Context, Ct));
        WrappedKey max = await protector.WrapAsync(new byte[128], Context, Ct);
        using KeyMaterial plain = await protector.UnwrapAsync(max, Context, Ct);
        Assert.Equal(128, plain.Length);
    }

    [Fact]
    public void Capabilities_reflect_the_algorithm()
    {
        ProtectorCapabilities rsa = Protector(vault).Capabilities;
        ProtectorCapabilities aes = Protector(vault, algorithm: "A256KW").Capabilities;

        Assert.Equal(new ProtectorCapabilities("azure-key-vault", 128, WrapsLocally: true, BindsContext: true, IsProductionGrade: true), rsa);
        Assert.False(aes.WrapsLocally);
        Assert.Throws<ArgumentException>(() => Protector(vault, algorithm: "RSA1_5"));
        Assert.Throws<ArgumentException>(() => new AzureKeyVaultKeyProtector(
            new AzureKeyVaultKeyProtectorOptions { KeyId = new Uri("https://fake-kek.vault.azure.net/secrets/kek") },
            vault.Client(FakeKeyVault.VersionlessKeyId),
            new FakeKeyClient(vault),
            vault.Client));
    }

    [Fact]
    public async Task Health_is_healthy_for_an_enabled_key_in_a_purge_protected_vault()
    {
        BackendHealth health = await Protector(vault).CheckHealthAsync(Ct);

        Assert.Equal(BackendHealthStatus.Healthy, health.Status);
        Assert.Empty(health.Problems);
        Assert.Equal("azure-key-vault:fake-kek.vault.azure.net/keys/kek", health.Component);
    }

    [Theory]
    [InlineData("disabled")]
    [InlineData("expired")]
    [InlineData("not-yet-valid")]
    [InlineData("purgeable")]
    [InlineData("customized-purgeable")]
    [InlineData("no-recovery-level")]
    [InlineData("no-unwrap")]
    [InlineData("wrong-algorithm")]
    public async Task Health_is_unsafe_for_unsafe_keys(string problem)
    {
        string algorithm = "RSA-OAEP-256";
        switch (problem)
        {
            case "disabled": vault.Enabled = false; break;
            case "expired": vault.ExpiresOn = DateTimeOffset.UtcNow.AddMinutes(-1); break;
            case "not-yet-valid": vault.NotBefore = DateTimeOffset.UtcNow.AddDays(1); break;
            case "purgeable": vault.RecoveryLevel = "Recoverable+Purgeable"; break;
            case "customized-purgeable": vault.RecoveryLevel = "CustomizedRecoverable+Purgeable"; break;
            case "no-recovery-level": vault.RecoveryLevel = null; break;
            case "no-unwrap": vault.KeyOperations = [KeyOperation.WrapKey]; break;
            case "wrong-algorithm": algorithm = "A256KW"; break;
        }

        BackendHealth health = await Protector(vault, algorithm: algorithm).CheckHealthAsync(Ct);

        Assert.Equal(BackendHealthStatus.Unsafe, health.Status);
        Assert.Single(health.Problems);
    }

    [Theory]
    [InlineData(503, BackendHealthStatus.Degraded)]
    [InlineData(429, BackendHealthStatus.Degraded)]
    [InlineData(403, BackendHealthStatus.Unsafe)]
    [InlineData(404, BackendHealthStatus.Unsafe)]
    public async Task Health_reports_remote_failures_without_throwing(int status, BackendHealthStatus expected)
    {
        vault.Faults.FailWithStatus = status;

        BackendHealth health = await Protector(vault).CheckHealthAsync(Ct);

        Assert.Equal(expected, health.Status);
        Assert.NotEmpty(health.Problems);
    }

    [Fact]
    public async Task Wraps_are_refused_after_a_health_check_finds_the_key_disabled_and_resume_after_it_is_enabled()
    {
        AzureKeyVaultKeyProtector protector = Protector(vault);
        byte[] dek = RandomNumberGenerator.GetBytes(32);
        _ = await protector.WrapAsync(dek, Context, Ct);
        vault.Enabled = false;

        // The SDK wraps locally with the cached public key, so only the health check can notice.
        _ = await protector.WrapAsync(dek, Context, Ct);
        _ = await protector.CheckHealthAsync(Ct);
        CryptographicException ex = await Assert.ThrowsAsync<CryptographicException>(() => protector.WrapAsync(dek, Context, Ct));
        Assert.Contains("disabled", ex.Message, StringComparison.Ordinal);
        AssertNoSecretBytes(ex, dek);

        vault.Enabled = true;
        _ = await protector.CheckHealthAsync(Ct);
        WrappedKey wrapped = await protector.WrapAsync(dek, Context, Ct);
        using KeyMaterial plain = await protector.UnwrapAsync(wrapped, Context, Ct);
        Assert.True(plain.FixedTimeEquals(dek));
    }

    [Theory]
    [InlineData("deleted")]
    [InlineData("expired")]
    [InlineData("not-yet-valid")]
    [InlineData("no-wrap")]
    public async Task Wraps_are_refused_while_the_last_health_check_found_the_key_unusable(string problem)
    {
        AzureKeyVaultKeyProtector protector = Protector(vault);
        _ = await protector.WrapAsync(RandomNumberGenerator.GetBytes(32), Context, Ct);
        switch (problem)
        {
            case "deleted": vault.Faults.FailWithStatus = 404; break;
            case "expired": vault.ExpiresOn = DateTimeOffset.UtcNow.AddMinutes(-1); break;
            case "not-yet-valid": vault.NotBefore = DateTimeOffset.UtcNow.AddDays(1); break;
            case "no-wrap": vault.KeyOperations = [KeyOperation.UnwrapKey]; break;
        }

        BackendHealth health = await protector.CheckHealthAsync(Ct);
        vault.Faults.FailWithStatus = null;

        Assert.Equal(BackendHealthStatus.Unsafe, health.Status);
        await Assert.ThrowsAsync<CryptographicException>(() => protector.WrapAsync(RandomNumberGenerator.GetBytes(32), Context, Ct));
    }

    [Theory]
    [InlineData("purgeable", BackendHealthStatus.Unsafe)]
    [InlineData("denied", BackendHealthStatus.Unsafe)]
    [InlineData("outage", BackendHealthStatus.Degraded)]
    public async Task Wraps_continue_when_the_health_problem_does_not_make_the_key_unusable(string problem, BackendHealthStatus expected)
    {
        AzureKeyVaultKeyProtector protector = Protector(vault);
        _ = await protector.WrapAsync(RandomNumberGenerator.GetBytes(32), Context, Ct);
        switch (problem)
        {
            case "purgeable": vault.RecoveryLevel = "Recoverable+Purgeable"; break;
            case "denied": vault.Faults.FailWithStatus = 403; break;
            case "outage": vault.Faults.FailWithStatus = 503; break;
        }

        BackendHealth health = await protector.CheckHealthAsync(Ct);
        vault.Faults.FailWithStatus = null;

        Assert.Equal(expected, health.Status);
        _ = await protector.WrapAsync(RandomNumberGenerator.GetBytes(32), Context, Ct);
    }

    [Fact]
    public async Task An_outage_does_not_lift_an_earlier_refusal()
    {
        AzureKeyVaultKeyProtector protector = Protector(vault);
        _ = await protector.WrapAsync(RandomNumberGenerator.GetBytes(32), Context, Ct);
        vault.Enabled = false;
        _ = await protector.CheckHealthAsync(Ct);
        vault.Faults.FailWithStatus = 503;
        Assert.Equal(BackendHealthStatus.Degraded, (await protector.CheckHealthAsync(Ct)).Status);
        vault.Faults.FailWithStatus = null;

        await Assert.ThrowsAsync<CryptographicException>(() => protector.WrapAsync(RandomNumberGenerator.GetBytes(32), Context, Ct));
    }

    public void Dispose() => vault.Dispose();

    internal static AzureKeyVaultKeyProtector Protector(FakeKeyVault vault, string algorithm = "RSA-OAEP-256", TimeSpan? timeout = null)
        => new(
            new AzureKeyVaultKeyProtectorOptions
            {
                KeyId = FakeKeyVault.VersionlessKeyId,
                Algorithm = algorithm,
                OperationTimeout = timeout ?? TimeSpan.FromSeconds(8),
            },
            vault.Client(FakeKeyVault.VersionlessKeyId),
            new FakeKeyClient(vault),
            vault.Client);

    private static void AssertNoSecretBytes(Exception ex, byte[] secret)
    {
        string text = ex.ToString();
        Assert.DoesNotContain(Convert.ToBase64String(secret), text, StringComparison.Ordinal);
        Assert.DoesNotContain(Convert.ToHexString(secret), text, StringComparison.OrdinalIgnoreCase);
    }
}
