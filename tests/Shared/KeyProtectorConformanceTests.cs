using System.Security.Cryptography;

using KeysGateway.Health;
using KeysGateway.Protection;

namespace KeysGateway.Tests.Conformance;

/// <summary>
/// Behaviour every production <see cref="IKeyProtector"/> must show, checked through the public interface only. Each
/// protector (AWS KMS, Azure Key Vault keys, against their emulators or real services) derives from this class.
/// </summary>
public abstract class KeyProtectorConformanceTests : IAsyncLifetime
{
    private static readonly ProtectionContext Context = new(NamespaceId.Parse("pg-a"), "obj-1");
    private IKeyProtector? protector;

    /// <summary>Gets the protector under test.</summary>
    protected IKeyProtector Protector => protector ?? throw new InvalidOperationException("The protector is not open.");

    /// <summary>Gets why the tests cannot run here (for example, the emulator is not configured), or null.</summary>
    protected virtual string? SkipReason => null;

    /// <summary>
    /// Gets a value indicating whether the backend reports a tampered wrapped key as a cryptographic failure. Some
    /// emulators answer with a server error instead; the unwrap must still fail.
    /// </summary>
    protected virtual bool ReportsTamperingAsCryptographicFailure => true;

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    /// <inheritdoc/>
    public async ValueTask InitializeAsync()
    {
        if (SkipReason is null)
        {
            protector = await CreateProtectorAsync(Ct);
        }
    }

    /// <inheritdoc/>
    public async ValueTask DisposeAsync()
    {
        switch (protector)
        {
            case IAsyncDisposable asyncDisposable:
                await asyncDisposable.DisposeAsync();
                break;
            case IDisposable disposable:
                disposable.Dispose();
                break;
        }

        await DisposeResourcesAsync();
        GC.SuppressFinalize(this);
    }

    [Theory]
    [InlineData(16)]
    [InlineData(32)]
    public async Task Wrap_then_unwrap_returns_the_key(int length)
    {
        SkipIfNeeded();
        byte[] dek = RandomNumberGenerator.GetBytes(length);
        WrappedKey wrapped = await Protector.WrapAsync(dek, Context, Ct);

        Assert.Equal(Protector.Capabilities.ProviderName, wrapped.ProviderName);
        Assert.False(wrapped.Ciphertext.Span.IndexOf(dek) >= 0, "the wrapped key must not contain the plaintext");
        using KeyMaterial unwrapped = await Protector.UnwrapAsync(wrapped, Context, Ct);
        Assert.True(unwrapped.FixedTimeEquals(dek));
    }

    [Fact]
    public async Task Wrapping_twice_gives_different_ciphertexts()
    {
        SkipIfNeeded();
        byte[] dek = RandomNumberGenerator.GetBytes(32);
        WrappedKey first = await Protector.WrapAsync(dek, Context, Ct);
        WrappedKey second = await Protector.WrapAsync(dek, Context, Ct);
        Assert.NotEqual(first.Ciphertext.ToArray(), second.Ciphertext.ToArray());
    }

    [Fact]
    public async Task Unwrap_with_another_context_fails_when_the_context_is_bound()
    {
        SkipIfNeeded();
        if (!Protector.Capabilities.BindsContext)
        {
            Assert.Skip("This protector does not bind the protection context; the record's own authentication does.");
        }

        WrappedKey wrapped = await Protector.WrapAsync(RandomNumberGenerator.GetBytes(32), Context, Ct);
        await Assert.ThrowsAsync<CryptographicException>(
            () => Protector.UnwrapAsync(wrapped, new ProtectionContext(NamespaceId.Parse("pg-b"), "obj-1"), Ct));
    }

    [Fact]
    public async Task Unwrap_of_a_tampered_key_fails()
    {
        SkipIfNeeded();
        WrappedKey wrapped = await Protector.WrapAsync(RandomNumberGenerator.GetBytes(32), Context, Ct);
        byte[] tampered = wrapped.Ciphertext.ToArray();
        tampered[tampered.Length / 2] ^= 0x01;

        Exception failure = await Assert.ThrowsAnyAsync<Exception>(
            () => Protector.UnwrapAsync(wrapped with { Ciphertext = tampered }, Context, Ct));
        if (ReportsTamperingAsCryptographicFailure)
        {
            Assert.IsType<CryptographicException>(failure);
        }
    }

    [Fact]
    public async Task Health_check_reports_healthy()
    {
        SkipIfNeeded();
        if (Protector is IBackendHealthCheck health)
        {
            BackendHealth result = await health.CheckHealthAsync(Ct);
            Assert.True(result.Status == BackendHealthStatus.Healthy, $"{result.Status}: {string.Join("; ", result.Problems)}");
        }
    }

    /// <summary>Opens the protector under test.</summary>
    /// <param name="cancellationToken">A cancellation token.</param>
    /// <returns>The protector.</returns>
    protected abstract Task<IKeyProtector> CreateProtectorAsync(CancellationToken cancellationToken);

    /// <summary>Releases what <see cref="CreateProtectorAsync"/> set up besides the protector (after it is disposed).</summary>
    /// <returns>A task.</returns>
    protected virtual ValueTask DisposeResourcesAsync() => ValueTask.CompletedTask;

    private void SkipIfNeeded()
    {
        if (SkipReason is { } reason)
        {
            Assert.Skip(reason);
        }
    }
}
