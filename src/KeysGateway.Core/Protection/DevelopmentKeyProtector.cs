using System.Security.Cryptography;
using System.Text;

using KeysGateway.Core.Translations;
using KeysGateway.Protection;

namespace KeysGateway.Core.Protection;

/// <summary>
/// A key protector that wraps DEKs locally with AES-256-GCM under a key held in process memory.
/// <b>For tests and development only.</b> It is not production grade and is refused in Production mode.
/// </summary>
/// <remarks>
/// The protection context is bound as additional authenticated data, so a wrapped key cannot be unwrapped under a
/// different namespace or purpose.
/// </remarks>
#pragma warning disable CA2025 // The AesGcm instance is used synchronously inside KeyMaterial.Create.
public sealed class DevelopmentKeyProtector : IKeyProtector, IDisposable
{
    private const string Algorithm = "DEV-AES256-GCM";
    private readonly KeyMaterial key;
    private readonly string keyId;

    /// <summary>Initializes a new instance of the <see cref="DevelopmentKeyProtector"/> class with a random key.</summary>
    /// <param name="keyId">An identifier for the key.</param>
    public DevelopmentKeyProtector(string keyId = "dev-key-1")
        : this(KeyMaterial.Generate(32), keyId)
    {
    }

    /// <summary>Initializes a new instance of the <see cref="DevelopmentKeyProtector"/> class.</summary>
    /// <param name="key">A 256-bit key. The protector takes ownership.</param>
    /// <param name="keyId">An identifier for the key.</param>
    public DevelopmentKeyProtector(KeyMaterial key, string keyId)
    {
        ArgumentNullException.ThrowIfNull(key);
        if (key.Length != 32)
        {
            throw new ArgumentException(CoreMessages.DevelopmentKeyLengthInvalid.CurrentValue, nameof(key));
        }

        this.key = key;
        this.keyId = keyId;
    }

    /// <summary>
    /// Gets the logger for diagnostics (Debug and Trace). Defaults to a logger that writes nothing. It never receives key
    /// material or secret values.
    /// </summary>
    public Microsoft.Extensions.Logging.ILogger Logger { get; init; } = Microsoft.Extensions.Logging.Abstractions.NullLogger.Instance;

    /// <inheritdoc/>
    public ProtectorCapabilities Capabilities { get; } = new("development", 4096, WrapsLocally: true, BindsContext: true, IsProductionGrade: false);

    /// <summary>Gets or sets a value indicating whether the next unwrap fails (fault injection for tests).</summary>
    public bool FailUnwrap { get; set; }

    /// <inheritdoc/>
    public Task<WrappedKey> WrapAsync(ReadOnlyMemory<byte> dek, ProtectionContext context, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        byte[] nonce = RandomNumberGenerator.GetBytes(12);
        byte[] output = new byte[12 + 16 + dek.Length];
        nonce.CopyTo(output, 0);
        using AesGcm aes = new(key.Span, 16);
        aes.Encrypt(nonce, dek.Span, output.AsSpan(28), output.AsSpan(12, 16), Aad(context));
        Logger.LogDevelopmentKeyWrapped(dek.Length, keyId, context.Namespace.Value, context.Purpose);
        return Task.FromResult(new WrappedKey(Capabilities.ProviderName, keyId, Algorithm, output));
    }

    /// <inheritdoc/>
    public Task<KeyMaterial> UnwrapAsync(WrappedKey wrapped, ProtectionContext context, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(wrapped);
        ArgumentNullException.ThrowIfNull(context);
        if (FailUnwrap)
        {
            Logger.LogDevelopmentKeyUnwrapRefused(context.Namespace.Value, context.Purpose, "simulated-failure");
            throw new CryptographicException(CoreMessages.SimulatedUnwrapFailure.CurrentValue);
        }

        if (!string.Equals(wrapped.KeyId, keyId, StringComparison.Ordinal) || !string.Equals(wrapped.Algorithm, Algorithm, StringComparison.Ordinal)
            || wrapped.Ciphertext.Length < 28)
        {
            Logger.LogDevelopmentKeyUnwrapRefused(context.Namespace.Value, context.Purpose, "wrong-key");
            throw new CryptographicException(CoreMessages.WrappedKeyWrongProtector.CurrentValue);
        }

        ReadOnlySpan<byte> data = wrapped.Ciphertext.Span;
        byte[] aad = Aad(context);
        KeyMaterial result;
        try
        {
            result = KeyMaterial.Create(data.Length - 28, destination =>
            {
                using AesGcm aes = new(key.Span, 16);
                aes.Decrypt(wrapped.Ciphertext.Span[..12], wrapped.Ciphertext.Span[28..], wrapped.Ciphertext.Span.Slice(12, 16), destination, aad);
            });
        }
        catch (AuthenticationTagMismatchException)
        {
            Logger.LogDevelopmentKeyUnwrapRefused(context.Namespace.Value, context.Purpose, "authentication-failed");
            throw;
        }

        Logger.LogDevelopmentKeyUnwrapped(keyId, context.Namespace.Value, context.Purpose);
        return Task.FromResult(result);
    }

    /// <inheritdoc/>
    public void Dispose() => key.Dispose();

    private static byte[] Aad(ProtectionContext context)
    {
        StringBuilder sb = new("kg-dev/1");
        foreach (KeyValuePair<string, string> pair in context.ToPairs())
        {
            sb.Append('|').Append(pair.Key).Append('=').Append(pair.Value);
        }

        return Encoding.UTF8.GetBytes(sb.ToString());
    }
}
