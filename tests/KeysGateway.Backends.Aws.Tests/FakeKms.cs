using System.Net;
using System.Security.Cryptography;
using System.Text;

using Amazon;
using Amazon.KeyManagementService;
using Amazon.KeyManagementService.Model;
using Amazon.Runtime;

namespace KeysGateway.Backends.Aws.Tests;

/// <summary>
/// An in-memory KMS with one symmetric key. Encrypt produces an AES-GCM blob under a fake key with the encryption
/// context (and the key ARN) as additional data, so Decrypt with another context fails with
/// <see cref="InvalidCiphertextException"/> like the real service. No network.
/// </summary>
#pragma warning disable CA2025 // AesGcm instances are used synchronously.
internal sealed class FakeKms : AmazonKeyManagementServiceClient
{
    public const string Alias = "alias/kg-test";
    public const string KeyUuid = "1234abcd-12ab-34cd-56ef-1234567890ab";
    public const string Arn = "arn:aws:kms:eu-central-1:111122223333:key/" + KeyUuid;

    private readonly byte[] key = RandomNumberGenerator.GetBytes(32);

    public FakeKms()
        : base(new AnonymousAWSCredentials(), RegionEndpoint.EUCentral1)
    {
    }

    public KeyState State { get; set; } = KeyState.Enabled;

    public KeyUsageType Usage { get; set; } = KeyUsageType.ENCRYPT_DECRYPT;

    public KeySpec Spec { get; set; } = KeySpec.SYMMETRIC_DEFAULT;

    /// <summary>Gets or sets an exception thrown by the next call (then cleared).</summary>
    public Exception? NextFailure { get; set; }

    /// <summary>Gets or sets a delay applied to every call; it honours the cancellation token.</summary>
    public TimeSpan Delay { get; set; }

    public List<DecryptRequest> Decrypts { get; } = [];

    public List<MemoryStream> ReturnedPlaintexts { get; } = [];

    public static AmazonKeyManagementServiceException Throttling()
        => new("Rate exceeded", ErrorType.Sender, "ThrottlingException", "req-1", HttpStatusCode.BadRequest);

    public static AmazonKeyManagementServiceException AccessDenied()
        => new("User is not authorized", ErrorType.Sender, "AccessDeniedException", "req-2", HttpStatusCode.BadRequest);

    public override async Task<EncryptResponse> EncryptAsync(EncryptRequest request, CancellationToken cancellationToken = default)
    {
        await EnterAsync(cancellationToken).ConfigureAwait(false);
        Resolve(request.KeyId);
        RequireUsable();
        byte[] plaintext = request.Plaintext.ToArray();
        byte[] blob = new byte[12 + 16 + plaintext.Length];
        RandomNumberGenerator.Fill(blob.AsSpan(0, 12));
        using AesGcm aes = new(key, 16);
        aes.Encrypt(blob.AsSpan(0, 12), plaintext, blob.AsSpan(28), blob.AsSpan(12, 16), Aad(request.EncryptionContext));
        CryptographicOperations.ZeroMemory(plaintext);
        return new EncryptResponse { CiphertextBlob = new MemoryStream(blob), KeyId = Arn, EncryptionAlgorithm = EncryptionAlgorithmSpec.SYMMETRIC_DEFAULT };
    }

    public override async Task<DecryptResponse> DecryptAsync(DecryptRequest request, CancellationToken cancellationToken = default)
    {
        await EnterAsync(cancellationToken).ConfigureAwait(false);
        Decrypts.Add(request);
        if (request.KeyId is not null && !string.Equals(Resolve(request.KeyId), Arn, StringComparison.Ordinal))
        {
            throw new IncorrectKeyException("The key ID in the request does not identify a KMS key that can perform this operation.");
        }

        RequireUsable();
        byte[] blob = request.CiphertextBlob.ToArray();
        if (blob.Length < 28)
        {
            throw new InvalidCiphertextException("The ciphertext is invalid.");
        }

        byte[] plaintext = new byte[blob.Length - 28];
        try
        {
            using AesGcm aes = new(key, 16);
            aes.Decrypt(blob.AsSpan(0, 12), blob.AsSpan(28), blob.AsSpan(12, 16), plaintext, Aad(request.EncryptionContext));
        }
        catch (AuthenticationTagMismatchException ex)
        {
            throw new InvalidCiphertextException("The ciphertext or encryption context is invalid.", ex);
        }

        MemoryStream stream = new(plaintext, 0, plaintext.Length, writable: true, publiclyVisible: true);
        ReturnedPlaintexts.Add(stream);
        return new DecryptResponse { Plaintext = stream, KeyId = Arn, EncryptionAlgorithm = EncryptionAlgorithmSpec.SYMMETRIC_DEFAULT };
    }

    public override async Task<DescribeKeyResponse> DescribeKeyAsync(DescribeKeyRequest request, CancellationToken cancellationToken = default)
    {
        await EnterAsync(cancellationToken).ConfigureAwait(false);
        Resolve(request.KeyId);
        return new DescribeKeyResponse
        {
            KeyMetadata = new KeyMetadata
            {
                Arn = Arn,
                KeyId = KeyUuid,
                KeyState = State,
                Enabled = State == KeyState.Enabled,
                KeyUsage = Usage,
                KeySpec = Spec,
                ExpirationModel = null,
            },
        };
    }

    private static byte[] Aad(Dictionary<string, string>? context)
    {
        StringBuilder sb = new(Arn);
        foreach (KeyValuePair<string, string> pair in (context ?? []).OrderBy(p => p.Key, StringComparer.Ordinal))
        {
            sb.Append('|').Append(pair.Key).Append('=').Append(pair.Value);
        }

        return Encoding.UTF8.GetBytes(sb.ToString());
    }

    private static string Resolve(string? keyId)
        => keyId is Alias or KeyUuid or Arn ? Arn : throw new NotFoundException("Key '" + keyId + "' does not exist");

    private void RequireUsable()
    {
        if (State == KeyState.Disabled)
        {
            throw new DisabledException("The key is disabled.");
        }

        if (State != KeyState.Enabled)
        {
            throw new KMSInvalidStateException("The key is not in a valid state for this operation.");
        }
    }

    private async Task EnterAsync(CancellationToken cancellationToken)
    {
        if (Delay > TimeSpan.Zero)
        {
            await Task.Delay(Delay, cancellationToken).ConfigureAwait(false);
        }

        Exception? failure = NextFailure;
        if (failure is not null)
        {
            NextFailure = null;
            throw failure;
        }
    }
}
