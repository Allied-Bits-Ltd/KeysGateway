namespace KeysGateway.Backends.Aws;

/// <summary>
/// Options for <see cref="AwsKmsKeyProtector"/>.
/// </summary>
/// <remarks>
/// There are deliberately no access-key options: credentials come from the AWS SDK default chain (environment,
/// profile, web identity / IRSA, ECS, IMDS), or from an <see cref="Amazon.Runtime.AWSCredentials"/> object passed to
/// the protector's constructor programmatically.
/// </remarks>
public sealed record AwsKmsProtectorOptions
{
    /// <summary>Gets the AWS Region system name, for example "eu-central-1".</summary>
    public required string Region { get; init; }

    /// <summary>Gets the key-encryption key: a key ARN, key id, alias name ("alias/…") or alias ARN.</summary>
    public required string KeyId { get; init; }

    /// <summary>Gets the total deadline of one KMS operation, including SDK retries. Defaults to 8 seconds.</summary>
    public TimeSpan OperationTimeout { get; init; } = TimeSpan.FromSeconds(8);

    /// <summary>Gets the maximum number of SDK-level retries per request. Defaults to 2.</summary>
    public int MaxErrorRetry { get; init; } = 2;

    /// <summary>
    /// Gets further key ARNs whose records may still be unwrapped, for example the previous KEK during a migration. Unwrap
    /// accepts only the configured key (resolved to its ARN) and these; automatic KMS rotation keeps the same ARN.
    /// </summary>
    public IReadOnlyList<string> AllowedKeyArns { get; init; } = [];

    /// <summary>
    /// Gets the logger for diagnostics (Debug and Trace). Defaults to a logger that writes nothing. It never receives key
    /// material, secret values or credentials.
    /// </summary>
    public Microsoft.Extensions.Logging.ILogger Logger { get; init; } = Microsoft.Extensions.Logging.Abstractions.NullLogger.Instance;
}
