namespace KeysGateway.Backends.Aws;

/// <summary>
/// Options for <see cref="AwsSecretsManagerMaterialStore"/>.
/// </summary>
/// <remarks>
/// There are deliberately no access-key options: credentials come from the AWS SDK default chain (environment,
/// profile, web identity / IRSA, ECS, IMDS), or from an <see cref="Amazon.Runtime.AWSCredentials"/> object passed to
/// the store's constructor programmatically.
/// </remarks>
public sealed record AwsSecretsManagerStoreOptions
{
    /// <summary>Gets the AWS Region system name, for example "eu-central-1".</summary>
    public required string Region { get; init; }

    /// <summary>
    /// Gets the secret name prefix. Secrets are named <c>{Prefix}/{namespace}/{recordId}</c>. Allowed characters are
    /// ASCII letters, digits and <c>/_+=.@-</c>; the prefix must not start or end with '/' or contain "//".
    /// </summary>
    public string Prefix { get; init; } = "keysgateway";

    /// <summary>
    /// Gets the KMS key that Secrets Manager itself uses to encrypt the secrets (key id, ARN or alias), or
    /// <see langword="null"/> for the account's <c>aws/secretsmanager</c> key. This is independent of the gateway's
    /// own envelope protector.
    /// </summary>
    public string? KmsKeyId { get; init; }

    /// <summary>Gets the total deadline of one store operation, including SDK retries. Defaults to 8 seconds.</summary>
    public TimeSpan OperationTimeout { get; init; } = TimeSpan.FromSeconds(8);

    /// <summary>Gets the maximum number of SDK-level retries per request. Defaults to 2.</summary>
    public int MaxErrorRetry { get; init; } = 2;

    /// <summary>
    /// Gets the logger for diagnostics (Debug and Trace). Defaults to a logger that writes nothing. It never receives key
    /// material, secret values or credentials.
    /// </summary>
    public Microsoft.Extensions.Logging.ILogger Logger { get; init; } = Microsoft.Extensions.Logging.Abstractions.NullLogger.Instance;
}
