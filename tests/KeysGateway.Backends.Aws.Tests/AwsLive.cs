using Amazon;
using Amazon.KeyManagementService;

namespace KeysGateway.Backends.Aws.Tests;

/// <summary>
/// Settings of the opt-in tests against real AWS. They run only when KEYSGATEWAY_AWS_IT_REGION,
/// KEYSGATEWAY_AWS_IT_KMS_KEY_ID (a symmetric test key that nothing else uses) and KEYSGATEWAY_AWS_IT_PREFIX (the
/// Secrets Manager name prefix of the test secrets) are set. Credentials come from the AWS SDK default chain. Tests that
/// disable the key or schedule its deletion (and undo it) also need KEYSGATEWAY_AWS_IT_KEY_STATE_CHANGES=1.
/// </summary>
internal static class AwsLive
{
    /// <summary>The collection of the tests that use the test key, so that disabling it never overlaps another test.</summary>
    public const string KeyCollection = "Live AWS KMS test key";

    public static string? Region { get; } = Environment.GetEnvironmentVariable("KEYSGATEWAY_AWS_IT_REGION");

    public static string? KmsKeyId { get; } = Environment.GetEnvironmentVariable("KEYSGATEWAY_AWS_IT_KMS_KEY_ID");

    public static string? Prefix { get; } = Environment.GetEnvironmentVariable("KEYSGATEWAY_AWS_IT_PREFIX");

    public static bool AllowsKeyStateChanges { get; } = Environment.GetEnvironmentVariable("KEYSGATEWAY_AWS_IT_KEY_STATE_CHANGES") == "1";

    /// <summary>Gets why the live tests are skipped, or null when they are configured.</summary>
    public static string? SkipReason
        => string.IsNullOrWhiteSpace(Region) || string.IsNullOrWhiteSpace(KmsKeyId) || string.IsNullOrWhiteSpace(Prefix)
            ? "Not executed: set KEYSGATEWAY_AWS_IT_REGION, KEYSGATEWAY_AWS_IT_KMS_KEY_ID and KEYSGATEWAY_AWS_IT_PREFIX to run against real AWS (uses a test KMS key and creates billable secrets under the prefix)."
            : null;

    /// <summary>Creates a KMS client for test administration (key state changes), with credentials from the default chain.</summary>
    /// <returns>The client.</returns>
    public static AmazonKeyManagementServiceClient Kms() => new(RegionEndpoint.GetBySystemName(Region));
}
