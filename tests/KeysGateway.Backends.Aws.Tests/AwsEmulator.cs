using Amazon.KeyManagementService;
using Amazon.KeyManagementService.Model;
using Amazon.Runtime;
using Amazon.SecretsManager;

using KeysGateway.Health;
using KeysGateway.Protection;
using KeysGateway.Storage;
using KeysGateway.Tests.Conformance;

namespace KeysGateway.Backends.Aws.Tests;

/// <summary>
/// Connection to an AWS emulator (moto) for the emulator-backed tests. Set KEYSGATEWAY_AWS_EMULATOR_URL (see
/// interop/emulators/run-emulators.sh); without it the tests are skipped. The endpoint override exists only in test
/// code: the gateway itself always talks to the regional AWS endpoints.
/// </summary>
internal static class AwsEmulator
{
    public const string Region = "us-east-1";

    public static string? Url { get; } = Environment.GetEnvironmentVariable("KEYSGATEWAY_AWS_EMULATOR_URL");

    /// <summary>
    /// Gets why the emulator tests are skipped, or null when the emulator is configured. With
    /// KEYSGATEWAY_REQUIRE_EMULATORS=1 (CI) a missing emulator fails the tests instead of skipping them.
    /// </summary>
    public static string? SkipReason => !string.IsNullOrWhiteSpace(Url)
        ? null
        : EmulatorRequirement.Missing("set KEYSGATEWAY_AWS_EMULATOR_URL to an AWS emulator (interop/emulators/run-emulators.sh).");

    // Emulator placeholders, not credentials: moto accepts any key pair.
    private static BasicAWSCredentials Credentials => new("emulator", "emulator");

    public static AmazonKeyManagementServiceClient Kms()
        => new(Credentials, new AmazonKeyManagementServiceConfig { ServiceURL = Url, AuthenticationRegion = Region });

    public static AmazonSecretsManagerClient SecretsManager()
        => new(Credentials, new AmazonSecretsManagerConfig { ServiceURL = Url, AuthenticationRegion = Region });

    /// <summary>Creates a KEK and returns its ARN (used by the gateway) and its bare key ID (moto's admin calls accept only that).</summary>
    public static async Task<(string Arn, string KeyId)> CreateKeyAsync(IAmazonKeyManagementService kms, CancellationToken cancellationToken)
    {
        CreateKeyResponse key = await kms.CreateKeyAsync(
            new CreateKeyRequest { Description = "KeysGateway emulator test KEK", KeyUsage = KeyUsageType.ENCRYPT_DECRYPT },
            cancellationToken);
        return (key.KeyMetadata.Arn, key.KeyMetadata.KeyId);
    }
}
