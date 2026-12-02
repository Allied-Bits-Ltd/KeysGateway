using System.Security.Cryptography;

using Azure.Security.KeyVault.Keys;

using KeysGateway.Protection;
using KeysGateway.Tests.Conformance;

namespace KeysGateway.Backends.Azure.Tests;

public sealed class AzureKeyEmulatorConformanceTests : KeyProtectorConformanceTests
{
    protected override string? SkipReason => AzureEmulator.SkipReason;

    /// <summary>Lowkey Vault answers a failed RSA-OAEP unwrap with 500; real Key Vault answers 400 (checked live).</summary>
    protected override bool ReportsTamperingAsCryptographicFailure => false;

    /// <summary>Creates an RSA KEK in the emulator and a protector for it.</summary>
    internal static async Task<(AzureKeyVaultKeyProtector Protector, KeyClient Keys, string KeyName)> CreateAsync(CancellationToken cancellationToken)
    {
        KeyClient keys = AzureEmulator.Keys();
        string name = "kg-emu-kek-" + Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(4));
        CreateRsaKeyOptions create = new(name) { KeySize = 2048 };
        create.KeyOperations.Add(KeyOperation.WrapKey);
        create.KeyOperations.Add(KeyOperation.UnwrapKey);

        // Emulator quirk: Lowkey Vault runs unwrapKey through its decrypt routine and checks for the decrypt operation.
        // Real Key Vault needs only wrapKey and unwrapKey, which is what deployments should grant.
        create.KeyOperations.Add(KeyOperation.Encrypt);
        create.KeyOperations.Add(KeyOperation.Decrypt);
        KeyVaultKey key = await keys.CreateRsaKeyAsync(create, cancellationToken);
        Uri versionless = new(AzureEmulator.KeyVaultUri!, "keys/" + key.Name);
        AzureKeyVaultKeyProtector protector = new(
            new AzureKeyVaultKeyProtectorOptions { KeyId = versionless, OperationTimeout = TimeSpan.FromSeconds(30) },
            AzureEmulator.Crypto(versionless),
            keys,
            AzureEmulator.Crypto);
        return (protector, keys, name);
    }

    protected override async Task<IKeyProtector> CreateProtectorAsync(CancellationToken cancellationToken)
        => (await CreateAsync(cancellationToken)).Protector;
}
