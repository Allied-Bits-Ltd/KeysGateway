using System.Net;
using System.Security.Cryptography.X509Certificates;

using KeysGateway.Server.Configuration;
using KeysGateway.TestUtilities;

using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace KeysGateway.Server.Tests;

public sealed class GatewayComposerTests : IDisposable
{
    private readonly string dir = Path.Combine(Path.GetTempPath(), "kg-cfg-" + Guid.NewGuid().ToString("N"));
    private readonly TestPki pki = TestPki.Create();
    private readonly Dictionary<string, string> env = new(StringComparer.Ordinal) { ["KEYSGATEWAY_TOKEN_PEPPER"] = Convert.ToBase64String(new byte[32]) };

    public GatewayComposerTests()
    {
        using X509Certificate2 server = pki.IssueServer(["localhost"], [IPAddress.Loopback]);
        pki.ExportPem(dir, new Dictionary<string, X509Certificate2> { ["server"] = server });
    }

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    // Owner-only, as in a real deployment: the gateway warns about secret files others can read.
    private static async Task WriteSecretFileAsync(string path, string contents, CancellationToken cancellationToken)
    {
        await File.WriteAllTextAsync(path, contents, cancellationToken);
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }
    }

    [Fact]
    public async Task Development_configuration_with_in_memory_components_builds()
    {
        GatewayConfiguration config = Config("Development", "http://127.0.0.1:0");
        GatewayRuntime runtime = await GatewayComposer.BuildAsync(config, env.GetValueOrDefault, Ct);
        Assert.NotNull(runtime.Kmip);
        Assert.Single(runtime.Kmip.ClientRules);
        Assert.Single(runtime.Vault!.Mounts);
        Assert.Null(runtime.VaultCertificate);
        Dispose(runtime);
    }

    [Theory]
    [InlineData(null, 120)]
    [InlineData(3600, 3600)]
    [InlineData(0, -1)]
    public async Task Kmip_idle_timeout_comes_from_the_configuration(int? configured, int expectedSeconds)
    {
        GatewayConfiguration config = Config("Development", "http://127.0.0.1:0");
        if (configured is int seconds)
        {
            config.Kmip.IdleTimeoutSeconds = seconds;
        }

        GatewayRuntime runtime = await GatewayComposer.BuildAsync(config, env.GetValueOrDefault, Ct);
        TimeSpan expected = expectedSeconds < 0 ? Timeout.InfiniteTimeSpan : TimeSpan.FromSeconds(expectedSeconds);
        Assert.Equal(expected, runtime.Kmip!.IdleTimeout);
        Dispose(runtime);
    }

    [Theory]
    [InlineData(-1)]
    [InlineData(604801)]
    public async Task Kmip_idle_timeout_out_of_range_is_refused(int seconds)
    {
        GatewayConfiguration config = Config("Development", "http://127.0.0.1:0");
        config.Kmip.IdleTimeoutSeconds = seconds;
        GatewayConfigurationException ex = await Assert.ThrowsAsync<GatewayConfigurationException>(() => GatewayComposer.BuildAsync(config, env.GetValueOrDefault, Ct));
        Assert.Contains($"Kmip:IdleTimeoutSeconds must be from 0 to 604800 (got {seconds}).", ex.Errors);
    }

    [Fact]
    public async Task Production_refuses_development_components_and_plain_http()
    {
        GatewayConfiguration config = Config("Production", "http://127.0.0.1:8200");
        GatewayConfigurationException ex = await Assert.ThrowsAsync<GatewayConfigurationException>(() => GatewayComposer.BuildAsync(config, env.GetValueOrDefault, Ct));
        Assert.Contains(ex.Errors, e => e.Contains("InMemory store is for development only", StringComparison.Ordinal));
        Assert.Contains(ex.Errors, e => e.Contains("Development protector", StringComparison.Ordinal));
        Assert.Contains(ex.Errors, e => e.Contains("plain HTTP", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Mode_defaults_to_production()
    {
        Assert.True(new GatewayConfiguration().IsProduction);
        GatewayConfiguration config = Config("anything-else", "http://127.0.0.1:8200");
        await Assert.ThrowsAsync<GatewayConfigurationException>(() => GatewayComposer.BuildAsync(config, env.GetValueOrDefault, Ct));
    }

    [Fact]
    public async Task Missing_pepper_unknown_namespace_bad_hash_and_bad_permission_are_all_reported()
    {
        GatewayConfiguration config = Config("Development", "http://127.0.0.1:0");
        config.Vault.Tokens[0].TokenHash = "not-a-hash";
        config.Vault.Mounts.Add(new MountConfiguration { Path = "x", Namespace = "missing" });
        config.Kmip.ClientRules[0].Permissions.Add("Everything");
        GatewayConfigurationException ex = await Assert.ThrowsAsync<GatewayConfigurationException>(
            () => GatewayComposer.BuildAsync(config, _ => null, Ct));
        Assert.Contains(ex.Errors, e => e.Contains("token pepper", StringComparison.Ordinal));
        Assert.Contains(ex.Errors, e => e.Contains("TokenHash must be 64", StringComparison.Ordinal));
        Assert.Contains(ex.Errors, e => e.Contains("unknown namespace 'missing'", StringComparison.Ordinal));
        Assert.Contains(ex.Errors, e => e.Contains("unknown permission 'Everything'", StringComparison.Ordinal));
        Assert.DoesNotContain(ex.Message, e => char.IsControl(e) && e is not '\r' and not '\n');
    }

    [Fact]
    public async Task A_transit_mount_is_built_and_a_token_may_name_it()
    {
        GatewayConfiguration config = Config("Development", "http://127.0.0.1:0");
        config.Vault.Mounts.Add(new MountConfiguration { Path = "/transit/", Namespace = "pg-a", Type = "Transit", Description = "database keys" });
        config.Vault.Tokens[0].Mounts.Add("transit");
        using CollectingLoggerFactory logs = new();
        GatewayRuntime runtime = await GatewayComposer.BuildAsync(config, env.GetValueOrDefault, Ct, loggers: logs);

        KeysGateway.Core.Transit.TransitMount mount = Assert.Single(runtime.Vault!.TransitMounts);
        Assert.Equal("transit", mount.Path);
        Assert.Equal(KeysGateway.NamespaceId.Parse("pg-a"), mount.Namespace);
        Assert.Equal("database keys", mount.Description);
        KeysGateway.Core.Kv.KvMount kv = Assert.Single(runtime.Vault.Mounts);
        Assert.Equal(("tde", KeysGateway.Core.Kv.KvWritePolicy.WriteOnce), (kv.Path, kv.WritePolicy)); // a KV mount without WritePolicy is WriteOnce
        Assert.Contains(logs.Entries, e => e.EventId == 5319 && e.Message.Contains("Vault mount tde: namespace pg-a, write policy WriteOnce", StringComparison.Ordinal));
        Assert.Equal(["transit"], runtime.Vault.Tokens[0].Mounts);
        Assert.Contains(logs.Entries, e => e.EventId == 5332 && e.Message.Contains("Vault Transit mount /transit/: namespace pg-a", StringComparison.Ordinal));
        Dispose(runtime);
    }

    [Theory]
    [InlineData("WritePolicy", "Versioned")]
    [InlineData("WritePolicy", "WriteOnce")]
    [InlineData("MaxVersions", "5")]
    [InlineData("CasRequired", "true")]
    public async Task A_transit_mount_refuses_the_settings_of_a_kv_mount(string option, string value)
    {
        MountConfiguration mount = new() { Path = "transit", Namespace = "pg-a", Type = "Transit" };
        switch (option)
        {
            case "WritePolicy":
                mount.WritePolicy = value;
                break;
            case "MaxVersions":
                mount.MaxVersions = int.Parse(value, System.Globalization.CultureInfo.InvariantCulture);
                break;
            default:
                mount.CasRequired = bool.Parse(value);
                break;
        }

        GatewayConfiguration config = Config("Development", "http://127.0.0.1:0");
        config.Vault.Mounts.Add(mount);
        GatewayConfigurationException ex = await Assert.ThrowsAsync<GatewayConfigurationException>(() => GatewayComposer.BuildAsync(config, env.GetValueOrDefault, Ct));
        Assert.Contains(ex.Errors, e => e.StartsWith("Vault:Mounts:transit:" + option + ":", StringComparison.Ordinal) && e.Contains("Transit mount", StringComparison.Ordinal));
    }

    [Fact]
    public async Task An_unknown_mount_type_is_refused()
    {
        GatewayConfiguration config = Config("Development", "http://127.0.0.1:0");
        config.Vault.Mounts.Add(new MountConfiguration { Path = "pki", Namespace = "pg-a", Type = "Pki" });
        GatewayConfigurationException ex = await Assert.ThrowsAsync<GatewayConfigurationException>(() => GatewayComposer.BuildAsync(config, env.GetValueOrDefault, Ct));
        Assert.Contains(ex.Errors, e => e.StartsWith("Vault:Mounts:pki:Type:", StringComparison.Ordinal) && e.Contains("unknown mount type 'Pki'", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("Transit")]
    [InlineData("Kv")]
    public async Task A_kv_and_a_transit_mount_may_not_share_a_path(string type)
    {
        // The default configuration has the KV mount "tde"; the second mount takes the other type.
        GatewayConfiguration config = Config("Development", "http://127.0.0.1:0");
        config.Vault.Mounts.Clear();
        config.Vault.Mounts.Add(new MountConfiguration { Path = "shared", Namespace = "pg-a", Type = type == "Transit" ? "Kv" : "Transit" });
        config.Vault.Mounts.Add(new MountConfiguration { Path = "shared/", Namespace = "pg-a", Type = type });
        GatewayConfigurationException ex = await Assert.ThrowsAsync<GatewayConfigurationException>(() => GatewayComposer.BuildAsync(config, env.GetValueOrDefault, Ct));
        Assert.Contains(ex.Errors, e => e.Contains("the name 'shared' is used more than once", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Destroy_policy_is_parsed_and_validated()
    {
        GatewayConfiguration good = Config("Development", "http://127.0.0.1:0");
        good.Namespaces["pg-a"].DestroyPolicy = new DestroyPolicyConfiguration { Mode = "Immediate", BackendRecoveryDays = 14 };
        GatewayRuntime runtime = await GatewayComposer.BuildAsync(good, env.GetValueOrDefault, Ct);
        Assert.Equal(
            new KeysGateway.Core.Objects.DestroyPolicy(KeysGateway.Core.Objects.DestroyMode.Immediate, 0, 14),
            runtime.Registry.GetNamespace(KeysGateway.NamespaceId.Parse("pg-a")).Options.DestroyPolicy);
        Dispose(runtime);

        GatewayConfiguration bad = Config("Development", "http://127.0.0.1:0");
        bad.Namespaces["pg-a"].DestroyPolicy = new DestroyPolicyConfiguration { Mode = "Shred", Days = -1 };
        GatewayConfigurationException ex = await Assert.ThrowsAsync<GatewayConfigurationException>(() => GatewayComposer.BuildAsync(bad, env.GetValueOrDefault, Ct));
        Assert.Contains(ex.Errors, e => e.Contains("DestroyPolicy: Days must be", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Kmip_rule_credentials_need_a_pepper_and_both_fields()
    {
        GatewayConfiguration config = Config("Development", "http://127.0.0.1:0");
        config.Kmip.ClientRules[0].CredentialUsername = "sbb";
        config.Kmip.CredentialPepperEnvironmentVariable = "KG_TEST_NO_SUCH_PEPPER";
        GatewayConfigurationException ex = await Assert.ThrowsAsync<GatewayConfigurationException>(() => GatewayComposer.BuildAsync(config, env.GetValueOrDefault, Ct));
        Assert.Contains(ex.Errors, e => e.Contains("client-rule credentials need a base64 pepper", StringComparison.Ordinal));
        Assert.Contains(ex.Errors, e => e.Contains("needs both CredentialUsername and CredentialPasswordHash", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Pepper_file_wins_over_the_variable_and_warns()
    {
        string file = Path.Combine(dir, "pepper");
        await WriteSecretFileAsync(file, Convert.ToBase64String(Enumerable.Repeat((byte)7, 32).ToArray()) + "\r\n", Ct);
        GatewayConfiguration config = Config("Development", "http://127.0.0.1:0");
        config.Vault.TokenPepperFile = file;
        env["KEYSGATEWAY_TOKEN_PEPPER"] = "not base64 and ignored";

        GatewayRuntime runtime = await GatewayComposer.BuildAsync(config, env.GetValueOrDefault, Ct);

        Assert.Equal(Enumerable.Repeat((byte)7, 32).ToArray(), runtime.Vault!.TokenPepper);
        string warning = Assert.Single(runtime.Warnings, w => !w.Contains("Development mode", StringComparison.Ordinal));
        Assert.Contains(file, warning, StringComparison.Ordinal);
        Assert.Contains("KEYSGATEWAY_TOKEN_PEPPER", warning, StringComparison.Ordinal);
        Assert.DoesNotContain("not base64", warning, StringComparison.Ordinal);
        Dispose(runtime);
    }

    [Fact]
    public async Task A_pepper_file_alone_needs_no_variable_and_no_warning()
    {
        string file = Path.Combine(dir, "pepper");
        await WriteSecretFileAsync(file, Convert.ToBase64String(new byte[32]), Ct);
        GatewayConfiguration config = Config("Development", "http://127.0.0.1:0");
        config.Vault.TokenPepperFile = file;
        config.Kmip.CredentialPepperFile = file;
        config.Kmip.ClientRules[0].CredentialUsername = "sbb";
        config.Kmip.ClientRules[0].CredentialPasswordHash = new string('0', 64);

        GatewayRuntime runtime = await GatewayComposer.BuildAsync(config, _ => null, Ct);

        Assert.DoesNotContain(runtime.Warnings, w => !w.Contains("Development mode", StringComparison.Ordinal)); // only the Development-mode warning
        Dispose(runtime);
    }

    [Theory]
    [InlineData("", "is empty")]
    [InlineData("not base64!", "not valid base64")]
    [InlineData("AAAAAAAAAAAAAAAAAAAAAA==", "at least 32 bytes")]
    public async Task A_bad_pepper_file_is_reported_without_its_content(string content, string expected)
    {
        string file = Path.Combine(dir, "pepper");
        await WriteSecretFileAsync(file, content, Ct);
        GatewayConfiguration config = Config("Development", "http://127.0.0.1:0");
        config.Vault.TokenPepperFile = file;

        GatewayConfigurationException ex = await Assert.ThrowsAsync<GatewayConfigurationException>(() => GatewayComposer.BuildAsync(config, env.GetValueOrDefault, Ct));

        Assert.Contains(ex.Errors, e => e.Contains(expected, StringComparison.Ordinal) && e.Contains(file, StringComparison.Ordinal) && e.StartsWith("Vault:", StringComparison.Ordinal));
        if (content.Length > 0)
        {
            Assert.DoesNotContain(ex.Errors, e => e.Contains(content, StringComparison.Ordinal));
        }

        // The same file as the KMIP credential pepper is named in the KMIP error.
        GatewayConfiguration kmip = Config("Development", "http://127.0.0.1:0");
        kmip.Kmip.CredentialPepperFile = file;
        kmip.Kmip.ClientRules[0].CredentialUsername = "sbb";
        kmip.Kmip.ClientRules[0].CredentialPasswordHash = new string('0', 64);
        GatewayConfigurationException kmipEx = await Assert.ThrowsAsync<GatewayConfigurationException>(() => GatewayComposer.BuildAsync(kmip, env.GetValueOrDefault, Ct));
        Assert.Contains(kmipEx.Errors, e => e.Contains(file, StringComparison.Ordinal) && e.StartsWith("Kmip:", StringComparison.Ordinal));
        if (content.Length > 0)
        {
            Assert.DoesNotContain(kmipEx.Errors, e => e.Contains(content, StringComparison.Ordinal));
        }
    }

    [Fact]
    public async Task The_vault_pepper_file_is_not_shared_with_the_kmip_credentials()
    {
        string file = Path.Combine(dir, "pepper");
        await WriteSecretFileAsync(file, Convert.ToBase64String(new byte[32]), Ct);
        GatewayConfiguration config = Config("Development", "http://127.0.0.1:0");
        config.Vault.TokenPepperFile = file;
        config.Kmip.CredentialPepperEnvironmentVariable = "KG_TEST_NO_SUCH_PEPPER";
        config.Kmip.ClientRules[0].CredentialUsername = "sbb";
        config.Kmip.ClientRules[0].CredentialPasswordHash = new string('0', 64);

        GatewayConfigurationException ex = await Assert.ThrowsAsync<GatewayConfigurationException>(() => GatewayComposer.BuildAsync(config, env.GetValueOrDefault, Ct));

        Assert.Contains(ex.Errors, e => e.Contains("client-rule credentials need a base64 pepper", StringComparison.Ordinal) && e.Contains("KG_TEST_NO_SUCH_PEPPER", StringComparison.Ordinal));
        Assert.DoesNotContain(ex.Errors, e => e.StartsWith("Vault:", StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_missing_pepper_file_is_reported_with_its_path_and_the_variable_is_not_tried()
    {
        string file = Path.Combine(dir, "absent");
        GatewayConfiguration config = Config("Development", "http://127.0.0.1:0");
        config.Vault.TokenPepperFile = file;

        GatewayConfigurationException ex = await Assert.ThrowsAsync<GatewayConfigurationException>(() => GatewayComposer.BuildAsync(config, env.GetValueOrDefault, Ct));

        Assert.Contains(ex.Errors, e => e.Contains(file, StringComparison.Ordinal));
        Assert.DoesNotContain(ex.Errors, e => e.Contains("environment variable", StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_short_credential_pepper_file_is_reported_with_its_path()
    {
        string file = Path.Combine(dir, "short");
        await WriteSecretFileAsync(file, "AAAAAAAAAAAAAAAAAAAAAA==", Ct);
        GatewayConfiguration config = Config("Development", "http://127.0.0.1:0");
        config.Kmip.CredentialPepperFile = file;
        config.Kmip.ClientRules[0].CredentialUsername = "sbb";
        config.Kmip.ClientRules[0].CredentialPasswordHash = new string('0', 64);

        GatewayConfigurationException ex = await Assert.ThrowsAsync<GatewayConfigurationException>(() => GatewayComposer.BuildAsync(config, env.GetValueOrDefault, Ct));

        Assert.Contains(ex.Errors, e => e.Contains(file, StringComparison.Ordinal) && e.Contains("at least 32 bytes", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Kmip_requires_certificates_and_client_cas()
    {
        GatewayConfiguration config = Config("Development", "http://127.0.0.1:0");
        config.Kmip.CertificatePath = null;
        config.Kmip.TrustedClientCaPaths.Clear();
        GatewayConfigurationException ex = await Assert.ThrowsAsync<GatewayConfigurationException>(() => GatewayComposer.BuildAsync(config, env.GetValueOrDefault, Ct));
        Assert.Contains(ex.Errors, e => e.StartsWith("Kmip: CertificatePath", StringComparison.Ordinal));
        Assert.Contains(ex.Errors, e => e.Contains("at least one client CA", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Configuration_errors_keep_their_text_and_configuration_paths()
    {
        GatewayConfiguration config = Config("Development", "http://127.0.0.1:0");
        config.Kmip.Port = 0;
        config.Kmip.MaxConnections = 200000;
        config.Namespaces["pg-a"].RootKeyCheck = "XYZ";
        GatewayConfigurationException ex = await Assert.ThrowsAsync<GatewayConfigurationException>(() => GatewayComposer.BuildAsync(config, env.GetValueOrDefault, Ct));
        Assert.StartsWith("Invalid KeysGateway configuration:" + Environment.NewLine + "  - ", ex.Message, StringComparison.Ordinal);
        Assert.Contains("Kmip:Port must be from 1 to 65535 (got 0).", ex.Errors);
        Assert.Contains("Kmip:MaxConnections must be from 1 to 100000 (got 200000).", ex.Errors);
        Assert.Contains(
            "Namespaces:pg-a:RootKeyCheck must be the 32-character lowercase hexadecimal value the gateway logs or 'admin check' prints.",
            ex.Errors);
    }

    [Fact]
    public async Task Https_vault_loads_its_certificate()
    {
        GatewayConfiguration config = Config("Development", "https://127.0.0.1:0");
        config.Vault.CertificatePath = Path.Combine(dir, "server.pem");
        config.Vault.CertificateKeyPath = Path.Combine(dir, "server.key");
        GatewayRuntime runtime = await GatewayComposer.BuildAsync(config, env.GetValueOrDefault, Ct);
        Assert.True(runtime.VaultCertificate!.HasPrivateKey);
        Dispose(runtime);
    }

    [Fact]
    public void A_missing_data_directory_is_reported_by_the_check_for_every_sqlite_file_and_the_backup_parent()
    {
        string missing = Path.Combine(dir, "no-such-data");
        GatewayConfiguration config = Config("Development", "http://127.0.0.1:0");
        config.MetadataStores["meta"] = new MetadataStoreConfiguration { Type = "Sqlite", Path = Path.Combine(missing, "meta.db") };
        config.Backends["dev"] = new BackendConfiguration
        {
            Store = new MaterialStoreConfiguration
            {
                Type = "SqliteMaterial",
                AcknowledgeSingleCopy = true,
                Path = Path.Combine(missing, "material.db"),
                BackupDirectory = Path.Combine(missing, "backups"),
            },
            Protector = new ProtectorConfiguration { Type = "Development" },
        };
        IReadOnlyList<string> errors = GatewayComposer.Validate(config, env.GetValueOrDefault);
        Assert.Contains(errors, e => e.Contains("MetadataStores:meta:Path", StringComparison.Ordinal) && e.Contains(missing, StringComparison.Ordinal));
        Assert.Contains(errors, e => e.Contains("Backends:dev:Store:Path", StringComparison.Ordinal) && e.Contains(missing, StringComparison.Ordinal));
        Assert.Contains(errors, e => e.Contains("Backends:dev:Store:BackupDirectory", StringComparison.Ordinal) && e.Contains(missing, StringComparison.Ordinal));

        // Once the data directory exists the same configuration passes; the backup directory itself need not exist.
        Directory.CreateDirectory(missing);
        Assert.DoesNotContain(GatewayComposer.Validate(config, env.GetValueOrDefault), e => e.Contains("does not exist", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Production_with_aws_backend_builds_without_development_components()
    {
        GatewayConfiguration config = Config("Production", "https://127.0.0.1:0");
        config.MetadataStores["meta"] = new MetadataStoreConfiguration { Type = "Sqlite", Path = Path.Combine(dir, "meta.db") };
        config.Backends["dev"] = new BackendConfiguration
        {
            Store = new MaterialStoreConfiguration { Type = "AwsSecretsManager", Region = "eu-west-1" },
            Protector = new ProtectorConfiguration { Type = "AwsKms", Region = "eu-west-1", KeyId = "alias/placeholder-kek" },
        };
        config.Vault.CertificatePath = Path.Combine(dir, "server.pem");
        config.Vault.CertificateKeyPath = Path.Combine(dir, "server.key");
        GatewayRuntime runtime = await GatewayComposer.BuildAsync(config, env.GetValueOrDefault, Ct, checkHealth: false);
        Assert.Contains("Created a new, empty SQLite database", Assert.Single(runtime.Warnings), StringComparison.Ordinal); // a fresh file in Production is flagged
        Dispose(runtime);
    }

    [Fact]
    public async Task Production_refuses_development_azure_credentials_and_bad_uris()
    {
        GatewayConfiguration config = Config("Production", "https://127.0.0.1:0");
        config.Backends["dev"] = new BackendConfiguration
        {
            Store = new MaterialStoreConfiguration { Type = "AzureKeyVaultSecrets", VaultUri = "http://not-https.example" },
            Protector = new ProtectorConfiguration { Type = "AzureKeyVaultKey", KeyId = "https://placeholder.vault.azure.net/keys/kek" },
            AzureCredential = new AzureCredentialConfiguration { Kind = "AzureCli" },
        };
        GatewayConfigurationException ex = await Assert.ThrowsAsync<GatewayConfigurationException>(
            () => GatewayComposer.BuildAsync(config, env.GetValueOrDefault, Ct, checkHealth: false));
        Assert.Contains(ex.Errors, e => e.Contains("VaultUri must be an https URI", StringComparison.Ordinal));
        Assert.Contains(ex.Errors, e => e.Contains("'AzureCli' is for development only", StringComparison.Ordinal));
    }

    [Fact]
    public void An_unreadable_azure_client_certificate_file_is_a_configuration_error()
    {
        // The private-key file is checked like a pepper file.
        string missing = Path.Combine(Path.GetTempPath(), "kg-missing-" + Guid.NewGuid().ToString("N") + ".pem");
        GatewayConfiguration config = Config("Production", "https://127.0.0.1:0");
        config.Backends["dev"] = new BackendConfiguration
        {
            Store = new MaterialStoreConfiguration { Type = "AzureKeyVaultSecrets", VaultUri = "https://placeholder.vault.azure.net/" },
            Protector = new ProtectorConfiguration { Type = "AzureKeyVaultKey", KeyId = "https://placeholder.vault.azure.net/keys/kek" },
            AzureCredential = new AzureCredentialConfiguration { Kind = "ClientCertificate", TenantId = "tenant", ClientId = "client", CertificatePath = missing },
        };

        IReadOnlyList<string> errors = GatewayComposer.Validate(config, env.GetValueOrDefault);

        Assert.Contains(errors, e => e.Contains("AzureCredential:CertificatePath", StringComparison.Ordinal) && e.Contains(missing, StringComparison.Ordinal));
    }

    [Fact]
    public async Task Missing_cloud_settings_are_reported()
    {
        GatewayConfiguration config = Config("Development", "http://127.0.0.1:0");
        config.Backends["dev"] = new BackendConfiguration
        {
            Store = new MaterialStoreConfiguration { Type = "AwsSecretsManager" },
            Protector = new ProtectorConfiguration { Type = "AwsKms", Region = "eu-west-1" },
        };
        GatewayConfigurationException ex = await Assert.ThrowsAsync<GatewayConfigurationException>(
            () => GatewayComposer.BuildAsync(config, env.GetValueOrDefault, Ct, checkHealth: false));
        Assert.Contains(ex.Errors, e => e.Contains("Store: Region is required", StringComparison.Ordinal));
        Assert.Contains(ex.Errors, e => e.Contains("Region and KeyId are required", StringComparison.Ordinal));
    }

    [Fact]
    public async Task The_effective_configuration_and_the_build_steps_are_logged_without_secrets()
    {
        string pepper = Convert.ToBase64String([.. Enumerable.Range(0, 32).Select(i => (byte)(i + 100))]);
        string developmentKey = Convert.ToBase64String([.. Enumerable.Range(0, 32).Select(i => (byte)(i + 7))]);
        string tokenHash = new('b', 64);
        string passwordHash = new('c', 64);
        Dictionary<string, string> environment = new(StringComparer.Ordinal) { ["KEYSGATEWAY_TOKEN_PEPPER"] = pepper, ["KG_DEV_KEY"] = developmentKey };
        GatewayConfiguration config = Config("Development", "http://127.0.0.1:0");
        config.Backends["dev"].Protector.DevelopmentKeyEnvironmentVariable = "KG_DEV_KEY";
        config.Vault.Tokens[0].TokenHash = tokenHash;
        config.Vault.Tokens.Add(new TokenConfiguration { Name = "named", Namespace = "pg-a", TokenHash = new string('d', 64), Mounts = { "tde" } });
        config.Kmip.ClientRules.Add(new ClientRuleConfiguration { Name = "cred", Namespace = "pg-a", SubjectCommonName = "app-1", CredentialUsername = "app", CredentialPasswordHash = passwordHash });
        using CollectingLoggerFactory logs = new();

        GatewayRuntime runtime = await GatewayComposer.BuildAsync(config, environment.GetValueOrDefault, Ct, loggers: logs);
        Dispose(runtime);

        IReadOnlyList<CollectingLoggerFactory.LogEntry> entries = logs.Entries;
        foreach (int id in (int[])[5310, 5311, 5312, 5313, 5315, 5316, 5317, 5318, 5319, 5320, 5321, 5322, 5323, 5324, 5327, 5329])
        {
            Assert.Contains(entries, e => e.EventId == id);
        }

        Assert.Contains(entries, e => e.EventId == 5313 && e.Message.Contains("KG_DEV_KEY", StringComparison.Ordinal));
        Assert.Contains(entries, e => e.EventId == 5317 && e.Message.Contains("CredentialUsername", StringComparison.Ordinal));
        Assert.Contains(entries, e => e.EventId == 5320 && e.Message.Contains("Vault token pg", StringComparison.Ordinal));

        // An empty Mounts list gives every KV mount and no Transit mount: "*" read as every mount.
        CollectingLoggerFactory.LogEntry allMounts = Assert.Single(entries, e => e.EventId == 5320 && e.Message.StartsWith("Vault token pg:", StringComparison.Ordinal));
        Assert.EndsWith("mounts all KV mounts of the namespace, no Transit mount", allMounts.Message, StringComparison.Ordinal);
        CollectingLoggerFactory.LogEntry named = Assert.Single(entries, e => e.EventId == 5320 && e.Message.StartsWith("Vault token named:", StringComparison.Ordinal));
        Assert.EndsWith("mounts tde", named.Message, StringComparison.Ordinal);
        string all = string.Join("\n", entries.Select(e => e.Text));
        Assert.DoesNotContain(pepper, all, StringComparison.Ordinal);
        Assert.DoesNotContain(developmentKey, all, StringComparison.Ordinal);
        Assert.DoesNotContain(tokenHash, all, StringComparison.Ordinal);
        Assert.DoesNotContain(passwordHash, all, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Readiness_checks_are_logged_with_their_duration()
    {
        GatewayRuntime runtime = await GatewayComposer.BuildAsync(Config("Development", "http://127.0.0.1:0"), env.GetValueOrDefault, Ct, checkHealth: false);
        using CollectingLoggerFactory logs = new();
        using (KeysGateway.Server.Health.ReadinessMonitor monitor = new(runtime.Registry, TimeSpan.FromSeconds(30), TimeProvider.System, logs.CreateLogger<KeysGateway.Server.Health.ReadinessMonitor>()))
        {
            await monitor.CheckNowAsync(Ct);
        }

        Dispose(runtime);
        Assert.Contains(logs.Entries, e => e.EventId == 5213);
        Assert.Contains(logs.Entries, e => e.EventId == 5210 && e.Message.Contains("namespace:pg-a", StringComparison.Ordinal));
        Assert.Contains(logs.Entries, e => e.EventId == 5211);
    }

    [Fact]
    public async Task Readiness_checks_run_on_a_kmip_only_gateway_without_health_endpoints()
    {
        // KMIP only, no Health:Url: no health endpoint is served, but the checks must still run, because they also
        // stop local Azure RSA wraps with an unusable KEK and pick up a rotated KEK.
        GatewayConfiguration config = Config("Development", "http://127.0.0.1:0");
        config.Vault.Enabled = false;
        config.Vault.Mounts.Clear();
        config.Vault.Tokens.Clear();
        config.Health.Interval = TimeSpan.FromSeconds(5);
        GatewayRuntime runtime = await GatewayComposer.BuildAsync(config, env.GetValueOrDefault, Ct, checkHealth: false);
        Assert.Null(runtime.Vault);

        using CollectingLoggerFactory logs = new();
        ServiceCollection services = new();
        services.AddLogging();
        services.AddSingleton<ILoggerFactory>(logs);
        KeysGateway.Server.Health.ReadinessHosting.AddReadinessChecks(services, runtime.Registry, config.Health.Interval);
        using (ServiceProvider provider = services.BuildServiceProvider())
        {
            List<IHostedService> hosted = [.. provider.GetServices<IHostedService>()];
            Assert.Single(hosted);
            await hosted[0].StartAsync(Ct);
            KeysGateway.Server.Health.ReadinessMonitor monitor = provider.GetRequiredService<KeysGateway.Server.Health.ReadinessMonitor>();
            DateTime deadline = DateTime.UtcNow.AddSeconds(20);
            while (monitor.Report.Checked is null && DateTime.UtcNow < deadline)
            {
                await Task.Delay(50, Ct);
            }

            await hosted[0].StopAsync(Ct);
            Assert.Equal("Healthy", monitor.Report.Status);
        }

        Dispose(runtime);
        Assert.Contains(logs.Entries, e => e.EventId == 5213);
        Assert.Contains(logs.Entries, e => e.EventId == 5210 && e.Message.Contains("namespace:pg-a", StringComparison.Ordinal));
        Assert.Contains(logs.Entries, e => e.EventId == 5210 && e.Message.Contains("backend:", StringComparison.Ordinal));
    }

    public void Dispose()
    {
        pki.Dispose();
        Directory.Delete(dir, recursive: true);
    }

    private static void Dispose(GatewayRuntime runtime)
    {
        foreach (IDisposable d in runtime.Disposables)
        {
            d.Dispose();
        }
    }

    private GatewayConfiguration Config(string mode, string vaultUrl)
    {
        GatewayConfiguration config = new() { Mode = mode };
        config.MetadataStores["meta"] = new MetadataStoreConfiguration { Type = "InMemory" };
        config.Backends["dev"] = new BackendConfiguration();
        config.Namespaces["pg-a"] = new NamespaceConfiguration { Backend = "dev", MetadataStore = "meta" };
        config.Kmip.CertificatePath = Path.Combine(dir, "server.pem");
        config.Kmip.CertificateKeyPath = Path.Combine(dir, "server.key");
        config.Kmip.TrustedClientCaPaths.Add(Path.Combine(dir, "ca.pem"));
        config.Kmip.ClientRules.Add(new ClientRuleConfiguration { Name = "pg", Namespace = "pg-a", SubjectCommonName = "pg-tde-1" });
        config.Vault.Url = vaultUrl;
        config.Vault.Mounts.Add(new MountConfiguration { Path = "tde", Namespace = "pg-a" });
        config.Vault.Tokens.Add(new TokenConfiguration { Name = "pg", Namespace = "pg-a", TokenHash = new string('a', 64) });
        return config;
    }
}
