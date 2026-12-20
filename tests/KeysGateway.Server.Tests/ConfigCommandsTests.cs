using System.Net;
using System.Security.Cryptography.X509Certificates;

using KeysGateway.Server.Configuration;
using KeysGateway.TestUtilities;

using Microsoft.Extensions.Configuration;

namespace KeysGateway.Server.Tests;

/// <summary><c>config init</c> writes a starter configuration that <c>config validate</c> (and the server) accepts.</summary>
public sealed class ConfigCommandsTests : IDisposable
{
    private const string DevelopmentKey = "KEYSGATEWAY_DEVELOPMENT_KEY";

    private readonly string dir = Path.Combine(Path.GetTempPath(), "kg-config-" + Guid.NewGuid().ToString("N"));
    private readonly string pepperContent = Convert.ToBase64String(Enumerable.Range(100, 32).Select(i => (byte)i).ToArray());
    private readonly Dictionary<string, string> env;

    public ConfigCommandsTests()
    {
        Directory.CreateDirectory(dir);
        Directory.CreateDirectory(Path.Combine(dir, "data")); // the configuration check requires the data directory to exist
        using TestPki pki = TestPki.Create();
        using X509Certificate2 server = pki.IssueServer(["localhost"], [IPAddress.Loopback]);
        pki.ExportPem(dir, new Dictionary<string, X509Certificate2> { ["server"] = server });
        File.WriteAllText(PepperFile, pepperContent);
        env = new(StringComparer.Ordinal) { [DevelopmentKey] = Convert.ToBase64String(new byte[32]) };
    }

    private string PepperFile => Path.Combine(dir, "pepper");

    private string OutFile => Path.Combine(dir, "out", "appsettings.json");

    public void Dispose() => Directory.Delete(dir, recursive: true);

    public static TheoryData<string[]> Backends => new()
    {
        { ["--backend", "aws", "--aws-region", "eu-west-1", "--aws-kms-key", "alias/kek"] },
        { ["--backend", "azure", "--azure-key-id", "https://kek.vault.azure.net/keys/kek", "--azure-secrets-vault", "https://secrets.vault.azure.net/"] },
        {
            [
                "--backend", "azure", "--azure-key-id", "https://kek.vault.azure.net/keys/kek", "--azure-secrets-vault", "https://secrets.vault.azure.net/",
                "--azure-credential", "ClientCertificate", "--azure-tenant-id", "tenant", "--azure-client-id", "client", "--azure-certificate", "azure.pem",
            ]
        },
        { ["--backend", "sqlite-aws", "--aws-region", "eu-west-1", "--aws-kms-key", "alias/kek", "--acknowledge-single-copy"] },
        { ["--backend", "sqlite-azure", "--azure-key-id", "https://kek.vault.azure.net/keys/kek", "--acknowledge-single-copy"] },
        { ["--backend", "development", "--acknowledge-single-copy"] },
    };

    [Theory]
    [MemberData(nameof(Backends))]
    public void Init_output_validates_for_each_backend(string[] backendArguments)
    {
        (int exit, _, string error) = Init([.. backendArguments, .. Common()]);
        Assert.True(exit == 0, error);

        GatewayConfiguration config = Load(OutFile);
        Assert.Equal(backendArguments.Contains("development") ? "Development" : "Production", config.Mode);
        foreach (BackendConfiguration backend in config.Backends.Values)
        {
            // The certificate file of a ClientCertificate credential is checked like a pepper file.
            if (backend.AzureCredential.CertificatePath is { Length: > 0 } certificate)
            {
                File.WriteAllText(certificate, "-----BEGIN PRIVATE KEY-----");
            }
        }

        IReadOnlyList<string> errors = GatewayComposer.Validate(config, env.GetValueOrDefault);
        Assert.True(errors.Count == 0, string.Join(Environment.NewLine, errors));
        Assert.Equal(PepperFile, config.Vault.TokenPepperFile);
        Assert.Equal(PepperFile, config.Kmip.CredentialPepperFile);
        Assert.Equal(Path.Combine(dir, "data", "meta.db"), config.MetadataStores["primary"].Path);
        Assert.Equal("default", Assert.Single(config.Namespaces).Key);
        Assert.Equal("tde", Assert.Single(config.Vault.Mounts).Path);
    }

    [Fact]
    public void Validate_reports_every_error_without_creating_databases()
    {
        string data = Path.Combine(dir, "validate-data");
        GatewayConfiguration config = new() { Mode = "Production" };
        config.MetadataStores["primary"] = new MetadataStoreConfiguration { Type = "Sqlite", Path = Path.Combine(data, "meta.db") };
        config.MetadataStores["scratch"] = new MetadataStoreConfiguration { Type = "InMemory" };
        config.Backends["local"] = new BackendConfiguration
        {
            Store = new MaterialStoreConfiguration { Type = "SqliteMaterial", Path = Path.Combine(data, "material.db"), AcknowledgeSingleCopy = true },
            Protector = new ProtectorConfiguration { Type = "Development" },
        };
        config.Backends["aws"] = new BackendConfiguration
        {
            Store = new MaterialStoreConfiguration { Type = "AwsSecretsManager" },
            Protector = new ProtectorConfiguration { Type = "AwsKms", Region = "eu-west-1" },
        };
        config.Namespaces["pg-a"] = new NamespaceConfiguration { Backend = "missing", MetadataStore = "primary" };
        config.Kmip.CertificatePath = Path.Combine(dir, "absent.pem");
        config.Kmip.CertificateKeyPath = Path.Combine(dir, "absent.key");
        config.Vault.Url = "http://127.0.0.1:8200";

        IReadOnlyList<string> errors = GatewayComposer.Validate(config, _ => null);

        Assert.Contains(errors, e => e.Contains("MetadataStores:scratch", StringComparison.Ordinal));
        Assert.Contains(errors, e => e.Contains("Backends:local", StringComparison.Ordinal) && e.Contains("Development", StringComparison.Ordinal));
        Assert.Contains(errors, e => e.Contains("Backends:local", StringComparison.Ordinal) && e.Contains("BackupDirectory", StringComparison.Ordinal));
        Assert.Contains(errors, e => e.Contains("Backends:aws:Store: Region is required", StringComparison.Ordinal));
        Assert.Contains(errors, e => e.Contains("Backends:aws:Protector: Region and KeyId are required", StringComparison.Ordinal));
        Assert.Contains(errors, e => e.Contains("Namespaces:pg-a", StringComparison.Ordinal) && e.Contains("missing", StringComparison.Ordinal));
        Assert.Contains(errors, e => e.Contains("Kmip", StringComparison.Ordinal) && e.Contains("absent.pem", StringComparison.Ordinal));
        Assert.Contains(errors, e => e.Contains("TrustedClientCaPaths", StringComparison.Ordinal));
        Assert.Contains(errors, e => e.Contains("plain HTTP", StringComparison.Ordinal));
        Assert.Contains(errors, e => e.Contains("KEYSGATEWAY_TOKEN_PEPPER", StringComparison.Ordinal));
        Assert.False(Directory.Exists(data)); // nothing is created: no database, no backup directory
    }

    [Fact]
    public void Validate_command_prints_every_error_and_exits_with_1_or_0()
    {
        using StringWriter badOutput = new();
        using StringWriter badError = new();
        Assert.Equal(1, ConfigCommands.Validate(new GatewayConfiguration(), _ => null, badOutput, badError));
        Assert.Contains("Kmip", badError.ToString(), StringComparison.Ordinal);
        Assert.Equal(string.Empty, badOutput.ToString());

        (int exit, _, string initError) = Init("--backend", "aws", "--aws-region", "eu-west-1", "--aws-kms-key", "alias/kek", Common());
        Assert.True(exit == 0, initError);
        using StringWriter output = new();
        using StringWriter error = new();
        Assert.Equal(0, ConfigCommands.Validate(Load(OutFile), env.GetValueOrDefault, output, error));
        Assert.Contains("valid", output.ToString(), StringComparison.Ordinal);
        Assert.Equal(string.Empty, error.ToString());
    }

    [Fact]
    public void Validate_command_checks_the_log_file_and_syslog_sections_without_creating_anything()
    {
        (int exit, _, string initError) = Init("--backend", "aws", "--aws-region", "eu-west-1", "--aws-kms-key", "alias/kek", Common());
        Assert.True(exit == 0, initError);
        string logDirectory = Path.Combine(dir, "logs");
        IConfiguration valid = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Logging:File:Path"] = Path.Combine("logs", "gateway.log"),
            ["Logging:Syslog:Enabled"] = "true",
            ["Logging:Syslog:Transport"] = "Udp",
            ["Logging:Syslog:Host"] = "127.0.0.1",
        }).Build();
        using StringWriter okOutput = new();
        using StringWriter okError = new();
        Assert.Equal(0, ConfigCommands.Validate(Load(OutFile), env.GetValueOrDefault, okOutput, okError, valid, dir));
        Assert.Equal(string.Empty, okError.ToString());
        Assert.False(Directory.Exists(logDirectory));

        IConfiguration invalid = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Logging:File:Path"] = dir,
            ["Logging:File:RollSizeBytes"] = "1",
            ["Logging:Syslog:Enabled"] = "true",
            ["Logging:Syslog:Transport"] = "Tcp",
            ["Logging:Syslog:CaFile"] = "ca.pem",
        }).Build();
        using StringWriter badOutput = new();
        using StringWriter badError = new();
        Assert.Equal(1, ConfigCommands.Validate(Load(OutFile), env.GetValueOrDefault, badOutput, badError, invalid, dir));
        string text = badError.ToString();
        Assert.Contains("Logging:File", text, StringComparison.Ordinal);
        Assert.Contains("RollSizeBytes", text, StringComparison.Ordinal);
        Assert.Contains("Logging:Syslog", text, StringComparison.Ordinal);
        Assert.Contains("Host", text, StringComparison.Ordinal);
        Assert.Contains("CaFile", text, StringComparison.Ordinal);
        Assert.Equal(string.Empty, badOutput.ToString());
    }

    [Fact]
    public void Non_numeric_logging_values_are_reported_as_problems_not_crashes()
    {
        IConfiguration bad = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Logging:File:Path"] = "x.log",
            ["Logging:File:RollSizeBytes"] = "abc",
            ["Logging:Syslog:Enabled"] = "true",
            ["Logging:Syslog:Port"] = "x",
        }).Build();
        (int exit, _, string initError) = Init("--backend", "aws", "--aws-region", "eu-west-1", "--aws-kms-key", "alias/kek", Common());
        Assert.True(exit == 0, initError);
        using StringWriter output = new();
        using StringWriter error = new();
        Assert.Equal(1, ConfigCommands.Validate(Load(OutFile), env.GetValueOrDefault, output, error, bad, dir));
        Assert.Contains("Logging:File", error.ToString(), StringComparison.Ordinal);
        Assert.Contains("Logging:Syslog", error.ToString(), StringComparison.Ordinal);

        // The start-up path reports the same problems.
        using StringWriter startup = new();
        Assert.NotEmpty(Logging.FileLogging.AddFileLog(Microsoft.Extensions.Hosting.Host.CreateApplicationBuilder().Logging, bad, dir, startup));
    }

    [Fact]
    public void Development_backend_reports_a_missing_development_key_like_the_server()
    {
        (int exit, _, _) = Init("--backend", "development", "--acknowledge-single-copy", Common());
        Assert.Equal(0, exit);
        IReadOnlyList<string> errors = GatewayComposer.Validate(Load(OutFile), _ => null);
        Assert.Contains(errors, e => e.Contains(DevelopmentKey, StringComparison.Ordinal));
    }

    [Fact]
    public void Init_refuses_existing_file_without_force()
    {
        Directory.CreateDirectory(Path.GetDirectoryName(OutFile)!);
        File.WriteAllText(OutFile, "existing");

        (int exit, _, string error) = Init("--backend", "aws", "--aws-region", "eu-west-1", "--aws-kms-key", "alias/kek", Common());
        Assert.Equal(2, exit);
        Assert.Contains(OutFile, error, StringComparison.Ordinal);
        Assert.Equal("existing", File.ReadAllText(OutFile));

        (exit, _, error) = Init("--backend", "aws", "--aws-region", "eu-west-1", "--aws-kms-key", "alias/kek", "--force", Common());
        Assert.True(exit == 0, error);
        Assert.Contains("AwsKms", File.ReadAllText(OutFile), StringComparison.Ordinal);
        Assert.Equal([OutFile], Directory.GetFiles(Path.GetDirectoryName(OutFile)!)); // no temporary file is left
    }

    [Theory]
    [InlineData("--frobnicate", "1")]
    [InlineData("--backend", "oracle")]
    [InlineData("--backend", "aws", "--backend", "aws")]
    [InlineData("--azure-credential", "Kerberos")]
    [InlineData("--kmip-port", "6000", "--no-kmip")]
    [InlineData("--mode", "Staging")]
    [InlineData("--kmip-port", "not-a-number")]
    [InlineData("--kmip-port", "70000")]
    [InlineData("positional")]
    public void Init_rejects_unknown_option_and_bad_values(params string[] bad)
    {
        string[] backend = bad.Contains("--backend") ? [] : ["--backend", "aws"];
        (int exit, string output, string error) = Init([.. bad, .. backend, "--aws-region", "r", "--aws-kms-key", "k", .. Common()]);
        Assert.Equal(2, exit);
        Assert.NotEmpty(error);
        Assert.Equal(string.Empty, output);
        Assert.False(File.Exists(OutFile));
    }

    [Theory]
    [InlineData("--aws-region")]
    [InlineData("--out")]
    public void Init_rejects_an_option_without_value(string option)
    {
        (int exit, _, string error) = Init("--backend", "aws", "--aws-region", "r", "--aws-kms-key", "k", "--out", OutFile, option);
        Assert.Equal(2, exit);
        Assert.Contains(option, error, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("aws", "--aws-region")]
    [InlineData("aws", "--aws-kms-key")]
    [InlineData("azure", "--azure-key-id")]
    [InlineData("azure", "--azure-secrets-vault")]
    [InlineData("sqlite-azure", "--azure-key-id")]
    public void Init_requires_the_options_of_the_backend(string backend, string missing)
    {
        string[] all =
        [
            "--aws-region", "r", "--aws-kms-key", "k", "--azure-key-id", "https://kek.vault.azure.net/keys/k", "--azure-secrets-vault", "https://s.vault.azure.net/", "--acknowledge-single-copy",
        ];
        List<string> arguments = ["--backend", backend];
        int index = 0;
        while (index < all.Length)
        {
            if (all[index] == missing)
            {
                index += 2; // the option and its value
            }
            else
            {
                arguments.Add(all[index++]);
            }
        }

        (int exit, _, string error) = Init([.. arguments, .. Common()]);
        Assert.Equal(2, exit);
        Assert.Contains(missing, error, StringComparison.Ordinal);
        Assert.False(File.Exists(OutFile));
    }

    [Fact]
    public void Sqlite_backend_requires_explicit_single_copy_acknowledgement()
    {
        foreach (string backend in new[] { "sqlite-aws", "sqlite-azure", "development" })
        {
            (int exit, _, string error) = Init("--backend", backend, "--aws-region", "r", "--aws-kms-key", "k", "--azure-key-id", "https://k.vault.azure.net/keys/k", Common());
            Assert.Equal(2, exit);
            Assert.Contains("--acknowledge-single-copy", error, StringComparison.Ordinal);
            Assert.False(File.Exists(OutFile));
        }

        (int ok, _, string okError) = Init("--backend", "sqlite-aws", "--aws-region", "r", "--aws-kms-key", "k", "--acknowledge-single-copy", Common());
        Assert.True(ok == 0, okError);
        GatewayConfiguration config = Load(OutFile);
        MaterialStoreConfiguration store = config.Backends.Values.Single().Store;
        Assert.True(store.AcknowledgeSingleCopy);
        Assert.Equal(Path.Combine(dir, "data", "backups"), store.BackupDirectory);
        Assert.Equal(Path.Combine(dir, "data", "material.db"), store.Path);
    }

    [Fact]
    public void Development_backend_cannot_be_combined_with_production_mode()
    {
        (int exit, _, string error) = Init("--backend", "development", "--mode", "Production", "--acknowledge-single-copy", Common());
        Assert.Equal(2, exit);
        Assert.Contains("Development", error, StringComparison.Ordinal);
        Assert.False(File.Exists(OutFile));
    }

    [Fact]
    public void Init_output_contains_no_secret()
    {
        (int exit, _, string error) = Init("--backend", "aws", "--aws-region", "eu-west-1", "--aws-kms-key", "alias/kek", Common());
        Assert.True(exit == 0, error);
        string text = File.ReadAllText(OutFile);
        Assert.DoesNotContain(pepperContent, text, StringComparison.Ordinal);
        Assert.Contains(PepperFile.Replace("\\", "\\\\", StringComparison.Ordinal), text, StringComparison.Ordinal); // only the name of the pepper file
        Assert.DoesNotContain("TokenHash", text, StringComparison.Ordinal);
        Assert.DoesNotContain("PRIVATE KEY", text, StringComparison.Ordinal);
    }

    [Fact]
    public void Init_notes_relative_paths_that_resolve_against_the_content_root()
    {
        (int exit, string output, string error) = Init(
            "--backend", "development", "--acknowledge-single-copy", "--out", OutFile, "--data-dir", "../data", "--server-cert", "certs/server.pem",
            "--server-key", Path.Combine(dir, "server.key"), "--client-ca", Path.Combine(dir, "ca.pem"), "--client-ca", "certs/ca2.pem", "--pepper-file", "secrets/token-pepper");
        Assert.True(exit == 0, error);
        string note = output.Split('\n').Single(line => line.Contains("are relative", StringComparison.Ordinal));
        Assert.Contains("--data-dir, --server-cert, --client-ca, --pepper-file", note, StringComparison.Ordinal);
        Assert.DoesNotContain("--server-key", note, StringComparison.Ordinal);
        Assert.Contains(Path.GetDirectoryName(Path.GetFullPath(OutFile))!, note, StringComparison.Ordinal);
    }

    [Fact]
    public void Init_prints_no_relative_path_note_for_absolute_paths()
    {
        (int exit, string output, string error) = Init("--backend", "development", "--acknowledge-single-copy", Common());
        Assert.True(exit == 0, error);
        Assert.DoesNotContain("are relative", output, StringComparison.Ordinal);
    }

    [Fact]
    public void Endpoint_options_set_ports_and_switch_endpoints_off()
    {
        (int exit, _, string error) = Init(
            "--backend", "aws", "--aws-region", "r", "--aws-kms-key", "k", "--kmip-port", "6000", "--no-vault", "--health-port", "6001", "--log-file", "/var/log/keysgateway/gateway.log", Common());
        Assert.True(exit == 0, error);
        GatewayConfiguration config = Load(OutFile);
        Assert.True(config.Kmip.Enabled);
        Assert.Equal(6000, config.Kmip.Port);
        Assert.False(config.Vault.Enabled);
        Assert.True(config.Health.Enabled);
        Assert.Equal("http://127.0.0.1:6001", config.Health.Url);
        IConfigurationRoot root = new ConfigurationBuilder().AddJsonFile(OutFile, optional: false).Build();
        Assert.Equal("/var/log/keysgateway/gateway.log", root["Logging:File:Path"]);
        Assert.Empty(GatewayComposer.Validate(config, env.GetValueOrDefault));

        File.Delete(OutFile);
        (exit, _, error) = Init("--backend", "aws", "--aws-region", "r", "--aws-kms-key", "k", "--no-kmip", "--no-health", Common());
        Assert.True(exit == 0, error);
        config = Load(OutFile);
        Assert.False(config.Kmip.Enabled);
        Assert.False(config.Health.Enabled);
        Assert.True(config.Vault.Enabled);
        Assert.Null(new ConfigurationBuilder().AddJsonFile(OutFile, optional: false).Build()["Logging:File:Path"]);
    }

    private string[] Common() =>
    [
        "--out", OutFile, "--data-dir", Path.Combine(dir, "data"), "--server-cert", Path.Combine(dir, "server.pem"), "--server-key", Path.Combine(dir, "server.key"),
        "--client-ca", Path.Combine(dir, "ca.pem"), "--pepper-file", PepperFile,
    ];

    private static (int Exit, string Output, string Error) Init(params object[] arguments)
    {
        string[] args = [.. arguments.SelectMany(a => a is string[] many ? many : [(string)a])];
        using StringWriter output = new();
        using StringWriter error = new();
        int exit = ConfigCommands.Init(args, output, error);
        return (exit, output.ToString(), error.ToString());
    }

    private static GatewayConfiguration Load(string file)
    {
        GatewayConfiguration config = new();
        new ConfigurationBuilder().AddJsonFile(file, optional: false).Build().GetSection(GatewayConfiguration.SectionName).Bind(config);
        return config;
    }
}
