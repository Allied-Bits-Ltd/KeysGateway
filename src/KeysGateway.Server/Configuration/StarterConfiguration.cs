using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;

using KeysGateway.Server.Translations;

namespace KeysGateway.Server.Configuration;

/// <summary>Writes the starter configuration of <c>config init</c>. It contains settings and file names, never a secret.</summary>
internal static class StarterConfiguration
{
    public const int DefaultKmipPort = 5696;
    public const int DefaultVaultPort = 8200;
    public const int DefaultHealthPort = 8201;
    public const string DevelopmentKeyVariable = "KEYSGATEWAY_DEVELOPMENT_KEY";
    public const string ExampleFile = "appsettings.example.json"; // fixed text: a file name

    private const string MetadataStoreName = "primary";
    private const string MountPath = "tde";

    private static readonly JsonSerializerOptions Json = new() { WriteIndented = true, Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping };

    /// <summary>Gets the backends that <c>config init</c> can write.</summary>
    public static IReadOnlyList<string> Backends { get; } = ["aws", "azure", "sqlite-aws", "sqlite-azure", "development"];

    /// <summary>Gets a value indicating whether a backend keeps the key material in a local SQLite database.</summary>
    /// <param name="backend">The backend.</param>
    /// <returns><see langword="true"/> for <c>sqlite-aws</c>, <c>sqlite-azure</c> and <c>development</c>.</returns>
    public static bool IsSingleCopy(string backend) => backend is "sqlite-aws" or "sqlite-azure" or "development";

    /// <summary>Checks that the options describe a configuration that can be written.</summary>
    /// <param name="o">The options.</param>
    /// <returns>The usage problems; empty if there are none.</returns>
    public static IReadOnlyList<string> Check(StarterOptions o)
    {
        List<string> problems = [];
        string backend = o.Backend;
        if (backend is "aws" or "sqlite-aws")
        {
            Require(o.AwsRegion, "--aws-region");
            Require(o.AwsKmsKey, "--aws-kms-key");
        }

        if (backend is "azure" or "sqlite-azure")
        {
            Require(o.AzureKeyId, "--azure-key-id");
            if (o.AzureCredential == "ClientCertificate")
            {
                Require(o.AzureTenantId, "--azure-tenant-id");
                Require(o.AzureClientId, "--azure-client-id");
                Require(o.AzureCertificate, "--azure-certificate");
            }
        }

        if (backend == "azure")
        {
            Require(o.AzureSecretsVault, "--azure-secrets-vault");
        }

        if (backend == "development" && !string.Equals(o.Mode, "Development", StringComparison.Ordinal))
        {
            problems.Add(ServerMessages.ConfigInitDevelopmentNeedsDevelopmentMode.Filled(backend, o.Mode));
        }

        if (IsSingleCopy(backend) && !o.AcknowledgeSingleCopy)
        {
            problems.Add(ServerMessages.ConfigInitSingleCopy.Filled(backend, "--acknowledge-single-copy"));
        }

        return problems;

        void Require(string? value, string option)
        {
            if (string.IsNullOrWhiteSpace(value))
            {
                problems.Add(ServerMessages.ConfigInitBackendOptionRequired.Filled(backend, option));
            }
        }
    }

    /// <summary>Writes the starter configuration as indented JSON, with <c>//</c> comments at the top, in UTF-8 without a byte order mark.</summary>
    /// <param name="o">The options; <see cref="Check"/> found no problem.</param>
    /// <param name="stream">The destination.</param>
    public static void Write(StarterOptions o, Stream stream)
    {
        ArgumentNullException.ThrowIfNull(o);
        ArgumentNullException.ThrowIfNull(stream);
        StringBuilder text = new();
        string header = ServerMessages.StarterHeader.Filled(ExampleFile, CommandLines.TokenCreate, CommandLines.AdminCheck);
        foreach (string line in header.ReplaceLineEndings("\n").Split('\n'))
        {
            text.Append("// ").Append(line).Append('\n');
        }

        if (o.Backend == "development")
        {
            text.Append("// ").Append(ServerMessages.StarterDevelopmentKey.Filled(DevelopmentKeyVariable)).Append('\n');
        }

        text.Append(Build(o).ToJsonString(Json)).Append('\n');
        stream.Write(new UTF8Encoding(encoderShouldEmitUTF8Identifier: false).GetBytes(text.ToString()));
    }

    private static JsonObject Build(StarterOptions o)
    {
        string data = o.DataDirectory ?? string.Empty;
        string backendName = o.Backend switch
        {
            "aws" or "sqlite-aws" => "aws",
            "azure" or "sqlite-azure" => "azure",
            _ => "local",
        };

        JsonObject backend = new() { ["Store"] = Store(o, data), ["Protector"] = Protector(o) };
        if (o.Backend is "azure" or "sqlite-azure")
        {
            backend["AzureCredential"] = Compact(new JsonObject
            {
                ["Kind"] = o.AzureCredential,
                ["ClientId"] = Text(o.AzureClientId),
                ["TenantId"] = o.AzureCredential == "ClientCertificate" ? Text(o.AzureTenantId) : null,
                ["CertificatePath"] = o.AzureCredential == "ClientCertificate" ? Text(o.AzureCertificate) : null,
            });
        }

        JsonObject kmip = new() { ["Enabled"] = o.KmipEnabled };
        if (o.KmipEnabled)
        {
            kmip["Address"] = "0.0.0.0";
            kmip["Port"] = o.KmipPort;
            kmip["CertificatePath"] = Text(o.ServerCertificate);
            kmip["CertificateKeyPath"] = Text(o.ServerKey);
            kmip["TrustedClientCaPaths"] = new JsonArray([.. o.ClientCas.Select(c => (JsonNode?)JsonValue.Create(c))]);
            kmip["ClientRules"] = new JsonArray();
            kmip["CredentialPepperFile"] = Text(o.PepperFile);
        }

        JsonObject vault = new() { ["Enabled"] = o.VaultEnabled };
        if (o.VaultEnabled)
        {
            vault["Url"] = "https://0.0.0.0:" + o.VaultPort.ToString(System.Globalization.CultureInfo.InvariantCulture);
            vault["CertificatePath"] = Text(o.ServerCertificate);
            vault["CertificateKeyPath"] = Text(o.ServerKey);
            vault["TokenPepperFile"] = Text(o.PepperFile);
            vault["Mounts"] = new JsonArray(new JsonObject { ["Path"] = MountPath, ["Namespace"] = o.Namespace, ["WritePolicy"] = "WriteOnce" });
            vault["Tokens"] = new JsonArray();
        }

        JsonObject health = new() { ["Enabled"] = o.HealthEnabled };
        if (o.HealthEnabled)
        {
            health["Url"] = "http://127.0.0.1:" + o.HealthPort.ToString(System.Globalization.CultureInfo.InvariantCulture);
        }

        JsonObject section = new()
        {
            ["Mode"] = o.Mode,
            ["MetadataStores"] = new JsonObject { [MetadataStoreName] = new JsonObject { ["Type"] = "Sqlite", ["Path"] = System.IO.Path.Combine(data, "meta.db") } },
            [nameof(GatewayConfiguration.Backends)] = new JsonObject { [backendName] = backend },
            ["Namespaces"] = new JsonObject { [o.Namespace] = new JsonObject { ["Backend"] = backendName, ["MetadataStore"] = MetadataStoreName } },
            ["Kmip"] = Compact(kmip),
            ["Vault"] = Compact(vault),
            ["Health"] = health,
        };
        JsonObject root = new() { [GatewayConfiguration.SectionName] = section };
        if (!string.IsNullOrEmpty(o.LogFile))
        {
            root["Logging"] = new JsonObject { ["File"] = new JsonObject { ["Path"] = o.LogFile } };
        }

        return root;
    }

    private static JsonObject Store(StarterOptions o, string data) => o.Backend switch
    {
        "aws" => new JsonObject { ["Type"] = "AwsSecretsManager", ["Region"] = o.AwsRegion, ["Prefix"] = o.AwsPrefix },
        "azure" => new JsonObject { ["Type"] = "AzureKeyVaultSecrets", ["VaultUri"] = o.AzureSecretsVault, ["Prefix"] = "kg" },
        _ => new JsonObject
        {
            ["Type"] = "SqliteMaterial",
            ["Path"] = System.IO.Path.Combine(data, "material.db"),
            ["AcknowledgeSingleCopy"] = true,
            ["BackupDirectory"] = System.IO.Path.Combine(data, "backups"),
        },
    };

    private static JsonObject Protector(StarterOptions o) => o.Backend switch
    {
        "aws" or "sqlite-aws" => new JsonObject { ["Type"] = "AwsKms", ["Region"] = o.AwsRegion, ["KeyId"] = o.AwsKmsKey },
        "azure" or "sqlite-azure" => new JsonObject { ["Type"] = "AzureKeyVaultKey", ["KeyId"] = o.AzureKeyId },
        _ => new JsonObject { ["Type"] = "Development", ["DevelopmentKeyEnvironmentVariable"] = DevelopmentKeyVariable },
    };

    private static JsonValue? Text(string? value) => string.IsNullOrWhiteSpace(value) ? null : JsonValue.Create(value);

    // A setting that is not known is left out, so that validation reports it as missing.
    private static JsonObject Compact(JsonObject node)
    {
        foreach (string name in node.Where(p => p.Value is null).Select(p => p.Key).ToList())
        {
            node.Remove(name);
        }

        return node;
    }
}
