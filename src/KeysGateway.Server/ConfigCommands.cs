using System.Globalization;

using KeysGateway.Server.Configuration;
using KeysGateway.Server.Translations;

namespace KeysGateway.Server;

/// <summary>
/// The configuration commands: <c>config validate</c> checks a configuration offline as the server does at start-up, and
/// <c>config init</c> writes a starter configuration from non-secret inputs. Exit codes: 0 ok; 1 the configuration is
/// invalid; 2 usage error.
/// </summary>
internal static class ConfigCommands
{
    public const int Ok = 0;
    public const int Invalid = 1;
    public const int Usage = 2;

    private const string OutOption = "--out"; // fixed text: option names
    private const string ForceOption = "--force";
    private const string AcknowledgeOption = "--acknowledge-single-copy";
    private const string ClientCaOption = "--client-ca";

    private static readonly string[] Modes = ["Production", "Development"];
    private static readonly string[] CredentialKinds = ["ManagedIdentity", "ClientCertificate"];

    private static readonly HashSet<string> Flags = new(StringComparer.Ordinal) { ForceOption, AcknowledgeOption, "--no-kmip", "--no-vault", "--no-health" };

    private static readonly HashSet<string> ValueOptions = new(StringComparer.Ordinal)
    {
        OutOption, "--mode", "--backend", "--aws-region", "--aws-kms-key", "--aws-prefix", "--azure-key-id", "--azure-secrets-vault", "--azure-credential",
        "--azure-tenant-id", "--azure-client-id", "--azure-certificate", "--data-dir", "--namespace", "--kmip-port", "--vault-port", "--health-port",
        "--server-cert", "--server-key", ClientCaOption, "--pepper-file", "--log-file",
    };

    // The options whose values are paths written into the configuration.
    private static readonly string[] PathOptions = ["--data-dir", "--server-cert", "--server-key", ClientCaOption, "--pepper-file", "--log-file", "--azure-certificate"];

    /// <summary>Gets the usage text.</summary>
    public static string Help => ServerMessages.ConfigHelp.CurrentValue.ReplaceLineEndings();

    /// <summary>Runs <c>config validate</c> on a bound configuration.</summary>
    /// <param name="config">The configuration (relative paths resolved).</param>
    /// <param name="environment">Environment variable lookup.</param>
    /// <param name="output">Standard output.</param>
    /// <param name="error">Standard error.</param>
    /// <param name="configuration">The configuration root, to check the logging outputs (<c>Logging:File</c>, <c>Logging:Syslog</c>) too; or <see langword="null"/>.</param>
    /// <param name="contentRoot">The directory a relative log file path is resolved against.</param>
    /// <returns>0 if the configuration is valid, otherwise 1.</returns>
    public static int Validate(GatewayConfiguration config, Func<string, string?> environment, TextWriter output, TextWriter error, IConfiguration? configuration = null, string contentRoot = "")
    {
        List<string> errors = [.. GatewayComposer.Validate(config, environment)];
        if (configuration is not null)
        {
            errors.AddRange(Logging.SyslogLogging.Check(configuration));
            errors.AddRange(Logging.FileLogging.Check(configuration, contentRoot));
        }

        if (errors.Count > 0)
        {
            error.WriteLine(new GatewayConfigurationException(errors).Message);
            return Invalid;
        }

        output.WriteLine(ServerMessages.ConfigIsValid.CurrentValue);
        return Ok;
    }

    /// <summary>Reports a command that is not <c>validate</c> or <c>init</c>, or prints the usage.</summary>
    /// <param name="args">The arguments after <c>config</c>.</param>
    /// <param name="output">Standard output.</param>
    /// <param name="error">Standard error.</param>
    /// <returns>The exit code.</returns>
    public static int Other(IReadOnlyList<string> args, TextWriter output, TextWriter error)
    {
        if (args.Count > 0 && args[0] is "help" or "--help" or "-h")
        {
            output.WriteLine(Help);
            return Ok;
        }

        error.WriteLine(args.Count == 0 ? Help : ServerMessages.ConfigCommandUnknown.Filled(args[0]) + Environment.NewLine + ServerMessages.ConfigRunHelp.Filled(CommandLines.ConfigHelp));
        return Usage;
    }

    /// <summary>Runs <c>config init</c>.</summary>
    /// <param name="args">The options after <c>config init</c>.</param>
    /// <param name="output">Standard output.</param>
    /// <param name="error">Standard error.</param>
    /// <returns>The exit code: 0 written, 2 usage error (nothing is written).</returns>
    public static int Init(IReadOnlyList<string> args, TextWriter output, TextWriter error)
    {
        List<string> problems = [];
        Dictionary<string, string> values = new(StringComparer.Ordinal);
        HashSet<string> flags = new(StringComparer.Ordinal);
        List<string> clientCas = [];
        int index = 0;
        while (index < args.Count)
        {
            string arg = args[index++];
            if (Flags.Contains(arg))
            {
                flags.Add(arg);
            }
            else if (!ValueOptions.Contains(arg))
            {
                problems.Add(ServerMessages.ConfigInitUnknownOption.Filled(arg));
            }
            else if (index >= args.Count)
            {
                problems.Add(ServerMessages.ConfigInitOptionNeedsValue.Filled(arg));
            }
            else if (arg == ClientCaOption)
            {
                clientCas.Add(args[index++]);
            }
            else if (!values.TryAdd(arg, args[index++]))
            {
                problems.Add(ServerMessages.ConfigInitOptionRepeated.Filled(arg));
            }
        }

        StarterOptions options = new();
        string? file = values.GetValueOrDefault(OutOption);
        if (string.IsNullOrWhiteSpace(file))
        {
            problems.Add(ServerMessages.ConfigInitOptionRequired.Filled(OutOption));
        }

        ReadBackend(values, options, problems);
        ReadMode(values, options, problems);
        options.AwsRegion = values.GetValueOrDefault("--aws-region");
        options.AwsKmsKey = values.GetValueOrDefault("--aws-kms-key");
        options.AwsPrefix = values.GetValueOrDefault("--aws-prefix") ?? options.AwsPrefix;
        options.AzureKeyId = values.GetValueOrDefault("--azure-key-id");
        options.AzureSecretsVault = values.GetValueOrDefault("--azure-secrets-vault");
        options.AzureTenantId = values.GetValueOrDefault("--azure-tenant-id");
        options.AzureClientId = values.GetValueOrDefault("--azure-client-id");
        options.AzureCertificate = values.GetValueOrDefault("--azure-certificate");
        options.Namespace = values.GetValueOrDefault("--namespace") ?? options.Namespace;
        options.ServerCertificate = values.GetValueOrDefault("--server-cert");
        options.ServerKey = values.GetValueOrDefault("--server-key");
        options.PepperFile = values.GetValueOrDefault("--pepper-file");
        options.LogFile = values.GetValueOrDefault("--log-file");
        options.AcknowledgeSingleCopy = flags.Contains(AcknowledgeOption);
        foreach (string ca in clientCas)
        {
            options.ClientCas.Add(ca);
        }

        if (values.TryGetValue("--azure-credential", out string? credential))
        {
            if (CredentialKinds.Contains(credential, StringComparer.Ordinal))
            {
                options.AzureCredential = credential;
            }
            else
            {
                problems.Add(ServerMessages.ConfigInitInvalidChoice.Filled("--azure-credential", string.Join(", ", CredentialKinds), credential));
            }
        }

        if (string.IsNullOrWhiteSpace(values.GetValueOrDefault("--data-dir")))
        {
            problems.Add(ServerMessages.ConfigInitOptionRequired.Filled("--data-dir"));
        }

        options.DataDirectory = values.GetValueOrDefault("--data-dir");
        (options.KmipEnabled, options.KmipPort) = ReadEndpoint(values, flags, "--kmip-port", "--no-kmip", StarterConfiguration.DefaultKmipPort, problems);
        (options.VaultEnabled, options.VaultPort) = ReadEndpoint(values, flags, "--vault-port", "--no-vault", StarterConfiguration.DefaultVaultPort, problems);
        (options.HealthEnabled, options.HealthPort) = ReadEndpoint(values, flags, "--health-port", "--no-health", StarterConfiguration.DefaultHealthPort, problems);

        if (problems.Count == 0 && options.Backend.Length > 0)
        {
            problems.AddRange(StarterConfiguration.Check(options));
        }

        if (problems.Count > 0)
        {
            foreach (string problem in problems)
            {
                error.WriteLine(problem);
            }

            error.WriteLine(ServerMessages.ConfigRunHelp.Filled(CommandLines.ConfigHelp));
            return Usage;
        }

        int written = Write(options, file!, flags.Contains(ForceOption), output, error);
        if (written == Ok)
        {
            // Paths in the configuration resolve against the content root (the folder of the configuration), but the
            // --out path against the current directory: say so when a path in the configuration is relative.
            List<string> relative = [];
            foreach (string option in PathOptions)
            {
                bool isRelative = option == ClientCaOption
                    ? clientCas.Any(path => !Path.IsPathRooted(path))
                    : values.TryGetValue(option, out string? path) && !string.IsNullOrEmpty(path) && !Path.IsPathRooted(path);
                if (isRelative)
                {
                    relative.Add(option);
                }
            }

            if (relative.Count > 0)
            {
                output.WriteLine(ServerMessages.ConfigInitRelativePaths.Filled(string.Join(", ", relative), Path.GetDirectoryName(Path.GetFullPath(file!)) ?? string.Empty));
            }
        }

        return written;
    }

    private static int Write(StarterOptions options, string file, bool force, TextWriter output, TextWriter error)
    {
        using MemoryStream content = new();
        StarterConfiguration.Write(options, content);
        string text = System.Text.Encoding.UTF8.GetString(content.ToArray());
        try
        {
            if (force)
            {
                // Replace atomically: a new file next to the old one, then a move over it.
                string temporary = file + "." + Guid.NewGuid().ToString("N") + ".tmp";
                SecretFiles.WriteNew(temporary, text);
                try
                {
                    File.Move(temporary, file, overwrite: true);
                }
                catch
                {
                    File.Delete(temporary);
                    throw;
                }
            }
            else
            {
                SecretFiles.WriteNew(file, text);
            }
        }
        catch (SecretFileExistsException)
        {
            error.WriteLine(ServerMessages.ConfigInitFileExists.Filled(file, ForceOption));
            return Usage;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            error.WriteLine(ServerMessages.ConfigInitNotWritten.Filled(file, ex.GetType().Name));
            return Usage;
        }

        output.WriteLine(ServerMessages.ConfigInitWritten.Filled(file));
        output.WriteLine(ServerMessages.ConfigInitCheckNext.Filled(CommandLines.ConfigValidate));
        if (options.Backend == "development")
        {
            output.WriteLine(ServerMessages.ConfigInitDevelopmentKeyNext.Filled(StarterConfiguration.DevelopmentKeyVariable));
        }

        return Ok;
    }

    private static void ReadBackend(Dictionary<string, string> values, StarterOptions options, List<string> problems)
    {
        string? backend = values.GetValueOrDefault("--backend");
        if (backend is null)
        {
            problems.Add(ServerMessages.ConfigInitOptionRequired.Filled("--backend"));
        }
        else if (!StarterConfiguration.Backends.Contains(backend, StringComparer.Ordinal))
        {
            problems.Add(ServerMessages.ConfigInitInvalidChoice.Filled("--backend", string.Join(", ", StarterConfiguration.Backends), backend));
        }
        else
        {
            options.Backend = backend;
        }
    }

    // The mode defaults to Production, and to Development for the development backend, which Production refuses.
    private static void ReadMode(Dictionary<string, string> values, StarterOptions options, List<string> problems)
    {
        options.Mode = options.Backend == "development" ? "Development" : "Production";
        if (!values.TryGetValue("--mode", out string? mode))
        {
            return;
        }

        string? canonical = Modes.FirstOrDefault(m => string.Equals(m, mode, StringComparison.OrdinalIgnoreCase));
        if (canonical is null)
        {
            problems.Add(ServerMessages.ConfigInitInvalidChoice.Filled("--mode", string.Join(", ", Modes), mode));
        }
        else
        {
            options.Mode = canonical;
        }
    }

    private static (bool Enabled, int Port) ReadEndpoint(
        Dictionary<string, string> values, HashSet<string> flags, string portOption, string offOption, int defaultPort, List<string> problems)
    {
        bool hasPort = values.TryGetValue(portOption, out string? text);
        if (flags.Contains(offOption))
        {
            if (hasPort)
            {
                problems.Add(ServerMessages.ConfigInitConflictingOptions.Filled(portOption, offOption));
            }

            return (false, defaultPort);
        }

        if (!hasPort)
        {
            return (true, defaultPort);
        }

        if (!int.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out int port) || port is < 1 or > 65535)
        {
            problems.Add(ServerMessages.ConfigInitInvalidPort.Filled(portOption, text!));
            return (true, defaultPort);
        }

        return (true, port);
    }
}
