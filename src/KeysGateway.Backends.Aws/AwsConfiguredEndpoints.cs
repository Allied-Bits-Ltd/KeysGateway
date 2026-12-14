using KeysGateway.Backends.Aws.Translations;

namespace KeysGateway.Backends.Aws;

/// <summary>
/// Finds endpoint URLs configured for the AWS SDK in the environment or the shared AWS files that the SDK's credential
/// providers would follow.
/// </summary>
/// <remarks>
/// The KMS and Secrets Manager clients ignore configured endpoint URLs, but the STS and SSO clients that the SDK's
/// default credential chain creates (web identity, profiles with <c>role_arn</c>, SSO) do not: they follow
/// <c>AWS_ENDPOINT_URL</c>, <c>AWS_ENDPOINT_URL_STS</c> and <c>endpoint_url</c> in the profile, and the SDK offers no
/// way to give them a client configuration of their own. A redirected STS call receives the web identity token or the
/// signed source credentials, and its answer becomes the gateway's credentials. So, when the default chain is used, a
/// configured endpoint URL is refused, unless <c>AWS_IGNORE_CONFIGURED_ENDPOINT_URLS</c> is <c>true</c>, which makes
/// every SDK client, the credential providers' included, ignore them.
/// </remarks>
internal static class AwsConfiguredEndpoints
{
    /// <summary>The environment variable that makes every SDK client ignore configured endpoint URLs.</summary>
    public const string IgnoreVariable = "AWS_IGNORE_CONFIGURED_ENDPOINT_URLS"; // fixed text: AWS SDK variable name

    private const string EndpointUrlKey = "endpoint_url"; // fixed text: AWS shared config key
    private const int MaxProfileChain = 10;

    // fixed text: AWS SDK variable names
    private static readonly string[] EndpointVariables =
        ["AWS_ENDPOINT_URL", "AWS_ENDPOINT_URL_STS", "AWS_ENDPOINT_URL_SSO", "AWS_ENDPOINT_URL_SSO_OIDC"];

    // fixed text: service keys of a [services] section in the shared config file
    private static readonly string[] CredentialServices = ["sts", "sso", "sso_oidc", "sso-oidc"];

    /// <summary>Throws when the credential providers would follow a configured endpoint URL.</summary>
    /// <exception cref="InvalidOperationException">An endpoint URL is configured and not ignored.</exception>
    public static void ThrowIfConfigured() => ThrowIfConfigured(Environment.GetEnvironmentVariable, ReadFile);

    /// <summary>Throws when the credential providers would follow a configured endpoint URL.</summary>
    /// <param name="environment">Environment variable lookup.</param>
    /// <param name="readFile">Reads a file; <see langword="null"/> when it does not exist.</param>
    /// <exception cref="InvalidOperationException">An endpoint URL is configured and not ignored.</exception>
    public static void ThrowIfConfigured(Func<string, string?> environment, Func<string, string?> readFile)
    {
        IReadOnlyList<string> sources = Find(environment, readFile);
        if (sources.Count > 0)
        {
            throw new InvalidOperationException(AwsMessages.EndpointUrlConfigured.Filled(string.Join(", ", sources), IgnoreVariable));
        }
    }

    /// <summary>Lists where an endpoint URL that the credential providers would follow is configured.</summary>
    /// <param name="environment">Environment variable lookup.</param>
    /// <param name="readFile">Reads a file; <see langword="null"/> when it does not exist.</param>
    /// <returns>The variable names and profile settings; empty when none is set or when they are all ignored.</returns>
    public static IReadOnlyList<string> Find(Func<string, string?> environment, Func<string, string?> readFile)
    {
        ArgumentNullException.ThrowIfNull(environment);
        ArgumentNullException.ThrowIfNull(readFile);
        if (string.Equals(environment(IgnoreVariable)?.Trim(), "true", StringComparison.OrdinalIgnoreCase))
        {
            return [];
        }

        List<string> sources = [.. EndpointVariables.Where(name => !string.IsNullOrWhiteSpace(environment(name)))];

        // The SDK looks in AWS_CONFIG_FILE and AWS_SHARED_CREDENTIALS_FILE, or in .aws under the home folder; check
        // every home folder it might use.
        List<string> homes = [Environment.GetFolderPath(Environment.SpecialFolder.UserProfile)];
        if (environment("HOME") is { Length: > 0 } home && !homes.Contains(home, StringComparer.Ordinal))
        {
            homes.Add(home);
        }

        List<string> configPaths = environment("AWS_CONFIG_FILE") is { Length: > 0 } c ? [c] : [.. homes.Select(h => Path.Combine(h, ".aws", "config"))];
        List<string> credentialsPaths = environment("AWS_SHARED_CREDENTIALS_FILE") is { Length: > 0 } s ? [s] : [.. homes.Select(h => Path.Combine(h, ".aws", "credentials"))];
        string startProfile = environment("AWS_PROFILE") is { Length: > 0 } p ? p : "default";
        foreach (string configPath in configPaths.Where(path => path.Length > 0))
        {
            Dictionary<string, Dictionary<string, string>> config = Parse(readFile(configPath));
            foreach (string credentialsPath in credentialsPaths.Where(path => path.Length > 0))
            {
                Dictionary<string, Dictionary<string, string>> credentials = Parse(readFile(credentialsPath));
                FindInProfiles(startProfile, config, configPath, credentials, credentialsPath, sources);
            }
        }

        return [.. sources.Distinct(StringComparer.Ordinal)];
    }

    private static void FindInProfiles(
        string startProfile,
        Dictionary<string, Dictionary<string, string>> config,
        string configPath,
        Dictionary<string, Dictionary<string, string>> credentials,
        string credentialsPath,
        List<string> sources)
    {
        string? profile = startProfile;
        HashSet<string> seen = new(StringComparer.Ordinal);
        for (int depth = 0; profile is not null && depth < MaxProfileChain && seen.Add(profile); depth++)
        {
            string? next = null;
            foreach ((Dictionary<string, string>? section, string path) in new[] { (Section(config, profile, inConfig: true), configPath), (Section(credentials, profile, inConfig: false), credentialsPath) })
            {
                if (section is null)
                {
                    continue;
                }

                if (section.TryGetValue(EndpointUrlKey, out string? url) && url.Length > 0)
                {
                    sources.Add(AwsMessages.EndpointUrlInProfile.Filled(EndpointUrlKey, profile, path));
                }

                if (section.TryGetValue("services", out string? services)
                    && config.TryGetValue("services " + services, out Dictionary<string, string>? serviceSection))
                {
                    foreach (string service in CredentialServices)
                    {
                        if (serviceSection.TryGetValue(service + "." + EndpointUrlKey, out string? serviceUrl) && serviceUrl.Length > 0)
                        {
                            sources.Add(AwsMessages.EndpointUrlInServices.Filled(service + "." + EndpointUrlKey, services, configPath));
                        }
                    }
                }

                if (next is null && section.TryGetValue("source_profile", out string? source) && source.Length > 0)
                {
                    next = source;
                }
            }

            profile = next;
        }
    }

    private static string? ReadFile(string path)
    {
        try
        {
            return File.Exists(path) ? File.ReadAllText(path) : null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // The SDK cannot read it either.
            return null;
        }
    }

    private static Dictionary<string, string>? Section(Dictionary<string, Dictionary<string, string>> file, string profile, bool inConfig)
    {
        if (inConfig && !string.Equals(profile, "default", StringComparison.Ordinal)
            && file.TryGetValue("profile " + profile, out Dictionary<string, string>? named))
        {
            return named;
        }

        return file.TryGetValue(profile, out Dictionary<string, string>? plain) ? plain : null;
    }

    /// <summary>
    /// Parses an INI-style AWS file into sections of keys. An indented line after <c>key =</c> with no value is a nested
    /// setting, stored as <c>key.nested</c>.
    /// </summary>
    private static Dictionary<string, Dictionary<string, string>> Parse(string? text)
    {
        Dictionary<string, Dictionary<string, string>> sections = new(StringComparer.Ordinal);
        if (string.IsNullOrEmpty(text))
        {
            return sections;
        }

        Dictionary<string, string>? current = null;
        string? parent = null;
        foreach (string raw in text.Split('\n'))
        {
            string line = raw.TrimEnd('\r');
            string trimmed = line.Trim();
            if (trimmed.Length == 0 || trimmed[0] is '#' or ';')
            {
                continue;
            }

            if (trimmed[0] == '[' && trimmed[^1] == ']')
            {
                string name = string.Join(' ', trimmed[1..^1].Split(' ', StringSplitOptions.RemoveEmptyEntries));
                if (!sections.TryGetValue(name, out current))
                {
                    current = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                    sections[name] = current;
                }

                parent = null;
                continue;
            }

            int equals = trimmed.IndexOf('=', StringComparison.Ordinal);
            if (current is null || equals <= 0)
            {
                continue;
            }

            string key = trimmed[..equals].Trim();
            string value = trimmed[(equals + 1)..].Trim();
            bool indented = line.Length > 0 && char.IsWhiteSpace(line[0]);
            if (indented && parent is not null)
            {
                current[parent + "." + key] = value;
                continue;
            }

            parent = value.Length == 0 ? key : null;
            current[key] = value;
        }

        return sections;
    }
}
