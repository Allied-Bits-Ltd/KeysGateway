namespace KeysGateway.Backends.Aws.Tests;

/// <summary>
/// The SDK's credential providers (web identity, profiles with <c>role_arn</c>, SSO) create STS and SSO clients that
/// follow configured endpoint URLs, so the default credential chain refuses them.
/// </summary>
public sealed class AwsConfiguredEndpointsTests
{
    private const string ConfigPath = "/test/aws/config";
    private const string CredentialsPath = "/test/aws/credentials";

    private readonly Dictionary<string, string> environment = new(StringComparer.Ordinal)
    {
        ["AWS_CONFIG_FILE"] = ConfigPath,
        ["AWS_SHARED_CREDENTIALS_FILE"] = CredentialsPath,
    };

    private readonly Dictionary<string, string> files = new(StringComparer.Ordinal);

    [Fact]
    public void Nothing_configured_is_accepted()
    {
        files[ConfigPath] = "[default]\nregion = eu-central-1\n";
        Assert.Empty(Find());
        AwsConfiguredEndpoints.ThrowIfConfigured(Env, Read);
    }

    [Theory]
    [InlineData("AWS_ENDPOINT_URL")]
    [InlineData("AWS_ENDPOINT_URL_STS")]
    [InlineData("AWS_ENDPOINT_URL_SSO")]
    public void An_endpoint_variable_is_refused(string variable)
    {
        environment[variable] = "http://127.0.0.1:9";
        InvalidOperationException ex = Assert.Throws<InvalidOperationException>(() => AwsConfiguredEndpoints.ThrowIfConfigured(Env, Read));
        Assert.Contains(variable, ex.Message, StringComparison.Ordinal);
        Assert.Contains(AwsConfiguredEndpoints.IgnoreVariable, ex.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("127.0.0.1", ex.Message, StringComparison.Ordinal); // names the setting, not its value
    }

    [Fact]
    public void The_kms_and_secrets_manager_variables_are_not_refused()
    {
        // The gateway's own clients ignore them; the credential providers do not use these services.
        environment["AWS_ENDPOINT_URL_KMS"] = "http://127.0.0.1:9";
        environment["AWS_ENDPOINT_URL_SECRETS_MANAGER"] = "http://127.0.0.1:9";
        Assert.Empty(Find());
    }

    [Fact]
    public void Endpoint_url_in_the_active_profile_is_refused()
    {
        files[ConfigPath] = "[default]\nregion = eu-central-1\n\n[profile gw]\nrole_arn = arn:aws:iam::111122223333:role/gw\nendpoint_url = http://127.0.0.1:9\n";
        Assert.Empty(Find()); // the default profile has none

        environment["AWS_PROFILE"] = "gw";
        string source = Assert.Single(Find());
        Assert.Contains("gw", source, StringComparison.Ordinal);
        Assert.Contains(ConfigPath, source, StringComparison.Ordinal);
    }

    [Fact]
    public void Endpoint_url_in_a_source_profile_is_refused()
    {
        files[ConfigPath] = "[profile gw]\nrole_arn = arn:aws:iam::111122223333:role/gw\nsource_profile = base\n";
        files[CredentialsPath] = "[base]\nendpoint_url = http://127.0.0.1:9\n";
        environment["AWS_PROFILE"] = "gw";
        string source = Assert.Single(Find());
        Assert.Contains("base", source, StringComparison.Ordinal);
        Assert.Contains(CredentialsPath, source, StringComparison.Ordinal);
    }

    [Fact]
    public void An_sts_endpoint_in_a_services_section_is_refused_and_others_are_not()
    {
        files[ConfigPath] = "[default]\nservices = local\n\n[services local]\nkms =\n  endpoint_url = http://127.0.0.1:9\n";
        Assert.Empty(Find());

        files[ConfigPath] += "sts =\n  endpoint_url = http://127.0.0.1:9\n";
        string source = Assert.Single(Find());
        Assert.Contains("sts.endpoint_url", source, StringComparison.Ordinal);
        Assert.Contains("local", source, StringComparison.Ordinal);
    }

    [Fact]
    public void The_sdk_variable_that_ignores_configured_endpoints_allows_them()
    {
        environment["AWS_ENDPOINT_URL_STS"] = "http://127.0.0.1:9";
        files[ConfigPath] = "[default]\nendpoint_url = http://127.0.0.1:9\n";
        Assert.Equal(2, Find().Count);

        environment[AwsConfiguredEndpoints.IgnoreVariable] = "true";
        Assert.Empty(Find());
    }

    private IReadOnlyList<string> Find() => AwsConfiguredEndpoints.Find(Env, Read);

    private string? Env(string name) => environment.TryGetValue(name, out string? value) ? value : null;

    private string? Read(string path) => files.TryGetValue(path, out string? text) ? text : null;
}
