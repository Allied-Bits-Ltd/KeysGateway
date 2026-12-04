using System.Collections;
using System.Reflection;

using KeysGateway.Server.Configuration;

namespace KeysGateway.Server.Tests;

/// <summary>Relative path settings resolve against the content root, so they do not depend on the current directory.</summary>
public sealed class ConfigurationPathsTests
{
    private static readonly string Root = Path.GetFullPath(Path.Combine(Path.GetTempPath(), "kg-content-root"));

    [Fact]
    public void Relative_paths_become_absolute_under_the_base_directory()
    {
        GatewayConfiguration config = new();
        config.MetadataStores["m"] = new() { Path = "data/meta.db" };
        config.Backends["b"] = new();
        config.Backends["b"].Store.Path = "data/material.db";
        config.Backends["b"].Store.BackupDirectory = "backups";
        config.Backends["b"].AzureCredential.CertificatePath = "certs/azure.pem";
        config.Kmip.CertificatePath = "certs/kmip.pem";
        config.Kmip.CertificateKeyPath = "certs/kmip.key";
        config.Kmip.TrustedClientCaPaths.Add("certs/ca1.pem");
        config.Kmip.TrustedClientCaPaths.Add("certs/ca2.pem");
        config.Vault.CertificatePath = "certs/vault.pem";
        config.Vault.CertificateKeyPath = "certs/vault.key";
        config.Vault.TokenPepperFile = "secrets/token-pepper";
        config.Kmip.CredentialPepperFile = "secrets/credential-pepper";

        ConfigurationPaths.Resolve(config, Root);

        Assert.Equal(Path.Combine(Root, "data", "meta.db"), config.MetadataStores["m"].Path);
        Assert.Equal(Path.Combine(Root, "data", "material.db"), config.Backends["b"].Store.Path);
        Assert.Equal(Path.Combine(Root, "backups"), config.Backends["b"].Store.BackupDirectory);
        Assert.Equal(Path.Combine(Root, "certs", "azure.pem"), config.Backends["b"].AzureCredential.CertificatePath);
        Assert.Equal(Path.Combine(Root, "certs", "kmip.pem"), config.Kmip.CertificatePath);
        Assert.Equal(Path.Combine(Root, "certs", "kmip.key"), config.Kmip.CertificateKeyPath);
        Assert.Equal([Path.Combine(Root, "certs", "ca1.pem"), Path.Combine(Root, "certs", "ca2.pem")], config.Kmip.TrustedClientCaPaths);
        Assert.Equal(Path.Combine(Root, "certs", "vault.pem"), config.Vault.CertificatePath);
        Assert.Equal(Path.Combine(Root, "certs", "vault.key"), config.Vault.CertificateKeyPath);
        Assert.Equal(Path.Combine(Root, "secrets", "token-pepper"), config.Vault.TokenPepperFile);
        Assert.Equal(Path.Combine(Root, "secrets", "credential-pepper"), config.Kmip.CredentialPepperFile);
    }

    [Theory]
    [InlineData("/x")]
    [InlineData("")]
    [InlineData(null)]
    public void Rooted_and_empty_paths_are_unchanged(string? value)
    {
        AssertUnchanged(value);
    }

    [Theory]
    [InlineData(@"C:\x")]
    [InlineData(@"\server\share\x")]
    [InlineData("C:foo")]
    [InlineData(@"\foo")]
    public void Windows_rooted_paths_are_unchanged_on_Windows(string value)
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "Windows path syntax");
        AssertUnchanged(value);
    }

    [Fact]
    public void A_tilde_is_not_expanded_and_the_path_is_relative()
    {
        GatewayConfiguration config = new();
        config.Kmip.CertificatePath = "~/x";

        ConfigurationPaths.Resolve(config, Root);

        Assert.Equal(Path.Combine(Root, "~", "x"), config.Kmip.CertificatePath);
    }

    private static void AssertUnchanged(string? value)
    {
        GatewayConfiguration config = new();
        config.Kmip.CertificatePath = value;
        config.Kmip.TrustedClientCaPaths.Add(value ?? string.Empty);

        ConfigurationPaths.Resolve(config, Root);

        Assert.Equal(value, config.Kmip.CertificatePath);
        Assert.Equal(value ?? string.Empty, Assert.Single(config.Kmip.TrustedClientCaPaths));
    }

    [Fact]
    public void Every_path_setting_is_covered()
    {
        GatewayConfiguration config = new();
        List<(object Owner, PropertyInfo Property)> settings = [];
        Populate(config, settings);
        Assert.NotEmpty(settings);

        ConfigurationPaths.Resolve(config, Root);

        foreach ((object owner, PropertyInfo property) in settings)
        {
            string label = $"{owner.GetType().Name}.{property.Name}";
            object? value = property.GetValue(owner);
            IEnumerable<string?> values = value is string single ? [single] : ((IEnumerable)value!).Cast<string?>();
            foreach (string? path in values)
            {
                Assert.True(Path.IsPathRooted(path), $"{label} is not resolved against the content root: {path}");
            }
        }
    }

    private static bool IsPathSetting(PropertyInfo property)
    {
        // A mount path is a URL segment of the Vault API, not a file.
        if (property.DeclaringType == typeof(MountConfiguration))
        {
            return false;
        }

        string name = property.Name;
        bool named = name.EndsWith("Path", StringComparison.Ordinal) || name.EndsWith("Paths", StringComparison.Ordinal)
            || name.EndsWith("Directory", StringComparison.Ordinal) || name.EndsWith("File", StringComparison.Ordinal);
        return named && (property.PropertyType == typeof(string) || property.PropertyType == typeof(List<string>));
    }

    /// <summary>Fills every path setting reachable from <paramref name="owner"/> with a relative path.</summary>
    private static void Populate(object owner, List<(object Owner, PropertyInfo Property)> settings)
    {
        foreach (PropertyInfo property in owner.GetType().GetProperties(BindingFlags.Public | BindingFlags.Instance))
        {
            Type type = property.PropertyType;
            if (IsPathSetting(property))
            {
                if (type == typeof(string))
                {
                    property.SetValue(owner, "relative/" + property.Name);
                }
                else
                {
                    ((List<string>)property.GetValue(owner)!).Add("relative/" + property.Name);
                }

                settings.Add((owner, property));
            }
            else if (type.IsGenericType && type.GetGenericTypeDefinition() == typeof(Dictionary<,>) && IsConfigurationType(type.GenericTypeArguments[1]))
            {
                object item = Activator.CreateInstance(type.GenericTypeArguments[1])!;
                ((IDictionary)property.GetValue(owner)!).Add("item", item);
                Populate(item, settings);
            }
            else if (type.IsGenericType && type.GetGenericTypeDefinition() == typeof(List<>) && IsConfigurationType(type.GenericTypeArguments[0]))
            {
                object item = Activator.CreateInstance(type.GenericTypeArguments[0])!;
                ((IList)property.GetValue(owner)!).Add(item);
                Populate(item, settings);
            }
            else if (IsConfigurationType(type))
            {
                Populate(property.GetValue(owner)!, settings);
            }
        }
    }

    private static bool IsConfigurationType(Type type) =>
        type.IsClass && type != typeof(string) && type.Namespace == typeof(GatewayConfiguration).Namespace;
}
