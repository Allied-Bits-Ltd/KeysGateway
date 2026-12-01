namespace KeysGateway.Server.Configuration;

/// <summary>A backend: where protected material is stored and which key protects it.</summary>
public sealed class BackendConfiguration
{
    /// <summary>Gets or sets the material store.</summary>
    public MaterialStoreConfiguration Store { get; set; } = new();

    /// <summary>Gets or sets the key protector.</summary>
    public ProtectorConfiguration Protector { get; set; } = new();

    /// <summary>Gets or sets the Azure credential (Azure store and protector).</summary>
    public AzureCredentialConfiguration AzureCredential { get; set; } = new();
}
