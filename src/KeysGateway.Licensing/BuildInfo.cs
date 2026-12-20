namespace KeysGateway.Licensing;

/// <summary>
/// What this build is: the product ID in the licence keys, and the major version and release date that
/// <c>ReleaseDate.targets</c> generates into <c>BuildInfo.g.cs</c> at build time.
/// </summary>
public static partial class BuildInfo
{
    /// <summary>The product ID of KeysGateway in licence keys.</summary>
    public const int ProductId = 1;
}
