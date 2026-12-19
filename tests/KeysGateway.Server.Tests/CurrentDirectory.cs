namespace KeysGateway.Server.Tests;

/// <summary>Groups tests that change <see cref="Environment.CurrentDirectory"/> so they do not run in parallel with others.</summary>
[CollectionDefinition(Collection, DisableParallelization = true)]
public static class CurrentDirectory
{
    /// <summary>The name of the collection.</summary>
    public const string Collection = "Current directory";
}
