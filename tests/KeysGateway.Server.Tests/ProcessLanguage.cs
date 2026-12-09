namespace KeysGateway.Server.Tests;

/// <summary>
/// The test collection of the tests that change the process-wide language. They run alone, so that tests that read
/// English texts at the same time are not affected.
/// </summary>
[CollectionDefinition(Collection, DisableParallelization = true)]
public static class ProcessLanguage
{
    /// <summary>The name of the collection.</summary>
    public const string Collection = "Process language";
}
