namespace KeysGateway.Licensing.Tests;

/// <summary>
/// The test collection of the tests that read the licence messages. The messages follow the process-wide language, and a
/// test that switches it runs alone, so that the others read English.
/// </summary>
[CollectionDefinition(Collection, DisableParallelization = true)]
public static class LicensingLanguage
{
    /// <summary>The name of the collection.</summary>
    public const string Collection = "Licensing language";
}
