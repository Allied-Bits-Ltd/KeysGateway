namespace KeysGateway.Licensing.Tests;

/// <summary>Groups tests that change <see cref="Environment.CurrentDirectory"/> so they do not run in parallel.</summary>
[CollectionDefinition("CurrentDirectory", DisableParallelization = true)]
public sealed class NonParallelCurrentDirectory;
