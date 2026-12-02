namespace KeysGateway.Tests.Conformance;

/// <summary>Decides whether an unconfigured emulator skips its tests (local runs) or fails them (CI).</summary>
internal static class EmulatorRequirement
{
    /// <summary>Gets a value indicating whether KEYSGATEWAY_REQUIRE_EMULATORS=1 is set.</summary>
    public static bool IsRequired { get; } = Environment.GetEnvironmentVariable("KEYSGATEWAY_REQUIRE_EMULATORS") == "1";

    /// <summary>Returns the skip reason for a missing emulator, or throws when emulators are required.</summary>
    /// <param name="instruction">What to set to run the tests.</param>
    /// <returns>The skip reason.</returns>
    public static string Missing(string instruction)
        => IsRequired
            ? throw new InvalidOperationException("Emulators are required (KEYSGATEWAY_REQUIRE_EMULATORS=1) but not configured: " + instruction)
            : "Not executed: " + instruction;
}
