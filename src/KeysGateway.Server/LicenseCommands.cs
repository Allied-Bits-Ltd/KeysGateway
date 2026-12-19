using KeysGateway.Licensing;
using KeysGateway.Server.Translations;

namespace KeysGateway.Server;

/// <summary>
/// The licence command: <c>license check</c> checks the licence key file as the server does at start-up and shows what it
/// grants. Exit codes: 0 the key is valid; 1 there is no key; 2 usage error; 3 the key is refused or the file cannot be
/// used. Nothing is logged and the key text is never printed.
/// </summary>
internal static class LicenseCommands
{
    public const int Valid = 0;
    public const int NoKey = 1;
    public const int Usage = 2;
    public const int Refused = 3;

    /// <summary>Gets the usage text.</summary>
    public static string Help => ServerMessages.LicenseHelp.CurrentValue.ReplaceLineEndings();

    /// <summary>Runs <c>license check</c>.</summary>
    /// <param name="configuration">The configuration that holds <c>KeysGateway:License:KeyFile</c>.</param>
    /// <param name="contentRoot">The content root that a relative path is resolved against.</param>
    /// <param name="checker">The checker.</param>
    /// <param name="output">Standard output.</param>
    /// <param name="error">Standard error.</param>
    /// <param name="time">The clock.</param>
    /// <returns>The exit code.</returns>
    public static int Check(IConfiguration configuration, string contentRoot, LicenseChecker checker, TextWriter output, TextWriter error, TimeProvider time)
    {
        ArgumentNullException.ThrowIfNull(output);
        ArgumentNullException.ThrowIfNull(error);
        LicenseCheckResult result = LicenseMonitor.Evaluate(configuration, contentRoot, checker, time);
        string text = LicenseText.Describe(result);
        switch (result.Outcome)
        {
            case LicenseOutcome.Valid:
                output.WriteLine(text);
                return Valid;
            case LicenseOutcome.Missing:
                output.WriteLine(text);
                return NoKey;
            default:
                error.WriteLine(text);
                return Refused;
        }
    }

    /// <summary>Reports a command that is not <c>check</c>, or prints the usage.</summary>
    /// <param name="args">The arguments after <c>license</c>.</param>
    /// <param name="output">Standard output.</param>
    /// <param name="error">Standard error.</param>
    /// <returns>The exit code.</returns>
    public static int Other(IReadOnlyList<string> args, TextWriter output, TextWriter error)
    {
        ArgumentNullException.ThrowIfNull(args);
        ArgumentNullException.ThrowIfNull(output);
        ArgumentNullException.ThrowIfNull(error);
        if (args.Count > 0 && args[0] is "help" or "--help" or "-h")
        {
            output.WriteLine(Help);
            return Valid;
        }

        error.WriteLine(args.Count == 0 ? Help : ServerMessages.LicenseCommandUnknown.Filled(args[0]) + Environment.NewLine + ServerMessages.ConfigRunHelp.Filled(CommandLines.LicenseHelp));
        return Usage;
    }

    /// <summary>Reports an argument that <c>license check</c> does not take.</summary>
    /// <param name="argument">The argument.</param>
    /// <param name="error">Standard error.</param>
    /// <returns>The exit code, 2.</returns>
    public static int UnexpectedArgument(string argument, TextWriter error)
    {
        ArgumentNullException.ThrowIfNull(error);
        error.WriteLine(ServerMessages.ConfigValidateUnexpectedArgument.Filled(CommandLines.LicenseCheck, argument));
        error.WriteLine(ServerMessages.ConfigRunHelp.Filled(CommandLines.LicenseHelp));
        return Usage;
    }
}
