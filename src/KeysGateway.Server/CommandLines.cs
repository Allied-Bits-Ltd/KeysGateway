namespace KeysGateway.Server;

/// <summary>The command lines that messages quote. They are typed as they are, whatever the language of the messages.</summary>
internal static class CommandLines
{
    public const string AdminCheck = "admin check"; // fixed text: a command line
    public const string AdminHelp = "admin help"; // fixed text: a command line
    public const string CertCreateUsage = "cert create --out-dir <dir> [--host <name-or-ip>]... [--client <name>] [--days <n>] [--ca-key <file>]"; // fixed text: a command line
    public const string ConfigHelp = "config help"; // fixed text: a command line
    public const string ConfigValidate = "config validate"; // fixed text: a command line
    public const string KmipCredentialCreate = "kmip-credential create <username> [<pepper-variable>] [--pepper-file <file>]"; // fixed text: a command line
    public const string LicenseCheck = "license check"; // fixed text: a command line
    public const string LicenseHelp = "license help"; // fixed text: a command line
    public const string PepperCreate = "pepper create"; // fixed text: a command line
    public const string PepperCreateUsage = "pepper create [--out <file>]"; // fixed text: a command line
    public const string TokenCreate = "token create"; // fixed text: a command line
    public const string TokenCreateUsage = "token create [<pepper-variable>] [--pepper-file <file>]"; // fixed text: a command line
}
