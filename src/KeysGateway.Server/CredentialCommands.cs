using System.Security.Cryptography;

using KeysGateway.Kmip.Server;
using KeysGateway.Server.Configuration;
using KeysGateway.Server.Translations;
using KeysGateway.Vault;

namespace KeysGateway.Server;

/// <summary>
/// The credential commands: <c>pepper create [--out file]</c>, <c>token create [variable] [--pepper-file file]</c> and
/// <c>kmip-credential create &lt;username&gt; [variable] [--pepper-file file]</c>. The pepper is read from a file or an
/// environment variable and is checked as the server checks it (base64, at least 32 bytes), so a hash the server cannot
/// use is never printed.
/// </summary>
internal static class CredentialCommands
{
    public const int Ok = 0;
    public const int Usage = 2;
    public const string DefaultPepperVariable = "KEYSGATEWAY_TOKEN_PEPPER";
    public const int MinPepperBytes = 32;
    public const string OutOption = "--out";
    public const string PepperFileOption = "--pepper-file";

    /// <summary>Runs a credential command.</summary>
    /// <param name="args">The command line.</param>
    /// <param name="environment">Reads an environment variable.</param>
    /// <param name="output">Standard output.</param>
    /// <param name="error">Standard error.</param>
    /// <returns>The exit code, or <see langword="null"/> if <paramref name="args"/> is not a credential command.</returns>
    public static int? TryRun(string[] args, Func<string, string?> environment, TextWriter output, TextWriter error)
    {
        if (args.Length == 0 || args[0] is not ("pepper" or "token" or "kmip-credential"))
        {
            return null;
        }

        // A credential command without its subcommand prints the usage instead of starting the gateway.
        if (args.Length < 2 || args[1] != "create")
        {
            string usage = args[0] switch
            {
                "pepper" => CommandLines.PepperCreateUsage,
                "token" => CommandLines.TokenCreateUsage,
                _ => CommandLines.KmipCredentialCreate,
            };
            error.WriteLine(ServerMessages.CredentialUsage.Filled(usage));
            return Usage;
        }

        if (args[0] == "pepper")
        {
            return CreatePepper(args[2..], output, error);
        }

        if (args[0] == "kmip-credential")
        {
            if (!TryTakeOption(args[2..], PepperFileOption, error, out string? pepperFile, out string[] rest))
            {
                return Usage;
            }

            if (rest.Length == 0)
            {
                error.WriteLine(ServerMessages.CredentialUsage.Filled(CommandLines.KmipCredentialCreate));
                return Usage;
            }

            string variable = rest.Length >= 2 ? rest[1] : DefaultPepperVariable;
            if (!TryReadPepper(pepperFile, variable, environment, error, out byte[] pepper))
            {
                return Usage;
            }

            string password = VaultTokens.Create();
            output.WriteLine(nameof(ClientRuleConfiguration.CredentialUsername) + ":     " + rest[0]);
            output.WriteLine(ServerMessages.CredentialPasswordLabel.CurrentValue + " " + password);
            output.WriteLine(nameof(ClientRuleConfiguration.CredentialPasswordHash) + ": " + KmipCredentialRequirement.Hash(pepper, rest[0], password));
            CryptographicOperations.ZeroMemory(pepper);
            return Ok;
        }

        return CreateToken(args[2..], environment, output, error);
    }

    // token create [variable] [--pepper-file file]: prints a new token and its configuration hash.
    private static int CreateToken(string[] args, Func<string, string?> environment, TextWriter output, TextWriter error)
    {
        if (!TryTakeOption(args, PepperFileOption, error, out string? pepperFile, out string[] rest))
        {
            return Usage;
        }

        string variable = rest.Length >= 1 ? rest[0] : DefaultPepperVariable;
        if (!TryReadPepper(pepperFile, variable, environment, error, out byte[] pepper))
        {
            return Usage;
        }

        string token = VaultTokens.Create();
        // The values start in the same column, whatever the length of the labels.
        string tokenLabel = ServerMessages.CredentialTokenLabel.CurrentValue;
        string hashLabel = ServerMessages.CredentialTokenHashLabel.Filled(nameof(TokenConfiguration.TokenHash));
        int width = Math.Max(tokenLabel.Length, hashLabel.Length) + 1;
        output.WriteLine(tokenLabel.PadRight(width) + token);
        output.WriteLine(hashLabel.PadRight(width) + VaultTokens.Hash(pepper, token));
        CryptographicOperations.ZeroMemory(pepper);
        return Ok;
    }

    // pepper create [--out file]: without a file the pepper is printed; with one it goes only into a new file.
    private static int CreatePepper(string[] args, TextWriter output, TextWriter error)
    {
        if (!TryTakeOption(args, OutOption, error, out string? file, out _))
        {
            return Usage;
        }

        string pepper = Convert.ToBase64String(RandomNumberGenerator.GetBytes(MinPepperBytes));
        if (file is null)
        {
            output.WriteLine(pepper);
            return Ok;
        }

        try
        {
            SecretFiles.WriteNew(file, pepper);
        }
        catch (SecretFileExistsException)
        {
            error.WriteLine(ServerMessages.PepperFileExists.Filled(file));
            return Usage;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            error.WriteLine(ServerMessages.PepperFileNotWritten.Filled(file, ex.GetType().Name));
            return Usage;
        }

        output.WriteLine(ServerMessages.PepperFileWritten.Filled(file));
        return Ok;
    }

    // Takes "--name value" out of the arguments; the other arguments keep their order.
    private static bool TryTakeOption(string[] args, string name, TextWriter error, out string? value, out string[] rest)
    {
        value = null;
        List<string> others = [];
        int index = 0;
        while (index < args.Length)
        {
            if (args[index] != name)
            {
                others.Add(args[index]);
            }
            else if (index + 1 < args.Length)
            {
                index++;
                value = args[index];
            }
            else
            {
                error.WriteLine(ServerMessages.CredentialOptionNeedsValue.Filled(name));
                rest = [];
                return false;
            }

            index++;
        }

        rest = [.. others];
        return true;
    }

    // The pepper file wins over the variable. The messages name the file or the variable, never the value.
    private static bool TryReadPepper(string? file, string variable, Func<string, string?> environment, TextWriter error, out byte[] pepper)
    {
        pepper = [];
        string? value;
        if (file is not null)
        {
            value = SecretFiles.ReadSecret(file, out string? problem);
            if (problem is not null)
            {
                error.WriteLine(problem);
                return false;
            }
        }
        else
        {
            value = environment(variable);
            if (string.IsNullOrEmpty(value))
            {
                error.WriteLine(ServerMessages.CredentialPepperNotSet.Filled(variable, CommandLines.PepperCreate));
                return false;
            }
        }

        try
        {
            pepper = Convert.FromBase64String(value!);
        }
        catch (FormatException)
        {
            error.WriteLine(file is null
                ? ServerMessages.CredentialPepperNotBase64.Filled(variable, CommandLines.PepperCreate)
                : ServerMessages.CredentialPepperFileNotBase64.Filled(file, CommandLines.PepperCreate));
            return false;
        }

        if (pepper.Length < MinPepperBytes)
        {
            CryptographicOperations.ZeroMemory(pepper);
            pepper = [];
            error.WriteLine(file is null
                ? ServerMessages.CredentialPepperTooShort.Filled(variable, MinPepperBytes, CommandLines.PepperCreate)
                : ServerMessages.CredentialPepperFileTooShort.Filled(file, MinPepperBytes, CommandLines.PepperCreate));
            return false;
        }

        return true;
    }
}
