using System.Security.Cryptography;

using KeysGateway.Kmip.Server;
using KeysGateway.Vault;

namespace KeysGateway.Server;

/// <summary>
/// The credential commands: <c>pepper create</c>, <c>token create [variable]</c> and
/// <c>kmip-credential create &lt;username&gt; [variable]</c>. The pepper is read from an environment variable and is
/// checked as the server checks it (base64, at least 32 bytes), so a hash the server cannot use is never printed.
/// </summary>
internal static class CredentialCommands
{
    public const int Ok = 0;
    public const int Usage = 2;
    public const string DefaultPepperVariable = "KEYSGATEWAY_TOKEN_PEPPER";
    public const int MinPepperBytes = 32;

    /// <summary>Runs a credential command.</summary>
    /// <param name="args">The command line.</param>
    /// <param name="environment">Reads an environment variable.</param>
    /// <param name="output">Standard output.</param>
    /// <param name="error">Standard error.</param>
    /// <returns>The exit code, or <see langword="null"/> if <paramref name="args"/> is not a credential command.</returns>
    public static int? TryRun(string[] args, Func<string, string?> environment, TextWriter output, TextWriter error)
    {
        if (args.Length >= 2 && args[0] == "pepper" && args[1] == "create")
        {
            output.WriteLine(Convert.ToBase64String(RandomNumberGenerator.GetBytes(MinPepperBytes)));
            return Ok;
        }

        if (args.Length >= 3 && args[0] == "kmip-credential" && args[1] == "create")
        {
            string variable = args.Length >= 4 ? args[3] : DefaultPepperVariable;
            if (!TryReadPepper(variable, environment, error, out byte[] pepper))
            {
                return Usage;
            }

            string password = VaultTokens.Create();
            output.WriteLine("CredentialUsername:     " + args[2]);
            output.WriteLine("Password (give it to the client; it is not stored anywhere): " + password);
            output.WriteLine("CredentialPasswordHash: " + KmipCredentialRequirement.Hash(pepper, args[2], password));
            CryptographicOperations.ZeroMemory(pepper);
            return Ok;
        }

        if (args.Length >= 2 && args[0] == "token" && args[1] == "create")
        {
            string variable = args.Length >= 3 ? args[2] : DefaultPepperVariable;
            if (!TryReadPepper(variable, environment, error, out byte[] pepper))
            {
                return Usage;
            }

            string token = VaultTokens.Create();
            output.WriteLine("Token (give it to the client; it is not stored anywhere): " + token);
            output.WriteLine("TokenHash (put this in the configuration):                " + VaultTokens.Hash(pepper, token));
            CryptographicOperations.ZeroMemory(pepper);
            return Ok;
        }

        return null;
    }

    // The messages name the variable, never its value.
    private static bool TryReadPepper(string variable, Func<string, string?> environment, TextWriter error, out byte[] pepper)
    {
        pepper = [];
        string? value = environment(variable);
        if (string.IsNullOrEmpty(value))
        {
            error.WriteLine($"Set {variable} to the base64 pepper first (see 'pepper create').");
            return false;
        }

        try
        {
            pepper = Convert.FromBase64String(value);
        }
        catch (FormatException)
        {
            error.WriteLine($"{variable} is not valid base64; create a pepper with 'pepper create'.");
            return false;
        }

        if (pepper.Length < MinPepperBytes)
        {
            CryptographicOperations.ZeroMemory(pepper);
            pepper = [];
            error.WriteLine($"The pepper in {variable} must be at least {MinPepperBytes} bytes; create one with 'pepper create'.");
            return false;
        }

        return true;
    }
}
