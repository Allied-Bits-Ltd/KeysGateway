using System.Globalization;

using KeysGateway.Server.Admin;
using KeysGateway.Server.Configuration;
using KeysGateway.Server.Translations;
using KeysGateway.TestUtilities;

using Microsoft.Extensions.Logging;

namespace KeysGateway.Server.Tests;

/// <summary>The German translation: every set has it, a regional culture falls back to it, and the CLI and logs use it.</summary>
[Collection(ProcessLanguage.Collection)]
public sealed class GermanTranslationTests
{
    private const string Variable = "KG_TEST_PEPPER";

    public static TheoryData<string, string> Texts { get; } = new()
    {
        { "Abstractions", "Ungültiger Schlüssel." },
        { "Core", "Der Name wird in diesem Namespace bereits verwendet." },
        { "Kmip", "Der Vorgang ist fehlgeschlagen." },
        { "Vault", "Der Token-Pepper muss mindestens 32 Byte lang sein." },
        { "Sql", "Die Metadatendatenbank ist ausgelastet oder nicht verfügbar." },
        { "Sqlite", "Die SQLite-Materialdatenbank ist ausgelastet." },
        { "Aws", "Die AWS-Region ist erforderlich." },
        { "Azure", "Der Schlüsselverschlüsselungsschlüssel ist deaktiviert." },
        { "Server", "Ungültige KeysGateway-Konfiguration:" },
    };

    [Theory]
    [MemberData(nameof(Texts))]
    public void Every_set_has_German_texts_and_a_regional_culture_falls_back_to_them(string set, string expected)
    {
        foreach (string culture in new[] { "de", "de-AT", "de-CH" })
        {
            Assert.Equal(expected, Text(set, CultureInfo.GetCultureInfo(culture)));
        }

        string english = Text(set, CultureInfo.InvariantCulture);
        Assert.False(string.IsNullOrEmpty(english), set);
        Assert.NotEqual(expected, english);
    }

    [Fact]
    public void German_is_applied_to_every_set_and_texts_for_clients_stay_English_by_default()
    {
        try
        {
            Assert.Equal(GatewayLocalization.Outcome.Applied, GatewayLocalization.Apply("de-AT"));
            Assert.Equal("Der Name wird in diesem Namespace bereits verwendet.", Core.Translations.CoreMessages.DuplicateName.CurrentValue);
            Assert.Equal("The operation failed.", Kmip.Translations.KmipMessages.OperationFailed.GetValue(Localization.MessageLanguages.Protocol));

            GatewayLocalization.Apply("de", localizeProtocol: true);
            Assert.Equal("Der Vorgang ist fehlgeschlagen.", Kmip.Translations.KmipMessages.OperationFailed.GetValue(Localization.MessageLanguages.Protocol));
        }
        finally
        {
            GatewayLocalization.Apply(null);
        }
    }

    [Fact]
    public void The_admin_help_is_German_and_keeps_the_commands_and_options()
    {
        try
        {
            GatewayLocalization.Apply("de");
            string help = AdminCommands.Help;
            Assert.StartsWith("Verwaltungsbefehle (offline;", help, StringComparison.Ordinal);
            foreach (string fixedText in new[]
            {
                "admin backup --out <directory>",
                "admin check [--namespace <ns>]... [--deep] [--json <file>]",
                "admin rebuild-metadata --namespace <ns> --target <new.db> [--report <file>] [--listing-delay <seconds>] [--passes <n>]",
                "MetadataStores:<name>:Path", "--KeysGateway:<key> <value>", "--contentRoot <dir>", "Exit-Codes: 0 OK; 1 ",
            })
            {
                Assert.Contains(fixedText, help, StringComparison.Ordinal);
            }

            // Wrapped like the English text: no prose line is wider than the widest English one.
            static bool IsProse(string line) => !line.StartsWith("  admin ", StringComparison.Ordinal);
            int width = ServerMessages.AdminHelp.GetValue(CultureInfo.InvariantCulture).Split('\n').Where(IsProse).Max(l => l.Length);
            Assert.All(help.ReplaceLineEndings("\n").Split('\n').Where(IsProse), l => Assert.True(l.Length <= width, l));
        }
        finally
        {
            GatewayLocalization.Apply(null);
        }
    }

    [Fact]
    public void The_config_help_and_starter_configuration_are_German()
    {
        string dir = Path.Combine(Path.GetTempPath(), "kg-de-config-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            GatewayLocalization.Apply("de");
            Assert.StartsWith("Konfigurationsbefehle (offline):", ConfigCommands.Help, StringComparison.Ordinal);
            Assert.Contains("      --pepper-file <file>               setzt Vault:TokenPepperFile und Kmip:CredentialPepperFile", ConfigCommands.Help, StringComparison.Ordinal);

            string file = Path.Combine(dir, "appsettings.json");
            using StringWriter output = new();
            using StringWriter error = new();
            int exit = ConfigCommands.Init(
                ["--out", file, "--backend", "aws", "--aws-region", "eu-west-1", "--aws-kms-key", "alias/kek", "--data-dir", Path.Combine(dir, "data")], output, error);
            Assert.True(exit == 0, error.ToString());
            Assert.Contains("Die Startkonfiguration wurde nach", output.ToString(), StringComparison.Ordinal);
            string first = File.ReadLines(file).First();
            Assert.StartsWith("// KeysGateway-Startkonfiguration. Sie enthält keine Geheimnisse.", first, StringComparison.Ordinal);

            using StringWriter none = new();
            using StringWriter problem = new();
            Assert.NotEqual(0, ConfigCommands.Init(["--bogus"], none, problem));
            Assert.Contains("Unbekannte Option oder unbekanntes Argument '--bogus'.", problem.ToString(), StringComparison.Ordinal);
        }
        finally
        {
            GatewayLocalization.Apply(null);
            Directory.Delete(dir, recursive: true);
        }
    }

    [Fact]
    public void The_token_command_output_is_German_and_aligned()
    {
        byte[] pepper = Enumerable.Range(0, 32).Select(i => (byte)i).ToArray();
        try
        {
            GatewayLocalization.Apply("de");
            using StringWriter output = new();
            using StringWriter error = new();
            int? exit = CredentialCommands.TryRun(["token", "create", Variable], new Dictionary<string, string> { [Variable] = Convert.ToBase64String(pepper) }.GetValueOrDefault, output, error);
            Assert.Equal(CredentialCommands.Ok, exit);
            string[] lines = output.ToString().Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            Assert.StartsWith("Token (dem Client mitteilen; es wird nirgends gespeichert):", lines[0], StringComparison.Ordinal);
            Assert.StartsWith("TokenHash (in die Konfiguration eintragen):", lines[1], StringComparison.Ordinal);
            Assert.Equal(lines[0].LastIndexOf(' '), lines[1].LastIndexOf(' '));

            using StringWriter noOutput = new();
            using StringWriter problem = new();
            Assert.Equal(CredentialCommands.Usage, CredentialCommands.TryRun(["token", "create", Variable], _ => null, noOutput, problem));
            Assert.Contains("Setzen Sie zuerst KG_TEST_PEPPER auf den Base64-Pepper", problem.ToString(), StringComparison.Ordinal);
        }
        finally
        {
            GatewayLocalization.Apply(null);
        }
    }

    [Fact]
    public async Task Log_events_are_written_in_German_with_their_event_ids()
    {
        using CollectingLoggerFactory loggers = new();
        try
        {
            GatewayLocalization.Apply("de");
            using StringWriter output = new();
            using StringWriter error = new();
            int code = await AdminCommands.RunAsync(["check"], new GatewayConfiguration(), _ => null, output, error, loggers, TestContext.Current.CancellationToken);

            CollectingLoggerFactory.LogEntry started = Assert.Single(loggers.Entries, e => e.EventId == 5380);
            Assert.Equal(LogLevel.Information, started.Level);
            Assert.Equal("Admin-Befehl check mit den Optionen - gestartet", started.Message);
            CollectingLoggerFactory.LogEntry completed = Assert.Single(loggers.Entries, e => e.EventId == 5381);
            Assert.StartsWith($"Admin-Befehl check in ", completed.Message, StringComparison.Ordinal);
            Assert.Contains($"mit Exit-Code {code} beendet", completed.Message, StringComparison.Ordinal);

            ILogger logger = loggers.CreateLogger("plural");
            logger.LogConfigurationReloaded(1, 3);
            logger.LogConfigurationReloaded(2, 1);
            Assert.Equal(
                ["Konfiguration neu geladen: 1 KMIP-Client-Regel, 3 Vault-Token", "Konfiguration neu geladen: 2 KMIP-Client-Regeln, 1 Vault-Token"],
                loggers.For("plural").Select(e => e.Message));
            Assert.All(loggers.For("plural"), e => Assert.Equal(6001, e.EventId));
        }
        finally
        {
            GatewayLocalization.Apply(null);
        }
    }

    private static string Text(string set, CultureInfo culture) => set switch
    {
        "Abstractions" => KeysGateway.Translations.AbstractionsMessages.InvalidKey.GetValue(culture),
        "Core" => Core.Translations.CoreMessages.DuplicateName.GetValue(culture),
        "Kmip" => Kmip.Translations.KmipMessages.OperationFailed.GetValue(culture),
        "Vault" => Vault.Translations.VaultMessages.TokenPepperTooShort.GetValue(culture),
        "Sql" => Storage.Sql.Translations.SqlStorageMessages.DatabaseUnavailable.GetValue(culture),
        "Sqlite" => Storage.Sqlite.Translations.SqliteStorageMessages.MaterialDatabaseBusy.GetValue(culture),
        "Aws" => Backends.Aws.Translations.AwsMessages.RegionRequired.GetValue(culture),
        "Azure" => Backends.Azure.Translations.AzureMessages.KeyDisabled.GetValue(culture),
        "Server" => ServerMessages.ConfigurationInvalid.GetValue(culture),
        _ => throw new ArgumentOutOfRangeException(nameof(set)),
    };
}
