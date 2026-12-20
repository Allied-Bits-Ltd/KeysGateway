using System.Globalization;
using System.Reflection;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

using KeysGateway.Localization;

using Tlumach;
using Tlumach.Validation;

namespace KeysGateway.Server.Tests;

/// <summary>
/// The messages come from the translation files: no hard-coded message text in the sources, every translation set is
/// switched by the language setting, and the translations are consistent.
/// </summary>
[Collection(ProcessLanguage.Collection)]
public sealed partial class LocalizationTests
{
    /// <summary>Marks a line (or the line after a comment line that holds it) whose text must not be translated.</summary>
    private const string LineMarker = "// fixed text";

    /// <summary>Marks a whole file (in its first lines) whose literals are not messages, for example SQL.</summary>
    private const string FileMarker = "// fixed-text file";

    /// <summary>Limits the scan to the paths that contain this text (for working on one project).</summary>
    private const string FilterVariable = "KG_LOCALIZATION_GUARD_FILTER";

    [Fact]
    public void The_sources_have_no_hard_coded_messages()
    {
        string src = Path.Combine(RepositoryRoot(), "src");
        string? filter = Environment.GetEnvironmentVariable(FilterVariable);
        List<string> violations = [];
        foreach (string file in Directory.EnumerateFiles(src, "*.cs", SearchOption.AllDirectories).Order(StringComparer.Ordinal))
        {
            string relative = Path.GetRelativePath(src, file).Replace('\\', '/');
            if (relative.Contains("/obj/", StringComparison.Ordinal) || relative.Contains("/bin/", StringComparison.Ordinal)
                || relative.Contains("/Generated/", StringComparison.Ordinal)
                || (!string.IsNullOrEmpty(filter) && !relative.Contains(filter, StringComparison.OrdinalIgnoreCase)))
            {
                continue;
            }

            Scan(relative, File.ReadAllLines(file), violations);
        }

        string report = $"{violations.Count} hard-coded message(s). Move the text to Translations/*.arb of the project, or mark protocol text "
            + $"that must stay as it is with '{LineMarker}: <reason>':{Environment.NewLine}{string.Join(Environment.NewLine, violations)}";
        Assert.True(violations.Count == 0, report);
    }

    [Fact]
    public void Every_translation_set_follows_the_language_setting()
    {
        HashSet<TranslationManager> applied = [.. GatewayLocalization.Managers];
        List<string> missing = [];
        foreach (Assembly assembly in KeysGatewayAssemblies())
        {
            foreach (Type type in assembly.GetTypes().Where(t => t.Namespace?.EndsWith(".Translations", StringComparison.Ordinal) == true))
            {
                if (type.GetProperty("TranslationManager", BindingFlags.Public | BindingFlags.Static)?.GetValue(null) is TranslationManager manager
                    && !applied.Contains(manager))
                {
                    missing.Add(type.FullName!);
                }
            }
        }

        Assert.True(missing.Count == 0, "Add to GatewayLocalization.Managers: " + string.Join(", ", missing));
    }

    [Fact]
    public void The_translations_are_valid_and_have_the_placeholders_and_keys_of_the_default_texts()
    {
        string src = Path.Combine(RepositoryRoot(), "src");
        List<string> problems = [];
        List<string> configurations = Directory.EnumerateFiles(src, "*.cfg", SearchOption.AllDirectories)
            .Where(f => Path.GetFileName(Path.GetDirectoryName(f)) == "Translations")
            .ToList();
        Assert.NotEmpty(configurations);
        foreach (string configuration in configurations)
        {
            string project = Path.GetDirectoryName(Path.GetDirectoryName(configuration))!;
            var report = TranslationValidator.ValidateConfiguration(configuration, isGeneratorInput: true, project, projectItems: null, TestContext.Current.CancellationToken);
            problems.AddRange(report.Messages
                .Where(m => m.Severity == ValidationSeverity.Error
                    || m.Code is ValidationCodes.PlaceholderMismatch or ValidationCodes.KeyMissingFromTranslation or ValidationCodes.KeyNotInDefault)
                .Select(m => $"{Path.GetRelativePath(src, configuration)}: {m.Code} {m.Message}"));
        }

        Assert.True(problems.Count == 0, string.Join(Environment.NewLine, problems));
    }

    /// <summary>The event-ID ranges of the projects, as documented in docs/guide/operations.md (Logs and event IDs).</summary>
    private static readonly Dictionary<string, (int First, int Last)[]> EventIdRanges = new(StringComparer.Ordinal)
    {
        ["KeysGateway.Core"] = [(1000, 1999), (9000, 9099)],
        ["KeysGateway.Kmip"] = [(2000, 3999)],
        ["KeysGateway.Vault"] = [(4000, 4999)],
        ["KeysGateway.Server"] = [(5000, 6999)],
        ["KeysGateway.Abstractions"] = [(7000, 7099)],
        ["KeysGateway.Storage.Sql"] = [(7100, 7199)],
        ["KeysGateway.Storage.Sqlite"] = [(7200, 7299)],
        ["KeysGateway.Licensing"] = [(7300, 7399)],
        ["KeysGateway.Backends.Aws"] = [(8000, 8099)],
        ["KeysGateway.Backends.Azure"] = [(8100, 8199)],
    };

    [Fact]
    public void Every_log_message_has_a_unique_event_id_in_the_range_of_its_project()
    {
        string src = Path.Combine(RepositoryRoot(), "src");
        List<string> problems = [];
        Dictionary<int, string> owners = [];
        List<string> configurations = Directory.EnumerateFiles(src, "*.cfg", SearchOption.AllDirectories)
            .Where(f => Path.GetFileName(Path.GetDirectoryName(f)) == "Translations")
            .Order(StringComparer.Ordinal)
            .ToList();
        Assert.NotEmpty(configurations);
        foreach (string configuration in configurations)
        {
            string project = Path.GetFileName(Path.GetDirectoryName(Path.GetDirectoryName(configuration)))!;
            if (!EventIdRanges.TryGetValue(project, out (int First, int Last)[]? ranges))
            {
                problems.Add($"{project}: no event-ID range; add one to operations.md and to {nameof(EventIdRanges)}");
                continue;
            }

            string defaultFile = File.ReadAllLines(configuration)
                .Select(l => l.Split('=', 2))
                .Single(p => p.Length == 2 && p[0].Trim() == "defaultFile")[1].Trim();
            using JsonDocument arb = JsonDocument.Parse(File.ReadAllText(Path.Combine(Path.GetDirectoryName(configuration)!, defaultFile)));
            foreach (JsonProperty entry in arb.RootElement.EnumerateObject().Where(p => p.Name.StartsWith('@') && p.Value.ValueKind == JsonValueKind.Object))
            {
                if (!entry.Value.TryGetProperty("x-log-event-id", out JsonElement idElement))
                {
                    continue;
                }

                int id = idElement.GetInt32();
                string key = $"{project}/{entry.Name[1..]}";
                if (!ranges.Any(r => id >= r.First && id <= r.Last))
                {
                    problems.Add($"{key}: event ID {id} is outside {string.Join(", ", ranges.Select(r => $"{r.First}-{r.Last}"))}");
                }

                if (!owners.TryAdd(id, key))
                {
                    problems.Add($"{key}: event ID {id} is also used by {owners[id]}");
                }
            }
        }

        Assert.True(problems.Count == 0, string.Join(Environment.NewLine, problems));
    }

    [Fact]
    public void The_language_setting_is_applied_and_problems_are_reported()
    {
        try
        {
            Assert.Equal(GatewayLocalization.Outcome.Applied, GatewayLocalization.Apply(null));
            Assert.All(GatewayLocalization.Managers, m => Assert.Equal(CultureInfo.InvariantCulture, m.CurrentCulture));

            Assert.Equal(GatewayLocalization.Outcome.Applied, GatewayLocalization.Apply("en-GB"));
            Assert.All(GatewayLocalization.Managers, m => Assert.Equal("en-GB", m.CurrentCulture.Name));

            Assert.Equal(GatewayLocalization.Outcome.Applied, GatewayLocalization.Apply("de-AT"));
            Assert.All(GatewayLocalization.Managers, m => Assert.Equal("de-AT", m.CurrentCulture.Name));

            Assert.Equal(GatewayLocalization.Outcome.NoTranslation, GatewayLocalization.Apply("fr-CA"));
            Assert.Contains("'fr-CA'", GatewayLocalization.Warning(GatewayLocalization.Outcome.NoTranslation, "fr-CA"), StringComparison.Ordinal);

            Assert.Equal(GatewayLocalization.Outcome.InvalidCulture, GatewayLocalization.Apply("not a culture!"));
            Assert.All(GatewayLocalization.Managers, m => Assert.Equal(CultureInfo.InvariantCulture, m.CurrentCulture));
        }
        finally
        {
            GatewayLocalization.Apply(null);
        }
    }

    [Fact]
    public void The_language_is_read_from_the_content_root_not_the_current_directory()
    {
        string root = Path.Combine(Path.GetTempPath(), "kg-culture-" + Guid.NewGuid().ToString("N"));
        string other = Path.Combine(root, "other");
        Directory.CreateDirectory(other);
        try
        {
            File.WriteAllText(Path.Combine(root, "appsettings.json"), """{ "KeysGateway": { "Localization": { "Culture": "de" } } }""");
            File.WriteAllText(Path.Combine(root, "appsettings.Staging.json"), """{ "KeysGateway": { "Localization": { "Culture": "fr" } } }""");
            File.WriteAllText(Path.Combine(other, "appsettings.json"), """{ "KeysGateway": { "Localization": { "Culture": "it" } } }""");

            static string? None(string name) => null;
            string? Env(string name) => name == "ASPNETCORE_CONTENTROOT" ? root : null;
            string? DotnetEnv(string name) => name == "DOTNET_CONTENTROOT" ? root : null;
            string? Staging(string name) => name switch { "ASPNETCORE_CONTENTROOT" => root, "DOTNET_ENVIRONMENT" => "Staging", _ => null };

            Assert.Equal("de", GatewayLocalization.ReadSettings(["--contentRoot", root], None).Culture);
            Assert.Equal("de", GatewayLocalization.ReadSettings([$"--contentRoot={root}"], None).Culture);
            Assert.Equal("de", GatewayLocalization.ReadSettings(["admin", "check", "--contentRoot", root], None).Culture);
            Assert.Equal("de", GatewayLocalization.ReadSettings([], Env).Culture);
            Assert.Equal("de", GatewayLocalization.ReadSettings([], DotnetEnv).Culture);
            Assert.Equal("fr", GatewayLocalization.ReadSettings([], Staging).Culture);

            // The command line wins over the environment; an unrelated folder has no setting.
            Assert.Equal("it", GatewayLocalization.ReadSettings(["--contentRoot", other], Env).Culture);
            Assert.Null(GatewayLocalization.ReadSettings(["--contentRoot", Path.Combine(root, "missing")], None).Culture);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    [Fact]
    public void The_environment_option_and_precedence_follow_the_host()
    {
        string root = Path.Combine(Path.GetTempPath(), "kg-culture-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        try
        {
            File.WriteAllText(Path.Combine(root, "appsettings.Staging.json"), """{ "KeysGateway": { "Localization": { "Culture": "fr" } } }""");
            File.WriteAllText(Path.Combine(root, "appsettings.Test.json"), """{ "KeysGateway": { "Localization": { "Culture": "es" } } }""");
            string? Env(string name) => name switch { "ASPNETCORE_CONTENTROOT" => root, "DOTNET_ENVIRONMENT" => "Staging", _ => null };

            Assert.Equal("es", GatewayLocalization.ReadSettings(["--environment", "Test"], Env).Culture);
            Assert.Equal("es", GatewayLocalization.ReadSettings(["--environment=Test"], Env).Culture);
            Assert.Equal("fr", GatewayLocalization.ReadSettings([], Env).Culture);

            // ASPNETCORE_CONTENTROOT wins over DOTNET_CONTENTROOT.
            string other = Path.Combine(root, "other");
            Directory.CreateDirectory(other);
            File.WriteAllText(Path.Combine(other, "appsettings.json"), """{ "KeysGateway": { "Localization": { "Culture": "it" } } }""");
            File.WriteAllText(Path.Combine(root, "appsettings.json"), """{ "KeysGateway": { "Localization": { "Culture": "de" } } }""");
            string? Both(string name) => name switch { "ASPNETCORE_CONTENTROOT" => root, "DOTNET_CONTENTROOT" => other, _ => null };
            Assert.Equal("de", GatewayLocalization.ReadSettings([], Both).Culture);

            // A malformed file falls back to the defaults: the host reports it.
            File.WriteAllText(Path.Combine(root, "appsettings.json"), "{ not json");
            Assert.Null(GatewayLocalization.ReadSettings(["--contentRoot", root], _ => null).Culture);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    [Fact]
    public void A_relative_content_root_resolves_as_in_the_host()
    {
        string root = Path.Combine(Path.GetTempPath(), "kg-culture-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        try
        {
            File.WriteAllText(Path.Combine(root, "appsettings.json"), """{ "KeysGateway": { "Localization": { "Culture": "de" } } }""");
            string relative = Path.GetRelativePath(AppContext.BaseDirectory, root);
            string hostRoot = Microsoft.Extensions.Hosting.Host.CreateApplicationBuilder(["--contentRoot", relative]).Environment.ContentRootPath;
            // The host joins a relative root to the application's base directory without normalizing it.
            Assert.Equal(root, Path.TrimEndingDirectorySeparator(Path.GetFullPath(hostRoot)));
            Assert.Equal("de", GatewayLocalization.ReadSettings(["--contentRoot", relative], _ => null).Culture);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    [Fact]
    public void Texts_for_clients_stay_English_unless_protocol_messages_are_localized()
    {
        LocalizedMessage message = new(c => c.Name);
        try
        {
            GatewayLocalization.Apply("en-GB");
            Assert.Equal("en-GB", MessageLanguages.Messages.Name);
            Assert.Equal(CultureInfo.InvariantCulture, MessageLanguages.Protocol);
            Assert.Equal("en-GB", message.Text);
            Assert.Equal(string.Empty, message.ProtocolText);

            GatewayLocalization.Apply("en-GB", localizeProtocol: true);
            Assert.Equal("en-GB", message.ProtocolText);

            var ex = new KeysGateway.Core.GatewayException(KeysGateway.Core.GatewayError.DuplicateName, message);
            Assert.Equal("en-GB", ex.Message);
            Assert.Equal("en-GB", ex.ProtocolMessage);
        }
        finally
        {
            GatewayLocalization.Apply(null);
        }
    }

    [Fact]
    public void The_scanner_finds_hard_coded_messages_and_respects_the_markers()
    {
        string[] lines =
        [
            "throw new InvalidOperationException(\"Something failed.\");",
            "throw new GatewayException(GatewayError.InvalidRequest, $\"bad {value}\");",
            "logger.LogWarning(warning);",
            "[LoggerMessage(EventId = 1, Level = LogLevel.Information)]",
            "errors.Add($\"{path}: invalid\");",
            "output.WriteLine(\"Done: \" + path);",
            "string text = \"the key is missing\";",
            "return Error(\"permission denied\"); // fixed text: Vault clients match on it",
            "// fixed text: Vault clients match on it",
            "return Error(\"unsupported path\");",
            "string key = \"Namespaces\";",
            "char quote = '\"';",
            "throw new ArgumentNullException(nameof(value));",
            "findings.Add(Error(\"ROOT_KEY_MISSING\", key, CoreMessages.RootKeyMissing.CurrentValue));",
            "throw new ArgumentException(message, \"value\");",
        ];
        List<string> violations = [];
        Scan("Sample.cs", lines, violations);
        Assert.Equal([1, 2, 3, 4, 5, 6, 7], violations.Select(v => int.Parse(v.Split(':')[1], CultureInfo.InvariantCulture)));
    }

    private static void Scan(string file, string[] lines, List<string> violations)
    {
        if (lines.Take(5).Any(l => l.Contains(FileMarker, StringComparison.OrdinalIgnoreCase)))
        {
            return;
        }

        int rawStart = -1;
        StringBuilder raw = new();
        for (int i = 0; i < lines.Length; i++)
        {
            string line = lines[i];
            string trimmed = line.TrimStart();
            bool marked = line.Contains(LineMarker, StringComparison.OrdinalIgnoreCase)
                || (i > 0 && lines[i - 1].TrimStart().StartsWith(LineMarker, StringComparison.OrdinalIgnoreCase));

            // Raw string literals ("""...""") span lines: the whole literal is checked and reported at its first line.
            if (rawStart >= 0)
            {
                if (trimmed.StartsWith("\"\"\"", StringComparison.Ordinal))
                {
                    if (IsProse(raw.ToString()) && !(rawStart > 0 && lines[rawStart - 1].TrimStart().StartsWith(LineMarker, StringComparison.OrdinalIgnoreCase))
                        && !lines[rawStart].Contains(LineMarker, StringComparison.OrdinalIgnoreCase))
                    {
                        violations.Add($"{file}:{rawStart + 1}: raw string literal with message text");
                    }

                    rawStart = -1;
                    raw.Clear();
                }
                else
                {
                    raw.AppendLine(line);
                }

                continue;
            }

            if (trimmed.StartsWith("//", StringComparison.Ordinal) || trimmed.StartsWith('*'))
            {
                continue;
            }

            if (line.TrimEnd().EndsWith("\"\"\"", StringComparison.Ordinal) && CountOf(line, "\"\"\"") == 1)
            {
                rawStart = i;
                continue;
            }

            if (marked)
            {
                continue;
            }

            string code = CharLiteral().Replace(line, "' '");
            string? rule = null;
            if (code.Contains("[LoggerMessage", StringComparison.Ordinal))
            {
                rule = "[LoggerMessage] with a constant template (use a log key with x-log-level metadata)";
            }
            else if (DirectLog().IsMatch(code))
            {
                rule = "direct ILogger.LogXxx call (use a log key with x-log-level metadata)";
            }
            else
            {
                MatchCollection literals = StringLiteral().Matches(code);
                bool anyText = literals.Any(l => IsText(Content(l.Value)));
                if (anyText && ExceptionConstruction().IsMatch(code))
                {
                    rule = "literal exception message";
                }
                else if (anyText && WriteCall().IsMatch(code))
                {
                    rule = "literal console or writer output";
                }
                else if (anyText && ListOfMessages().IsMatch(code))
                {
                    rule = "literal error, warning or problem text";
                }
                else if (literals.Any(l => IsProse(Content(l.Value))))
                {
                    rule = "string literal with message text";
                }
            }

            if (rule is not null)
            {
                violations.Add($"{file}:{i + 1}: {rule}: {trimmed}");
            }
        }
    }

    private static string Content(string literal)
    {
        int quote = literal.IndexOf('"', StringComparison.Ordinal);
        string text = literal[(quote + 1)..^1];
        return literal.AsSpan(0, quote).Contains('$') ? InterpolationHole().Replace(text, " ") : text;
    }

    /// <summary>Text with letters that is not an identifier-like token (a finding code, a parameter or configuration key name).</summary>
    private static bool IsText(string text) => text.Any(char.IsLetter) && !Identifier().IsMatch(text);

    private static bool IsProse(string text) => Prose().IsMatch(text);

    private static int CountOf(string text, string value)
    {
        int count = 0;
        for (int index = text.IndexOf(value, StringComparison.Ordinal); index >= 0; index = text.IndexOf(value, index + value.Length, StringComparison.Ordinal))
        {
            count++;
        }

        return count;
    }

    private static string RepositoryRoot()
    {
        for (DirectoryInfo? directory = new(AppContext.BaseDirectory); directory is not null; directory = directory.Parent)
        {
            if (File.Exists(Path.Combine(directory.FullName, "KeysGateway.slnx")))
            {
                return directory.FullName;
            }
        }

        throw new InvalidOperationException("KeysGateway.slnx not found above " + AppContext.BaseDirectory);
    }

    private static List<Assembly> KeysGatewayAssemblies()
    {
        Dictionary<string, Assembly> found = new(StringComparer.Ordinal);
        Queue<Assembly> pending = new([typeof(GatewayLocalization).Assembly]);
        while (pending.TryDequeue(out Assembly? assembly))
        {
            if (!found.TryAdd(assembly.GetName().Name!, assembly))
            {
                continue;
            }

            foreach (AssemblyName reference in assembly.GetReferencedAssemblies().Where(r => r.Name!.StartsWith("KeysGateway.", StringComparison.Ordinal)))
            {
                pending.Enqueue(Assembly.Load(reference));
            }
        }

        return [.. found.Values];
    }

    [GeneratedRegex("""'(?:[^'\\]|\\.)'""", RegexOptions.None, 1000)]
    private static partial Regex CharLiteral();

    [GeneratedRegex(@"(?:\$@|@\$|\$|@)?""(?:[^""\\]|\\.)*""", RegexOptions.None, 1000)]
    private static partial Regex StringLiteral();

    [GeneratedRegex(@"\{[^{}]*\}", RegexOptions.None, 1000)]
    private static partial Regex InterpolationHole();

    [GeneratedRegex(@"[A-Za-z]{2,}[ ,;:]+[A-Za-z]{2,}", RegexOptions.None, 1000)]
    private static partial Regex Prose();

    [GeneratedRegex(@"^[A-Za-z0-9_.:/-]*$", RegexOptions.None, 1000)]
    private static partial Regex Identifier();

    [GeneratedRegex(@"\.Log(?:Trace|Debug|Information|Warning|Error|Critical)\(", RegexOptions.None, 1000)]
    private static partial Regex DirectLog();

    [GeneratedRegex(@"new\s+\w*Exception\s*\(", RegexOptions.None, 1000)]
    private static partial Regex ExceptionConstruction();

    [GeneratedRegex(@"\.Write(?:Line)?(?:Async)?\s*\(", RegexOptions.None, 1000)]
    private static partial Regex WriteCall();

    [GeneratedRegex(@"\b(?:errors|warnings|problems|issues|findings)\.Add\s*\(", RegexOptions.IgnoreCase, 1000)]
    private static partial Regex ListOfMessages();
}
