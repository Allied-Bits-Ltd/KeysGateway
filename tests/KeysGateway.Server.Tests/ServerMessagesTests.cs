using KeysGateway.Server.Translations;

using Microsoft.Extensions.Logging;

namespace KeysGateway.Server.Tests;

/// <summary>The server's messages: counts use singular and plural forms; log events keep their IDs and names.</summary>
public sealed class ServerMessagesTests
{
    [Fact]
    public void Counts_in_log_messages_use_singular_and_plural_forms()
    {
        CapturingLogger logger = new();
        logger.LogConfigurationReloaded(Rules: 1, Tokens: 2);
        logger.LogReconcilerAbandoned(Count: 1, Namespace: "pg-a");
        logger.LogReconcilerRetiredKv(Count: 3, Namespace: "pg-a");
        logger.LogReconcilerRetiredTransit(Count: 1, Namespace: "pg-a");

        Assert.Equal(
            [
                (6001, "LogReloaded", "Configuration reloaded: 1 KMIP client rule, 2 Vault tokens"),
                (5001, "LogAbandoned", "Reconciler abandoned 1 interrupted registration in namespace pg-a"),
                (5004, "LogRetiredKv", "Reconciler advanced the material retirement of 3 destroyed KV versions in namespace pg-a"),
                (5005, "LogRetiredTransit", "Reconciler advanced the material retirement of 1 destroyed Transit key version in namespace pg-a"),
            ],
            logger.Entries);
    }

    [Fact]
    public void The_check_summary_counts_objects_of_every_state()
    {
        Assert.Equal(
            "namespace pg-a: 1 committed object, 0 recovered, 1 name entry, 2 KV secrets with 3 versions, 1 material record: 0 errors, 1 warning",
            ServerMessages.AdminCheckSummary.Filled("pg-a", "1 committed", 1, 0, 1, 2, 3, 1, 0, 1));
        Assert.Equal(
            "namespace pg-a: 2 committed, 1 provisional objects, 0 recovered, 0 name entries, 0 KV secrets with 0 versions, 0 material records, 0 verified: 2 errors, 0 warnings",
            ServerMessages.AdminCheckSummaryDeep.Filled("pg-a", "2 committed, 1 provisional", 3, 0, 0, 0, 0, 0, 0, 2, 0));
    }

    [Fact]
    public void The_admin_help_keeps_its_layout()
    {
        string[] lines = Admin.AdminCommands.Help.Split(Environment.NewLine);
        Assert.Equal("Administration commands (offline; they read the server's configuration):", lines[0]);
        Assert.Equal(string.Empty, lines[1]);
        Assert.Equal("  admin backup --out <directory>", lines[2]);
        Assert.Contains("  admin rebuild-metadata --namespace <ns> --target <new.db> [--report <file>] [--listing-delay <seconds>] [--passes <n>]", lines);
        Assert.Equal("Exit codes: 0 ok; 1 failed or errors found; 2 usage/configuration error; 3 done, but review the result.", lines[^1]);
    }

    [Fact]
    public void Start_up_warnings_have_event_ids()
    {
        CapturingLogger logger = new();
        logger.LogStartupWarning("a warning");
        logger.LogHealthEndpointNotServed("Health:Url");
        Assert.Equal(
            [
                (5302, "StartupWarning", "a warning"),
                (5303, "HealthEndpointNotServed", "The health endpoints are not served: the Vault API is disabled and Health:Url is not set. The readiness checks still run."),
            ],
            logger.Entries);
    }

    private sealed class CapturingLogger : ILogger
    {
        public List<(int Id, string? Name, string Message)> Entries { get; } = [];

        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
            => Entries.Add((eventId.Id, eventId.Name, formatter(state, exception)));
    }
}
