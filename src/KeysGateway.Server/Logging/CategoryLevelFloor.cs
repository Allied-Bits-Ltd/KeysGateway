using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace KeysGateway.Server.Logging;

/// <summary>
/// Keeps a log category at or above a level for every logging output. A plain <c>AddFilter(category, level)</c> rule
/// applies to no output that has a level of its own in the configuration (<c>Logging:File:LogLevel:Default</c>, for
/// example): .NET picks an output's own rules over the general ones, so that setting would bring the category back.
/// </summary>
internal static class CategoryLevelFloor
{
    /// <summary>
    /// After the configuration's rules are read, adds a rule for the category to the general rules and to the rules of
    /// every output that has its own, wherever the level that would apply is below <paramref name="level"/>.
    /// </summary>
    /// <param name="builder">The logging builder.</param>
    /// <param name="category">The category, for example <c>Microsoft.AspNetCore.Server.Kestrel.BadRequests</c>.</param>
    /// <param name="level">The lowest level the category may log at.</param>
    /// <returns>The builder.</returns>
    public static ILoggingBuilder AddLevelFloor(this ILoggingBuilder builder, string category, LogLevel level)
    {
        builder.Services.PostConfigure<LoggerFilterOptions>(options => Apply(options, category, level));
        return builder;
    }

    /// <summary>Adds the rules to options whose configuration rules are already in place.</summary>
    /// <param name="options">The filter options.</param>
    /// <param name="category">The category.</param>
    /// <param name="level">The lowest level the category may log at.</param>
    internal static void Apply(LoggerFilterOptions options, string category, LogLevel level)
    {
        // null stands for the general rules, which apply to the outputs without rules of their own.
        List<string?> providers = [null, .. options.Rules.Select(r => r.ProviderName).OfType<string>().Distinct(StringComparer.Ordinal)];
        foreach (string? provider in providers)
        {
            LoggerFilterRule? current = Select(options.Rules, provider, category);
            LogLevel effective = current is null ? options.MinLevel : current.LogLevel ?? LogLevel.Trace;
            if (current?.Filter is not null || effective < level)
            {
                // Added last, so it wins over an equally specific rule of the configuration.
                options.Rules.Add(new LoggerFilterRule(provider, category, level, filter: null));
            }
        }
    }

    // The rule .NET applies to a category for one output name (or, for null, for outputs without rules of their own):
    // an output's own rules before the general ones, then the longest matching category, then the last rule.
    private static LoggerFilterRule? Select(IList<LoggerFilterRule> rules, string? provider, string category)
    {
        LoggerFilterRule? current = null;
        foreach (LoggerFilterRule rule in rules)
        {
            if (IsBetter(rule, current, provider, category))
            {
                current = rule;
            }
        }

        return current;
    }

    private static bool IsBetter(LoggerFilterRule rule, LoggerFilterRule? current, string? provider, string category)
    {
        if (rule.ProviderName is not null && !string.Equals(rule.ProviderName, provider, StringComparison.Ordinal))
        {
            return false;
        }

        if (rule.CategoryName is { } name && !Matches(name, category))
        {
            return false;
        }

        // An output's own rule beats a general one.
        if (current?.ProviderName is not null && rule.ProviderName is null)
        {
            return false;
        }

        if (current?.ProviderName is null && rule.ProviderName is not null)
        {
            return true;
        }

        // Then the longer category; the later of two equal rules.
        return current?.CategoryName is null || (rule.CategoryName is not null && current.CategoryName.Length <= rule.CategoryName.Length);
    }

    // A rule category matches by prefix, ignoring case; one '*' stands for any text.
    private static bool Matches(string rule, string category)
    {
        int star = rule.IndexOf('*', StringComparison.Ordinal);
        if (star < 0)
        {
            return category.StartsWith(rule, StringComparison.OrdinalIgnoreCase);
        }

        string prefix = rule[..star];
        string suffix = rule[(star + 1)..];
        return category.Length >= prefix.Length + suffix.Length
            && category.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)
            && category.EndsWith(suffix, StringComparison.OrdinalIgnoreCase);
    }
}
