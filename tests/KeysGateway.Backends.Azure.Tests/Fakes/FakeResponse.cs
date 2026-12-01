using System.Diagnostics.CodeAnalysis;

using Azure;
using Azure.Core;

namespace KeysGateway.Backends.Azure.Tests.Fakes;

/// <summary>A minimal HTTP response for SDK model results.</summary>
internal sealed class FakeResponse(int status) : Response
{
    public static FakeResponse Ok { get; } = new(200);

    public override int Status => status;

    public override string ReasonPhrase => string.Empty;

    public override Stream? ContentStream { get; set; }

    public override string ClientRequestId { get; set; } = string.Empty;

    public override void Dispose()
    {
    }

    protected override bool ContainsHeader(string name) => false;

    protected override IEnumerable<HttpHeader> EnumerateHeaders() => [];

    protected override bool TryGetHeader(string name, [NotNullWhen(true)] out string? value)
    {
        value = null;
        return false;
    }

    protected override bool TryGetHeaderValues(string name, [NotNullWhen(true)] out IEnumerable<string>? values)
    {
        values = null;
        return false;
    }
}
