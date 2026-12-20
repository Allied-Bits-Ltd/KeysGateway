using System.Diagnostics.CodeAnalysis;

using Azure;
using Azure.Core;

namespace KeysGateway.Backends.Azure.Tests.Fakes;

/// <summary>A minimal HTTP response for SDK model results.</summary>
internal sealed class FakeResponse(int status) : Response
{
    public static FakeResponse Ok { get; } = new(200);

    /// <summary>Creates the exception the SDK raises for an error response with a JSON body, as Key Vault sends it.</summary>
    public static RequestFailedException Error(int status, string code, string message, string? innerCode = null)
    {
        string inner = innerCode is null ? string.Empty : $",\"innererror\":{{\"code\":\"{innerCode}\"}}";
        string json = $"{{\"error\":{{\"code\":\"{code}\",\"message\":\"{message}\"{inner}}}}}";
#pragma warning disable CA2000 // The exception keeps the response, as the SDK's own does.
        FakeResponse response = new(status) { ContentStream = new MemoryStream(System.Text.Encoding.UTF8.GetBytes(json)) };
#pragma warning restore CA2000
        return new RequestFailedException(response);
    }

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
