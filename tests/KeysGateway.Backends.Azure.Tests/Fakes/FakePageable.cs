using Azure;

namespace KeysGateway.Backends.Azure.Tests.Fakes;

/// <summary>A single-page pageable whose page is produced asynchronously, so failures surface during enumeration as with the real SDK.</summary>
internal sealed class FakePageable<T>(Func<CancellationToken, Task<IReadOnlyList<T>>> fetch, CancellationToken cancellationToken) : AsyncPageable<T>(cancellationToken)
    where T : notnull
{
    public override async IAsyncEnumerable<Page<T>> AsPages(string? continuationToken = null, int? pageSizeHint = null)
    {
        IReadOnlyList<T> items = await fetch(CancellationToken);
        yield return Page<T>.FromValues(items, null, FakeResponse.Ok);
    }
}
