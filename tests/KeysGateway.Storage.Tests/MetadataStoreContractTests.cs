using System.Runtime.InteropServices;
using System.Text;
using KeysGateway.Storage;

namespace KeysGateway.Storage.Tests;

/// <summary>
/// Behavior every <see cref="IMetadataStore"/> must provide. Run by one concrete class per implementation.
/// </summary>
public abstract class MetadataStoreContractTests : IAsyncLifetime
{
    protected static readonly MetaPartition PartitionA = new(NamespaceId.Parse("ns-a"));
    protected static readonly MetaPartition PartitionB = new(NamespaceId.Parse("ns-b"));

    private static readonly Dictionary<string, string> NoIndex = new(StringComparer.Ordinal);

    private IMetadataStore? store;

    protected IMetadataStore Store => store ?? throw new InvalidOperationException("The store is not initialized.");

    protected static CancellationToken Ct => TestContext.Current.CancellationToken;

    public async ValueTask InitializeAsync() => store = await CreateStoreAsync();

    public async ValueTask DisposeAsync()
    {
        await DisposeStoresAsync();
        GC.SuppressFinalize(this);
    }

    [Fact]
    public async Task Insert_if_absent_creates_once()
    {
        MetaKey key = new(PartitionA, "obj:1");
        ETag? first = await Store.TryInsertAsync(key, Doc("first", ("kind", "key")), Ct);
        ETag? second = await Store.TryInsertAsync(key, Doc("second"), Ct);

        Assert.Equal(new ETag(1), first);
        Assert.Null(second);
        MetaEntry? entry = await Store.GetAsync(key, Ct);
        Assert.NotNull(entry);
        Assert.Equal("first", Text(entry));
        Assert.Equal(new ETag(1), entry.ETag);
        Assert.Equal(key, entry.Key);
        Assert.Equal("key", entry.Document.Index["kind"]);
    }

    [Fact]
    public async Task Get_missing_returns_null()
    {
        Assert.Null(await Store.GetAsync(new MetaKey(PartitionA, "obj:missing"), Ct));
    }

    [Fact]
    public async Task Compare_and_swap_succeeds_with_current_tag_and_fails_with_stale_tag()
    {
        MetaKey key = new(PartitionA, "obj:cas");
        ETag v1 = (await Store.TryInsertAsync(key, Doc("v1"), Ct)).GetValueOrDefault();

        ETag? v2 = await Store.TryReplaceAsync(key, Doc("v2"), v1, Ct);
        ETag? stale = await Store.TryReplaceAsync(key, Doc("stale"), v1, Ct);

        Assert.Equal(new ETag(2), v2);
        Assert.Null(stale);
        MetaEntry? entry = await Store.GetAsync(key, Ct);
        Assert.Equal("v2", Text(entry));
        Assert.Equal(v2, entry!.ETag);
    }

    [Fact]
    public async Task Compare_and_swap_on_missing_key_fails()
    {
        MetaKey key = new(PartitionA, "obj:none");
        Assert.Null(await Store.TryReplaceAsync(key, Doc("x"), new ETag(1), Ct));
        Assert.Null(await Store.GetAsync(key, Ct));
    }

    [Fact]
    public async Task Versions_increase_on_every_write()
    {
        MetaKey key = new(PartitionA, "obj:versions");
        ETag current = (await Store.TryInsertAsync(key, Doc("0"), Ct)).GetValueOrDefault();
        for (int i = 1; i <= 5; i++)
        {
            ETag next = (await Store.TryReplaceAsync(key, Doc(i.ToString(System.Globalization.CultureInfo.InvariantCulture)), current, Ct)).GetValueOrDefault();
            Assert.True(next.Version > current.Version);
            current = next;
        }

        Assert.Equal(6, current.Version);
        Assert.Equal("5", Text(await Store.GetAsync(key, Ct)));
    }

    [Fact]
    public async Task Replace_rewrites_index()
    {
        MetaKey key = new(PartitionA, "obj:idx");
        ETag v1 = (await Store.TryInsertAsync(key, Doc("a", ("state", "active"), ("kind", "key"), ("old", "1")), Ct)).GetValueOrDefault();
        Assert.Single(await QueryAsync(PartitionA, string.Empty, ("state", "active")));

        Assert.NotNull(await Store.TryReplaceAsync(key, Doc("b", ("state", "deactivated"), ("kind", "key")), v1, Ct));

        Assert.Empty(await QueryAsync(PartitionA, string.Empty, ("state", "active")));
        Assert.Empty(await QueryAsync(PartitionA, string.Empty, ("old", "1")));
        Assert.Single(await QueryAsync(PartitionA, string.Empty, ("state", "deactivated")));
        Assert.Single(await QueryAsync(PartitionA, string.Empty, ("state", "deactivated"), ("kind", "key")));
        MetaEntry? entry = await Store.GetAsync(key, Ct);
        Assert.Equal(2, entry!.Document.Index.Count);
        Assert.Equal("deactivated", entry.Document.Index["state"]);
    }

    [Fact]
    public async Task Query_filters_by_prefix_and_orders_ordinally()
    {
        string[] keys =
        [
            "obj:B", "obj:a", "obj:A", "obj:b", "obj:_1", "obj:-1", "obj:.1", "obj:=1", "obj:1", "obj:Z", "obj:z", "obj:zz",
            "obj", "obj_x", "objx", "obi:z", "obk:a", "obj=", "OBJ:a",
        ];
        foreach (string key in keys)
        {
            Assert.NotNull(await Store.TryInsertAsync(new MetaKey(PartitionA, key), Doc(key), Ct));
        }

        foreach (string prefix in new[] { "obj:", "obj", "obj_", "obj:z", "OBJ", "o", "obj=", "q" })
        {
            List<string> expected = keys.Where(k => k.StartsWith(prefix, StringComparison.Ordinal)).Order(StringComparer.Ordinal).ToList();
            List<MetaEntry> actual = await QueryAsync(PartitionA, prefix);
            Assert.Equal(expected, actual.Select(e => e.Key.Key));
            Assert.All(actual, e => Assert.Equal(e.Key.Key, Text(e)));
        }

        List<MetaEntry> all = await QueryAsync(PartitionA, string.Empty);
        Assert.Equal(keys.Order(StringComparer.Ordinal), all.Select(e => e.Key.Key));
    }

    [Fact]
    public async Task Query_prefix_treats_underscore_and_wildcard_like_characters_literally()
    {
        string[] keys = ["a_b", "aXb", "a_", "a__c", "a-b", "a.b", "a=b", "a:b", "ab", "a"];
        foreach (string key in keys)
        {
            await Store.TryInsertAsync(new MetaKey(PartitionA, key), Doc(key), Ct);
        }

        Assert.Equal(["a_", "a__c", "a_b"], (await QueryAsync(PartitionA, "a_")).Select(e => e.Key.Key));
        Assert.Equal(["a__c"], (await QueryAsync(PartitionA, "a__")).Select(e => e.Key.Key));
        Assert.Equal(["a.b"], (await QueryAsync(PartitionA, "a.")).Select(e => e.Key.Key));
        Assert.Equal(["a=b"], (await QueryAsync(PartitionA, "a=")).Select(e => e.Key.Key));
        Assert.Equal(["a-b"], (await QueryAsync(PartitionA, "a-")).Select(e => e.Key.Key));
        Assert.Equal(["a:b"], (await QueryAsync(PartitionA, "a:")).Select(e => e.Key.Key));
    }

    [Fact]
    public async Task Query_combines_prefix_index_filter_and_keyset_paging()
    {
        List<string> expected = new();
        for (int i = 0; i < 40; i++)
        {
            string key = $"obj:{i:D3}";
            string kind = i % 2 == 0 ? "even" : "odd";
            string state = i % 3 == 0 ? "active" : "other";
            await Store.TryInsertAsync(new MetaKey(PartitionA, key), Doc(key, ("kind", kind), ("state", state)), Ct);
            if (kind == "even" && state == "active")
            {
                expected.Add(key);
            }
        }

        await Store.TryInsertAsync(new MetaKey(PartitionA, "other:000"), Doc("x", ("kind", "even"), ("state", "active")), Ct);

        List<string> paged = new();
        string? after = null;
        int pages = 0;
        while (true)
        {
            List<MetaEntry> page = await QueryAsync(PartitionA, "obj:", new MetaPage(after, 2), ("kind", "even"), ("state", "active"));
            Assert.True(page.Count <= 2);
            if (page.Count == 0)
            {
                break;
            }

            paged.AddRange(page.Select(e => e.Key.Key));
            after = page[^1].Key.Key;
            pages++;
        }

        Assert.Equal(expected, paged);
        Assert.Equal((expected.Count + 1) / 2, pages);
        Assert.Empty(await QueryAsync(PartitionA, "obj:", ("kind", "even"), ("state", "none")));
        Assert.Empty(await QueryAsync(PartitionA, "obj:", ("missing", "even")));
        Assert.Equal(20, (await QueryAsync(PartitionA, "obj:", ("kind", "odd"))).Count);
    }

    [Fact]
    public async Task Paging_after_key_excludes_that_key_and_respects_limit()
    {
        foreach (string key in new[] { "k:A", "k:B", "k:a", "k:b" })
        {
            await Store.TryInsertAsync(new MetaKey(PartitionA, key), Doc(key), Ct);
        }

        Assert.Equal(["k:B", "k:a"], (await QueryAsync(PartitionA, "k:", new MetaPage("k:A", 2))).Select(e => e.Key.Key));
        Assert.Equal(["k:a", "k:b"], (await QueryAsync(PartitionA, "k:", new MetaPage("k:Z", 10))).Select(e => e.Key.Key));
        Assert.Empty(await QueryAsync(PartitionA, "k:", new MetaPage("k:b", 10)));
        Assert.Equal(["k:A"], (await QueryAsync(PartitionA, string.Empty, new MetaPage(null, 1))).Select(e => e.Key.Key));
    }

    [Fact]
    public async Task Partitions_are_isolated()
    {
        MetaKey a = new(PartitionA, "obj:same");
        MetaKey b = new(PartitionB, "obj:same");
        ETag va = (await Store.TryInsertAsync(a, Doc("in-a", ("kind", "k")), Ct)).GetValueOrDefault();
        ETag? vb = await Store.TryInsertAsync(b, Doc("in-b", ("kind", "k")), Ct);
        Assert.Equal(new ETag(1), vb);

        Assert.NotNull(await Store.TryReplaceAsync(a, Doc("in-a-2", ("kind", "k")), va, Ct));

        Assert.Equal("in-a-2", Text(await Store.GetAsync(a, Ct)));
        Assert.Equal("in-b", Text(await Store.GetAsync(b, Ct)));
        Assert.Equal(new ETag(1), (await Store.GetAsync(b, Ct))!.ETag);
        Assert.Equal(["in-b"], (await QueryAsync(PartitionB, "obj:", ("kind", "k"))).Select(Text));
        Assert.Empty(await QueryAsync(new MetaPartition(NamespaceId.Parse("ns-c")), string.Empty));
    }

    [Fact]
    public async Task Concurrent_compare_and_swap_loses_no_updates()
    {
        MetaKey key = new(PartitionA, "counter");
        await Store.TryInsertAsync(key, Doc("0"), Ct);
        const int writers = 50;

        long[] wonVersions = await Task.WhenAll(Enumerable.Range(0, writers).Select(_ => Task.Run(() => IncrementAsync(Store, key), Ct)));

        MetaEntry? entry = await Store.GetAsync(key, Ct);
        Assert.Equal(writers.ToString(System.Globalization.CultureInfo.InvariantCulture), Text(entry));
        Assert.Equal(writers + 1, entry!.ETag.Version);
        Assert.Equal(Enumerable.Range(2, writers).Select(v => (long)v), wonVersions.Order());
    }

    [Fact]
    public async Task Bodies_and_indexes_are_copied()
    {
        MetaKey key = new(PartitionA, "obj:copy");
        byte[] body = Encoding.UTF8.GetBytes("original");
        Dictionary<string, string> index = new(StringComparer.Ordinal) { ["kind"] = "key" };
        await Store.TryInsertAsync(key, new MetaDocument(body, index), Ct);
        body[0] = (byte)'X';
        index["kind"] = "changed";

        MetaEntry? first = await Store.GetAsync(key, Ct);
        Assert.Equal("original", Text(first));
        Assert.Equal("key", first!.Document.Index["kind"]);
        Assert.True(MemoryMarshal.TryGetArray(first.Document.Body, out ArraySegment<byte> returned));
        returned.Array![returned.Offset] = (byte)'Y';

        Assert.Equal("original", Text(await Store.GetAsync(key, Ct)));
        MetaEntry queried = Assert.Single(await QueryAsync(PartitionA, "obj:copy"));
        Assert.Equal("original", Text(queried));
    }

    [Fact]
    public async Task Empty_body_and_index_round_trip()
    {
        MetaKey key = new(PartitionA, "obj:empty");
        await Store.TryInsertAsync(key, new MetaDocument(ReadOnlyMemory<byte>.Empty, NoIndex), Ct);
        MetaEntry? entry = await Store.GetAsync(key, Ct);
        Assert.NotNull(entry);
        Assert.Equal(0, entry.Document.Body.Length);
        Assert.Empty(entry.Document.Index);
    }

    [Fact]
    public async Task Index_values_with_arbitrary_characters_round_trip()
    {
        MetaKey key = new(PartitionA, "obj:unicode");
        await Store.TryInsertAsync(key, Doc("x", ("name%_'\"", "vé中'; DROP TABLE kg_meta;--"), ("empty", string.Empty)), Ct);
        MetaEntry? entry = await Store.GetAsync(key, Ct);
        Assert.Equal("vé中'; DROP TABLE kg_meta;--", entry!.Document.Index["name%_'\""]);
        Assert.Single(await QueryAsync(PartitionA, string.Empty, ("name%_'\"", "vé中'; DROP TABLE kg_meta;--"), ("empty", string.Empty)));
        Assert.Empty(await QueryAsync(PartitionA, string.Empty, ("name%_'\"", "Vé中'; DROP TABLE kg_meta;--")));
    }

    protected static MetaDocument Doc(string body, params (string Field, string Value)[] index)
        => new(Encoding.UTF8.GetBytes(body), index.ToDictionary(p => p.Field, p => p.Value, StringComparer.Ordinal));

    protected static string Text(MetaEntry? entry)
    {
        Assert.NotNull(entry);
        return Encoding.UTF8.GetString(entry.Document.Body.Span);
    }

    protected static async Task<long> IncrementAsync(IMetadataStore target, MetaKey key)
    {
        for (int attempt = 0; attempt < 10_000; attempt++)
        {
            MetaEntry entry = (await target.GetAsync(key, CancellationToken.None))!;
            long value = long.Parse(Text(entry), System.Globalization.CultureInfo.InvariantCulture);
            string next = (value + 1).ToString(System.Globalization.CultureInfo.InvariantCulture);
            ETag? tag = await target.TryReplaceAsync(key, Doc(next), entry.ETag, CancellationToken.None);
            if (tag is { } won)
            {
                Assert.Equal(entry.ETag.Version + 1, won.Version);
                return won.Version;
            }
        }

        throw new InvalidOperationException("Too many CAS retries.");
    }

    protected async Task<List<MetaEntry>> QueryAsync(MetaPartition partition, string prefix, params (string Field, string Value)[] index)
        => await QueryAsync(partition, prefix, new MetaPage(null, MetaPage.MaxLimit), index);

    protected async Task<List<MetaEntry>> QueryAsync(MetaPartition partition, string prefix, MetaPage page, params (string Field, string Value)[] index)
    {
        MetaFilter filter = new(prefix, index.ToDictionary(p => p.Field, p => p.Value, StringComparer.Ordinal));
        List<MetaEntry> result = new();
        await foreach (MetaEntry entry in Store.QueryAsync(partition, filter, page, Ct))
        {
            result.Add(entry);
        }

        return result;
    }

    protected abstract ValueTask<IMetadataStore> CreateStoreAsync();

    protected virtual ValueTask DisposeStoresAsync() => ValueTask.CompletedTask;
}
