using System.Globalization;
using System.Security.Cryptography;
using System.Text;

using KeysGateway.Core.Kv;
using KeysGateway.Core.Protection;
using KeysGateway.Core.Transit;
using KeysGateway.Storage;

namespace KeysGateway.Core.Objects;

/// <summary>
/// The metadata store layout: keys, index fields and MAC inputs of every document type. The services,
/// the consistency checker and the metadata rebuild all use this one definition, so they cannot drift apart.
/// </summary>
internal static class MetadataLayout
{
    /// <summary>The key of the namespace root key document.</summary>
    public const string RootKey = "ns:root"; // fixed text: metadata key name

    /// <summary>The key prefix of managed-object documents.</summary>
    public const string ObjectPrefix = "obj:";

    /// <summary>The key prefix of name index entries.</summary>
    public const string NamePrefix = "name:";

    /// <summary>The key prefix of KV containers.</summary>
    public const string KvPrefix = "kv:";

    /// <summary>The key prefix of Transit key documents.</summary>
    public const string TransitPrefix = "tk:";

    public static MetaKey ObjectKey(NamespaceId ns, string uid) => new(new MetaPartition(ns), ObjectPrefix + uid);

    public static MetaKey NameKey(NamespaceId ns, string hash, int generation)
        => new(new MetaPartition(ns), string.Create(CultureInfo.InvariantCulture, $"{NamePrefix}{hash}:g{generation}"));

    public static MetaKey KvContainerKey(NamespaceId ns, string pathHash, int generation)
        => new(new MetaPartition(ns), string.Create(CultureInfo.InvariantCulture, $"{KvPrefix}{pathHash}:g{generation}"));

    public static MetaKey TransitKeyKey(NamespaceId ns, string nameHash, int generation)
        => new(new MetaPartition(ns), string.Create(CultureInfo.InvariantCulture, $"{TransitPrefix}{nameHash}:g{generation}"));

    public static string NameHash(NamespaceKeys keys, string name) => keys.NameHash("name", name);

    public static string GroupHash(NamespaceKeys keys, string group) => keys.NameHash("group", group);

    public static string KvPathHash(NamespaceKeys keys, string mountPath, string path) => keys.NameHash("kvpath", mountPath + "\n" + path);

    public static string KvFolderHash(NamespaceKeys keys, string mountPath, string folder) => keys.NameHash("kvdir", mountPath + "\n" + folder);

    public static string TransitNameHash(NamespaceKeys keys, string mount, string name) => keys.NameHash("tkname", mount + "\n" + name);

    public static string TransitMountHash(NamespaceKeys keys, string mount) => keys.NameHash("tkmount", mount);

    // The index fields of a managed-object document.
    public static Dictionary<string, string> ObjectIndex(NamespaceKeys keys, ManagedObject obj)
    {
        Dictionary<string, string> index = new(StringComparer.Ordinal)
        {
            ["status"] = obj.Status.ToString(),
            ["kind"] = obj.Kind.ToString(),
            ["state"] = obj.State.ToString(),
            ["retired"] = obj.MaterialDeletionRequested ? "1" : "0",
        };
        foreach (string group in obj.Groups)
        {
            index["grp." + GroupHash(keys, group)] = "1";
        }

        return index;
    }

    public static MetaDocument ObjectDocument(NamespaceKeys keys, MetaKey key, ManagedObject obj)
        => new(SignedDocuments.Sign(keys, key, obj), ObjectIndex(keys, obj));

    public static MetaDocument NameDocument(NamespaceKeys keys, MetaKey key, NameIndexEntry entry)
        => new(SignedDocuments.Sign(keys, key, entry), new Dictionary<string, string>(StringComparer.Ordinal));

    // The index fields of a KV container: whether a destroyed version still awaits material retirement (for the
    // reconciler), and one ancestor-folder hash per folder above the secret (for LIST).
    public static Dictionary<string, string> KvIndex(NamespaceKeys keys, KvContainer container)
    {
        Dictionary<string, string> index = new(StringComparer.Ordinal)
        {
            ["kvretire"] = container.Versions.Any(v => v.RetirementPending) || container.Trimmed.Any(v => v.RetirementPending) ? "1" : "0",
        };
        string folder = string.Empty;
        index["kvanc." + KvFolderHash(keys, container.Mount, folder)] = "1";
        string[] segments = container.Path.Split('/');
        for (int i = 0; i < segments.Length - 1; i++)
        {
            folder = folder.Length == 0 ? segments[i] : folder + "/" + segments[i];
            index["kvanc." + KvFolderHash(keys, container.Mount, folder)] = "1";
        }

        return index;
    }

    public static MetaDocument KvDocument(NamespaceKeys keys, MetaKey key, KvContainer container)
        => new(SignedDocuments.Sign(keys, key, container), KvIndex(keys, container));

    // The index fields of a Transit key document: whether a destroyed version still awaits material retirement (for
    // the reconciler), and the mount hash of a live key (for LIST).
    public static Dictionary<string, string> TransitIndex(NamespaceKeys keys, TransitKeyDocument document)
    {
        Dictionary<string, string> index = new(StringComparer.Ordinal)
        {
            ["tkretire"] = document.Versions.Any(v => v.RetirementPending) ? "1" : "0",
        };
        if (!document.Deleted)
        {
            index["tkmount." + TransitMountHash(keys, document.Mount)] = "1";
        }

        return index;
    }

    public static MetaDocument TransitDocument(NamespaceKeys keys, MetaKey key, TransitKeyDocument document)
        => new(SignedDocuments.Sign(keys, key, document), TransitIndex(keys, document));

    // The MAC binding plaintext material to its object (or KV version) identifier.
    public static byte[] MaterialMac(NamespaceKeys keys, string uid, ReadOnlySpan<byte> material)
        => keys.Mac("mat", Encoding.ASCII.GetBytes(uid + "\n"), material);
}
