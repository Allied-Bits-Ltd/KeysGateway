using System.Globalization;

using KeysGateway.Core.Objects;
using KeysGateway.Kmip.Protocol;
using KeysGateway.Kmip.Translations;
using KeysGateway.Kmip.Ttlv;
using KeysGateway.Localization;

namespace KeysGateway.Kmip.Server;

/// <summary>
/// The client-modifiable attributes of an object, as a mutable list of instances per attribute name, for the
/// Add / Modify / Delete / Set Attribute operations. Indexes are positions in each list; deleting an instance
/// renumbers the following ones.
/// </summary>
/// <remarks>
/// Only names, object groups, the Activation and Deactivation Dates (while the state allows; the state then follows),
/// informational attributes the gateway preserves, and vendor ("x-"/"y-") attributes can be changed. Attributes with lifecycle or cryptographic meaning are refused rather than stored with no effect.
/// </remarks>
public sealed class KmipAttributeSet
{
    private const string GroupName = "Object Group"; // fixed text: KMIP attribute name
    private const string ActivationDate = "Activation Date"; // fixed text: KMIP attribute name
    private const string DeactivationDate = "Deactivation Date"; // fixed text: KMIP attribute name

    /// <summary>Attributes that may be changed with the attribute operations.</summary>
    private static readonly HashSet<string> Modifiable = new(StringComparer.Ordinal)
    {
        KmipAttributes.Name, GroupName, "Contact Information", "Description", "Comment", "Application Specific Information", // fixed text: KMIP attribute name
        "Alternative Name", "Link", "Object Group Member", ActivationDate, DeactivationDate, // fixed text: KMIP attribute name
    };

    /// <summary>Modifiable attributes that may have several instances.</summary>
    private static readonly HashSet<string> MultiInstance = new(StringComparer.Ordinal)
    {
        KmipAttributes.Name, GroupName, "Application Specific Information", "Alternative Name", "Link", // fixed text: KMIP attribute name
    };

    /// <summary>Client-settable dates whose effect depends on the lifecycle state; the gateway does not support changing them.</summary>
    private static readonly HashSet<string> StateDependent = new(StringComparer.Ordinal)
    {
        "Process Start Date", "Protect Stop Date", // fixed text: KMIP attribute name
    };

    /// <summary>Attributes the server derives from the object; they can never be changed by a client.</summary>
    private static readonly HashSet<string> Derived = new(StringComparer.Ordinal)
    {
        "Object Type", "Cryptographic Algorithm", "Cryptographic Length", KmipAttributes.MaterialDeletionDateAttribute, // fixed text: KMIP attribute name
    };

    private readonly Dictionary<string, List<TtlvItem>> values = new(StringComparer.Ordinal);

    // Attributes changed by Add/Replace/Remove. Dates are written back only when touched: TTLV dates have whole-second
    // precision, so re-encoding an untouched date would change it.
    private readonly HashSet<string> touched = new(StringComparer.Ordinal);

    private KmipAttributeSet()
    {
    }

    /// <summary>Gets a value indicating whether an attribute may have several instances.</summary>
    /// <param name="name">The attribute name.</param>
    /// <returns><see langword="true"/> for multi-instance attributes.</returns>
    public static bool IsMultiInstance(string name)
    {
        ArgumentNullException.ThrowIfNull(name);
        return MultiInstance.Contains(name) || KmipAttributes.IsCustom(name);
    }

    /// <summary>Loads the modifiable attributes of an object.</summary>
    /// <param name="obj">The object.</param>
    /// <returns>The set.</returns>
    public static KmipAttributeSet Load(ManagedObject obj)
    {
        ArgumentNullException.ThrowIfNull(obj);
        KmipAttributeSet set = new();
        foreach (KmipAttributeEntry entry in KmipAttributes.FromObject(obj).Where(e => IsKept(e.Name)).OrderBy(e => e.Index))
        {
            set.Instances(entry.Name).Add(entry.Value);
        }

        return set;
    }

    /// <summary>
    /// Checks that a client may change an attribute of an object, and throws the error the negotiated version uses.
    /// </summary>
    /// <param name="name">The attribute name.</param>
    /// <param name="obj">The object.</param>
    /// <param name="version">The negotiated version.</param>
    public static void CheckModifiable(string name, ManagedObject obj, KmipVersion version)
    {
        ArgumentNullException.ThrowIfNull(name);
        ArgumentNullException.ThrowIfNull(obj);
        // The Activation Date can change while Pre-Active and the Deactivation Date while Pre-Active or Active; the
        // object's state then follows the dates. The OASIS vectors expect Permission Denied once the date is fixed.
        if (string.Equals(name, ActivationDate, StringComparison.Ordinal) && obj.State != ObjectState.PreActive)
        {
            throw new KmipException(KmipResultReason.PermissionDenied, new LocalizedMessage(c => KmipMessages.ActivationDateFixed.GetValue(c)));
        }

        if (string.Equals(name, DeactivationDate, StringComparison.Ordinal) && obj.State is not (ObjectState.PreActive or ObjectState.Active))
        {
            throw new KmipException(KmipResultReason.PermissionDenied, new LocalizedMessage(c => KmipMessages.DeactivationDateFixed.GetValue(c)));
        }

        if (IsModifiable(name))
        {
            return;
        }

        if (StateDependent.Contains(name))
        {
            // The OASIS vectors expect Permission Denied when the date can no longer change (the object left Pre-Active).
            throw obj.State == ObjectState.PreActive
                ? KmipException.NotSupported(new LocalizedMessage(c => KmipMessages.LifecycleDatesNotChangeable.GetValue(c)))
                : new KmipException(KmipResultReason.PermissionDenied, new LocalizedMessage(c => KmipMessages.AttributeFixedInCurrentState.GetValue(c)));
        }

        if (KmipAttributes.ReadOnly.Contains(name) || Derived.Contains(name))
        {
            throw version.IsV2
                ? new KmipException(KmipResultReason.AttributeReadOnly, new LocalizedMessage(c => KmipMessages.AttributeReadOnly.GetValue(c)))
                : new KmipException(KmipResultReason.PermissionDenied, new LocalizedMessage(c => KmipMessages.AttributeReadOnly.GetValue(c)));
        }

        throw KmipException.NotSupported(new LocalizedMessage(c => KmipMessages.AttributeChangeNotSupported.GetValue(c)));
    }

    /// <summary>
    /// Checks that a client may delete an attribute of an object. Besides the modifiable attributes, these are the
    /// attributes with a reserved name that objects stored before such names were refused may hold ("y-" names and
    /// the gateway's prefix in another case): they can be deleted, but not added or changed.
    /// </summary>
    /// <param name="name">The attribute name.</param>
    /// <param name="obj">The object.</param>
    /// <param name="version">The negotiated version.</param>
    public static void CheckDeletable(string name, ManagedObject obj, KmipVersion version)
    {
        ArgumentNullException.ThrowIfNull(name);
        if (!IsLegacyReserved(name))
        {
            CheckModifiable(name, obj, version);
        }
    }

    /// <summary>Gets the instances of an attribute.</summary>
    /// <param name="name">The attribute name.</param>
    /// <returns>The instances, in index order.</returns>
    public IReadOnlyList<TtlvItem> Get(string name) => values.TryGetValue(name, out List<TtlvItem>? list) ? list : [];

    /// <summary>Adds an instance.</summary>
    /// <param name="name">The attribute name.</param>
    /// <param name="value">The value.</param>
    /// <param name="version">The negotiated version.</param>
    /// <returns>The new instance's index.</returns>
    public int Add(string name, TtlvItem value, KmipVersion version)
    {
        ArgumentNullException.ThrowIfNull(value);
        ValidateValue(name, value);
        List<TtlvItem> list = Instances(name);
        if (list.Count > 0 && !IsMultiInstance(name))
        {
            throw version.IsV2
                ? new KmipException(KmipResultReason.AttributeSingleValued, new LocalizedMessage(c => KmipMessages.AttributeHasValueUseModifyOrSet.GetValue(c)))
                : new KmipException(KmipResultReason.IllegalOperation, new LocalizedMessage(c => KmipMessages.AttributeHasValueUseModify.GetValue(c)));
        }

        list.Add(value);
        touched.Add(name);
        return list.Count - 1;
    }

    /// <summary>Replaces an instance.</summary>
    /// <param name="name">The attribute name.</param>
    /// <param name="index">The index.</param>
    /// <param name="value">The new value.</param>
    /// <param name="version">The negotiated version.</param>
    /// <returns>The previous value.</returns>
    public TtlvItem Replace(string name, int index, TtlvItem value, KmipVersion version)
    {
        ArgumentNullException.ThrowIfNull(value);
        ValidateValue(name, value);
        List<TtlvItem> list = Instances(name);
        RequireIndex(list, index, version);
        TtlvItem old = list[index];
        list[index] = value;
        touched.Add(name);
        return old;
    }

    /// <summary>Removes an instance.</summary>
    /// <param name="name">The attribute name.</param>
    /// <param name="index">The index.</param>
    /// <param name="version">The negotiated version.</param>
    /// <returns>The removed value.</returns>
    public TtlvItem Remove(string name, int index, KmipVersion version)
    {
        List<TtlvItem> list = Instances(name);
        RequireIndex(list, index, version);
        TtlvItem old = list[index];
        list.RemoveAt(index);
        touched.Add(name);
        return old;
    }

    /// <summary>Finds the index of an instance by value (KMIP 2.0 Current Attribute).</summary>
    /// <param name="name">The attribute name.</param>
    /// <param name="value">The value to match (its tag is ignored).</param>
    /// <returns>The index.</returns>
    public int IndexOf(string name, TtlvItem value)
    {
        ArgumentNullException.ThrowIfNull(value);
        IReadOnlyList<TtlvItem> list = Get(name);
        for (int i = 0; i < list.Count; i++)
        {
            if (list[i].WithTag(KmipTag.AttributeValue).ContentEquals(value.WithTag(KmipTag.AttributeValue)))
            {
                return i;
            }
        }

        throw new KmipException(KmipResultReason.AttributeInstanceNotFound, new LocalizedMessage(c => KmipMessages.CurrentAttributeValueNotFound.GetValue(c)));
    }

    /// <summary>Writes the set back into an object, replacing every modifiable attribute.</summary>
    /// <param name="obj">The object.</param>
    /// <returns>The changed object.</returns>
    public ManagedObject Store(ManagedObject obj)
    {
        ArgumentNullException.ThrowIfNull(obj);
        Dictionary<string, string> attrs = new(StringComparer.Ordinal);
        foreach ((string key, string value) in obj.ProtocolAttributes)
        {
            bool modifiableAttr = key.StartsWith(KmipAttributes.AttrPrefix, StringComparison.Ordinal)
                && IsKept(key[KmipAttributes.AttrPrefix.Length..key.LastIndexOf('#')]);
            if (!modifiableAttr && !key.StartsWith(KmipAttributes.NameTypePrefix, StringComparison.Ordinal))
            {
                attrs[key] = value;
            }
        }

        List<string> names = [];
        foreach (TtlvItem name in Get(KmipAttributes.Name))
        {
            uint type = name.Find(KmipTag.NameType)?.EnumerationValue ?? (uint)KmipNameType.UninterpretedTextString;
            if (type != (uint)KmipNameType.UninterpretedTextString)
            {
                attrs[KmipAttributes.NameTypePrefix + names.Count.ToString(CultureInfo.InvariantCulture)] = type.ToString(CultureInfo.InvariantCulture);
            }

            names.Add(name.Find(KmipTag.NameValue)!.TextValue);
        }

        foreach ((string name, List<TtlvItem> list) in values)
        {
            if (name is KmipAttributes.Name or GroupName or ActivationDate or DeactivationDate)
            {
                continue;
            }

            for (int i = 0; i < list.Count; i++)
            {
                attrs[string.Create(CultureInfo.InvariantCulture, $"{KmipAttributes.AttrPrefix}{name}#{i}")] = Convert.ToBase64String(TtlvWriter.Encode(list[i]));
            }
        }

        KmipAttributes.CheckLimits(attrs);
        return obj with
        {
            Names = names,
            Groups = [.. Get(GroupName).Select(g => g.TextValue)],
            ActivationDate = touched.Contains(ActivationDate) ? DateOf(ActivationDate) : obj.ActivationDate,
            DeactivationDate = touched.Contains(DeactivationDate) ? DateOf(DeactivationDate) : obj.DeactivationDate,
            ProtocolAttributes = attrs,
        };
    }

    private static bool IsModifiable(string name) => Modifiable.Contains(name) || KmipAttributes.IsCustom(name);

    // Attributes held in the set: the modifiable ones, and reserved names stored before they were refused,
    // which can only be deleted.
    private static bool IsKept(string name) => IsModifiable(name) || IsLegacyReserved(name);

    private static bool IsLegacyReserved(string name)
        => KmipAttributes.IsReservedForServer(name) && !name.StartsWith(KmipAttributes.ReservedPrefix, StringComparison.Ordinal);

    private static void ValidateValue(string name, TtlvItem value)
    {
        switch (name)
        {
            case KmipAttributes.Name:
                if (value.Type != TtlvType.Structure || value.Find(KmipTag.NameValue) is not { Type: TtlvType.TextString }
                    || value.Find(KmipTag.NameType) is { Type: not TtlvType.Enumeration })
                {
                    throw KmipException.InvalidField(new LocalizedMessage(c => KmipMessages.NameNeedsValueAndType.GetValue(c)));
                }

                break;
            case ActivationDate or DeactivationDate:
                if (value.Type != TtlvType.DateTime || !value.TryGetDateTime(out _))
                {
                    throw KmipException.InvalidField(new LocalizedMessage(c => KmipMessages.DateAttributeInvalid.GetValue(c)));
                }

                break;
            case GroupName or "Contact Information" or "Description" or "Comment": // fixed text: KMIP attribute name
                if (value.Type != TtlvType.TextString)
                {
                    throw KmipException.InvalidField(new LocalizedMessage(c => KmipMessages.AttributeValueMustBeText.GetValue(c)));
                }

                break;
        }
    }

    private static void RequireIndex(List<TtlvItem> list, int index, KmipVersion version)
    {
        if (index >= 0 && index < list.Count)
        {
            return;
        }

        if (version.IsV2)
        {
            throw list.Count == 0
                ? new KmipException(KmipResultReason.AttributeNotFound, new LocalizedMessage(c => KmipMessages.ObjectHasNoSuchAttribute.GetValue(c)))
                : new KmipException(KmipResultReason.AttributeInstanceNotFound, new LocalizedMessage(c => KmipMessages.AttributeHasNoInstanceWithIndex.GetValue(c)));
        }

        throw list.Count == 0
            ? new KmipException(KmipResultReason.ItemNotFound, new LocalizedMessage(c => KmipMessages.ObjectHasNoSuchAttribute.GetValue(c)))
            : new KmipException(KmipResultReason.IndexOutOfBounds, new LocalizedMessage(c => KmipMessages.AttributeHasNoInstanceWithIndex.GetValue(c)));
    }

    private DateTimeOffset? DateOf(string name)
        => Get(name) is [{ } item, ..] && item.TryGetDateTime(out DateTimeOffset date) ? date : null;

    private List<TtlvItem> Instances(string name)
    {
        if (!values.TryGetValue(name, out List<TtlvItem>? list))
        {
            list = [];
            values[name] = list;
        }

        return list;
    }
}
