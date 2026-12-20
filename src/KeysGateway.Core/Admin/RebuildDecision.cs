namespace KeysGateway.Core.Admin;

/// <summary>
/// A choice the rebuild made between several material records that compete for one item. The choice rests on fields
/// inside the records (their creation time, KV or Transit version, or Transit generation). Whoever can encrypt under the
/// KEK and write the material store can forge records with any of these fields. Whoever can only write the material store
/// can still put back a genuine record that was purged, or remove a destroyed tag, and so bring back a record that was
/// never committed or was destroyed; no KEK right is needed for that. Review each choice.
/// </summary>
/// <param name="Subject">The object identifier, object name, KV path or Transit key (<c>mount/name</c>), with <c>#v</c> and
/// the version for one KV or Transit key version.</param>
/// <param name="Rule">
/// What decided, as a code: <c>newest-record</c> (several records of one object with the same material, or of one KV or
/// Transit key version), <c>newest-object</c> (several objects claim one name), <c>highest-version</c> (the current version of a KV secret or the latest version of a Transit key), or
/// <c>newest-generation</c> (the generation of a Transit key name that was deleted and created again).
/// </param>
/// <param name="Candidates">The material record identifiers that competed.</param>
/// <param name="Chosen">The material record identifier that was taken.</param>
public sealed record RebuildDecision(string Subject, string Rule, IReadOnlyList<string> Candidates, string Chosen);
