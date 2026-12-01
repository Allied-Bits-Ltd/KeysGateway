namespace KeysGateway.Storage;

/// <summary>
/// A listed material record.
/// </summary>
/// <param name="Id">The record identifier.</param>
/// <param name="CreatedOn">When the record was created, if known.</param>
/// <param name="IsDestroyed">Whether the record carries the destroyed tag.</param>
/// <param name="IsPendingDeletion">Whether the record is scheduled for deletion.</param>
public sealed record MaterialRecordInfo(MaterialRecordId Id, DateTimeOffset? CreatedOn, bool IsDestroyed, bool IsPendingDeletion);
