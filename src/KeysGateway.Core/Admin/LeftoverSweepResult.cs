namespace KeysGateway.Core.Admin;

/// <summary>The result of <see cref="LeftoverSweep.SweepAsync"/>.</summary>
/// <param name="Deleted">The number of records whose deletion was requested.</param>
/// <param name="Completed">
/// <see langword="true"/> if the sweep ran to the end; <see langword="false"/> if it was skipped because the consistency
/// check found errors, which may be temporary (an eventually consistent listing, a destroy during the check).
/// </param>
public readonly record struct LeftoverSweepResult(int Deleted, bool Completed);
