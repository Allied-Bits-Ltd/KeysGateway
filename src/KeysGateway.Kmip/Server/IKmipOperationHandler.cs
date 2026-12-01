using System.Globalization;

using KeysGateway.Core.Objects;
using KeysGateway.Kmip.Protocol;
using KeysGateway.Kmip.Ttlv;

namespace KeysGateway.Kmip.Server;

/// <summary>
/// Handles one KMIP operation.
/// </summary>
public interface IKmipOperationHandler
{
    /// <summary>Gets the operation this handler implements.</summary>
    KmipOperation Operation { get; }

    /// <summary>Handles a batch item.</summary>
    /// <param name="context">The operation context (principal, version, ID placeholder).</param>
    /// <param name="payload">The request payload, or <see langword="null"/> if absent.</param>
    /// <param name="cancellationToken">A cancellation token.</param>
    /// <returns>The response payload, or <see langword="null"/> for none.</returns>
    /// <exception cref="KmipException">The operation failed with a KMIP result reason.</exception>
    Task<TtlvItem?> HandleAsync(KmipOperationContext context, TtlvItem? payload, CancellationToken cancellationToken);
}
