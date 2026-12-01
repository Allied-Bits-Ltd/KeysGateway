using KeysGateway.Core.Objects;

namespace KeysGateway.Kmip.Server;

/// <summary>
/// The operation handlers of the gateway's KMIP server.
/// </summary>
public static class KmipHandlers
{
    /// <summary>Creates every supported operation handler.</summary>
    /// <param name="service">The managed-object service.</param>
    /// <returns>The handlers.</returns>
    public static IReadOnlyList<IKmipOperationHandler> Create(ManagedObjectService service)
    {
        ArgumentNullException.ThrowIfNull(service);
        return
        [
            new CreateHandler(service),
            new RegisterHandler(service),
            new LocateHandler(service),
            new GetHandler(service),
            new GetAttributesHandler(service),
            new GetAttributeListHandler(service),
            new AddAttributeHandler(service),
            new ModifyAttributeHandler(service),
            new DeleteAttributeHandler(service),
            new SetAttributeHandler(service),
            new ActivateHandler(service),
            new RevokeHandler(service),
            new DestroyHandler(service),
            new QueryHandler(),
            new DiscoverVersionsHandler(),
        ];
    }
}
