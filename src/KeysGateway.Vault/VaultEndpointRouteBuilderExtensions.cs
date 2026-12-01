using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

using KeysGateway.Core;
using KeysGateway.Core.Kv;
using KeysGateway.Core.Security;
using KeysGateway.Storage;

using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace KeysGateway.Vault;

/// <summary>
/// Registers the Vault-compatible API.
/// </summary>
public static class VaultEndpointRouteBuilderExtensions
{
    /// <summary>
    /// Maps the Vault-compatible API under <c>/v1/</c>. Requires <see cref="VaultApiOptions"/>, <see cref="KvService"/>
    /// and <see cref="VaultTokenAuthenticator"/> in the service container.
    /// </summary>
    /// <param name="endpoints">The endpoint route builder.</param>
    /// <returns>The endpoint convention builder.</returns>
    public static IEndpointConventionBuilder MapVaultApi(this IEndpointRouteBuilder endpoints)
    {
        ArgumentNullException.ThrowIfNull(endpoints);
        return endpoints.Map("/v1/{**rest}", (HttpContext context) => context.RequestServices.GetRequiredService<VaultRequestHandler>().HandleAsync(context));
    }
}
