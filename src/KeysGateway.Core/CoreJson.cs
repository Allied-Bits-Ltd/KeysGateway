using System.Text.Json;
using System.Text.Json.Serialization;

namespace KeysGateway.Core;

/// <summary>
/// The JSON settings for persisted core documents. Changing them changes the stored format.
/// </summary>
internal static class CoreJson
{
    public static JsonSerializerOptions Options { get; } = new(JsonSerializerDefaults.General)
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        Converters = { new JsonStringEnumConverter() },
        WriteIndented = false,
        MaxDepth = 16,
    };
}
