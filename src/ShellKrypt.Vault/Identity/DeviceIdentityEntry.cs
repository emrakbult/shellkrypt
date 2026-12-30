using System.Text.Json.Serialization;

namespace ShellKrypt.Vault.Identity;

public sealed class DeviceIdentityEntry
{
    [JsonPropertyName("device_id")]
    public required Guid DeviceId { get; init; }
}

[JsonSerializable(typeof(DeviceIdentityEntry))]
internal sealed partial class DeviceIdentityJsonContext : JsonSerializerContext
{
}
