using System.Text.Json.Serialization;

namespace ShellKrypt.Desktop.Storage;

public sealed class DeviceIdentityEntry
{
    [JsonPropertyName("device_id")]
    public required Guid DeviceId { get; init; }
}
