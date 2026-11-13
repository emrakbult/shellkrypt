using System.Text.Json.Serialization;

namespace ShellKrypt.Desktop.Storage;

public sealed class DeviceIdentity
{
    [JsonPropertyName("device_id")]
    public required Guid DeviceId { get; init; }
}