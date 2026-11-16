using System.Text.Json.Serialization;

namespace ShellKrypt.Desktop.Storage;

public sealed class VaultRegistryEntry
{
    [JsonPropertyName("vault_id")]
    public required Guid VaultId { get; init; }

    [JsonPropertyName("vault_path")]
    public required string VaultPath { get; init; }
}