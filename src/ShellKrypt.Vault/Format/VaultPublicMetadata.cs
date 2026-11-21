namespace ShellKrypt.Vault.Format;

public sealed class VaultPublicMetadata
{
    public required Guid VaultId { get; init; }
    public required uint SchemaVersion { get; init; }
    public required string Name { get; init; }
    public string Description { get; init; } = string.Empty;
    public required Argon2idParameters KdfParameters { get; init; }
    public required string KeyWrapAlgorithm { get; init; }
    public required byte[] WrappedVaultKey { get; init; }
}