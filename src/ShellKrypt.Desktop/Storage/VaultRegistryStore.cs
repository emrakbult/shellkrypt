using System.Text.Json;
using ShellKrypt.Vault.Identity;

namespace ShellKrypt.Desktop.Storage;

public sealed class VaultRegistryStore
{
    private readonly string _filePath;

    public VaultRegistryStore(string directoryPath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(directoryPath);

        _filePath = Path.Combine(directoryPath, "vaults.json");
    }

    public List<VaultRegistryEntry> Load()
    {
        using FileStream stream = File.OpenRead(_filePath);

        List<VaultRegistryEntry> entries =
            JsonSerializer.Deserialize<List<VaultRegistryEntry>>(stream)
            ?? throw new InvalidDataException(
                "The vault registry file must contain an array.");

        var vaultIds = new HashSet<Guid>();

        foreach (VaultRegistryEntry entry in entries)
        {
            if (entry is null)
            {
                throw new InvalidDataException(
                    "A vault registry entry must not be null.");
            }

            byte[] bytes = UuidCodec.ToBytes(entry.VaultId);

            if ((bytes[6] & 0xF0) != 0x40 ||
                (bytes[8] & 0xC0) != 0x80)
            {
                throw new InvalidDataException(
                    "The vault identity must be a valid UUIDv4.");
            }

            if (string.IsNullOrWhiteSpace(entry.VaultPath) ||
                !Path.IsPathFullyQualified(entry.VaultPath))
            {
                throw new InvalidDataException(
                    "The vault path must be a fully qualified file path.");
            }

            if (!vaultIds.Add(entry.VaultId))
            {
                throw new InvalidDataException(
                    "The vault registry must not contain duplicate vault identities.");
            }
        }

        return entries;
    }
}