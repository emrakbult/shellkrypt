using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using ShellKrypt.Vault.Identity;

namespace ShellKrypt.Desktop.Storage;

public sealed class VaultRegistryStore
{
    private readonly string _filePath;
    private readonly string _directoryPath;

    public VaultRegistryStore(string directoryPath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(directoryPath);

        _directoryPath = directoryPath;
        _filePath = Path.Combine(directoryPath, "vaults.json");
    }

    private static void ValidateEntries(IEnumerable<VaultRegistryEntry> entries)
    {
        var vaultIds = new HashSet<Guid>();

        foreach (VaultRegistryEntry entry in entries)
        {
            if (entry is null)
            {
                throw new InvalidDataException(
                    "A vault registry entry must not be null.");
            }

            byte[] bytes = UuidCodec.ToBytes(entry.VaultId);

            if (!UuidCodec.IsVersion4(bytes))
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
    }

    public List<VaultRegistryEntry> Load()
    {
        using FileStream stream = File.OpenRead(_filePath);

        List<VaultRegistryEntry> entries =
            JsonSerializer.Deserialize<List<VaultRegistryEntry>>(stream)
            ?? throw new InvalidDataException(
                "The vault registry file must contain an array.");

        ValidateEntries(entries);

        return entries;
    }

    public List<VaultRegistryEntry> LoadOrEmpty()
    {
        try
        {
            return Load();
        }
        catch (Exception exception) when (
            exception is FileNotFoundException or DirectoryNotFoundException)
        {
            return [];
        }
    }

    public void Save(IReadOnlyList<VaultRegistryEntry> entries)
    {
        ArgumentNullException.ThrowIfNull(entries);

        VaultRegistryEntry[] snapshot = entries.ToArray();
        WriteLocked(() => WriteEntries(snapshot));
    }

    public void Register(VaultRegistryEntry entry)
    {
        ArgumentNullException.ThrowIfNull(entry);

        WriteLocked(() =>
        {
            List<VaultRegistryEntry> entries = LoadOrEmpty();
            if (entries.Any(existing =>
                existing.VaultId == entry.VaultId && existing.VaultPath == entry.VaultPath))
            {
                return;
            }

            entries.Add(entry);
            WriteEntries(entries);
        });
    }

    private void WriteLocked(Action write)
    {
        string fullPath = Path.GetFullPath(_filePath);
        if (OperatingSystem.IsWindows())
        {
            fullPath = fullPath.ToUpperInvariant();
        }

        string lockId = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(fullPath)));
        using var mutex = new Mutex(false, $"ShellKrypt.VaultRegistry.{lockId}",
            new NamedWaitHandleOptions { CurrentSessionOnly = false });

        try
        {
            mutex.WaitOne();
        }
        catch (AbandonedMutexException)
        {
            // An abandoned mutex transfers ownership to the waiting thread.
        }

        try
        {
            write();
        }
        finally
        {
            mutex.ReleaseMutex();
        }
    }

    private void WriteEntries(IReadOnlyList<VaultRegistryEntry> entries)
    {
        ValidateEntries(entries);
        Directory.CreateDirectory(_directoryPath);

        string temporaryPath = Path.Combine(
            _directoryPath,
            $"vaults.{Guid.NewGuid():N}.tmp");

        var stream = new FileStream(
            temporaryPath,
            FileMode.CreateNew,
            FileAccess.Write,
            FileShare.None);

        try
        {
            using (stream)
            {
                JsonSerializer.Serialize(stream, entries);
                stream.Flush(flushToDisk: true);
            }

            File.Move(temporaryPath, _filePath, overwrite: true);
        }
        finally
        {
            File.Delete(temporaryPath);
        }
    }
}
