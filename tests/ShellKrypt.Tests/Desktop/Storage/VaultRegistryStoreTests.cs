using System.Text.Json;
using ShellKrypt.Desktop.Storage;
using Xunit;

namespace ShellKrypt.Tests.Desktop.Storage;

public sealed class VaultRegistryStoreTests
{
    [Fact]
    public void LoadReturnsEntryFromExistingFile()
    {
        DirectoryInfo directory = Directory.CreateTempSubdirectory("ShellKrypt.Tests-");

        try
        {
            Guid expectedId = Guid.Parse("00112233-4455-4677-8899-aabbccddeeff");

            string expectedPath = Path.Combine(directory.FullName, "personal.skvault");

            string filePath = Path.Combine(directory.FullName, "vaults.json");

            string json = JsonSerializer.Serialize(new[]
            {
                new
                {
                    vault_id = expectedId,
                    vault_path = expectedPath
                }
            });

            File.WriteAllText(filePath, json);

            var store = new VaultRegistryStore(directory.FullName);

            List<VaultRegistryEntry> entries = store.Load();

            VaultRegistryEntry entry = Assert.Single(entries);

            Assert.Equal(expectedId, entry.VaultId);
            Assert.Equal(expectedPath, entry.VaultPath);
        }

        finally
        {
            directory.Delete(recursive: true);
        }
    }

    [Fact]
    public void LoadRejectsDuplicateVaultIdentitiesWithoutChangingFile()
    {
        DirectoryInfo directory = Directory.CreateTempSubdirectory("ShellKrypt.Tests-");

        try
        {
            Guid vaultId = Guid.Parse("00112233-4455-4677-8899-aabbccddeeff");

            string filePath = Path.Combine(directory.FullName, "vaults.json");

            string json = JsonSerializer.Serialize(new[]
            {
            new
            {
                vault_id = vaultId,
                vault_path = Path.Combine(directory.FullName, "personal.skvault")
            },
            new
            {
                vault_id = vaultId,
                vault_path = Path.Combine(directory.FullName, "personal-copy.skvault")
            }
        });

            File.WriteAllText(filePath, json);

            var store = new VaultRegistryStore(directory.FullName);

            Assert.Throws<InvalidDataException>(() => store.Load());

            Assert.Equal(json, File.ReadAllText(filePath));
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    [Fact]
    public void LoadReturnsEntriesFromExistingFile()
    {
        DirectoryInfo directory = Directory.CreateTempSubdirectory("ShellKrypt.Tests-");

        try
        {
            Guid firstId = Guid.Parse("00112233-4455-4677-8899-aabbccddeeff");

            Guid secondId = Guid.Parse("11223344-5566-4788-99aa-bbccddeeff00");

            string firstPath = Path.Combine(directory.FullName, "personal.skvault");

            string secondPath = Path.Combine(directory.FullName, "work.skvault");

            string filePath = Path.Combine(directory.FullName, "vaults.json");

            string json = JsonSerializer.Serialize(new[]
            {
            new { vault_id = firstId, vault_path = firstPath },
            new { vault_id = secondId, vault_path = secondPath }
        });

            File.WriteAllText(filePath, json);

            var store = new VaultRegistryStore(directory.FullName);

            List<VaultRegistryEntry> entries = store.Load();

            Assert.Equal(2, entries.Count);

            Assert.Equal(firstId, entries[0].VaultId);
            Assert.Equal(firstPath, entries[0].VaultPath);

            Assert.Equal(secondId, entries[1].VaultId);
            Assert.Equal(secondPath, entries[1].VaultPath);
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }
}