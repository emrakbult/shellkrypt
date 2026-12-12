using System.Text.Json;
using ShellKrypt.Desktop.Storage;
using Xunit;

namespace ShellKrypt.Tests.Desktop.Storage;

public sealed class VaultRegistryStoreTests
{
    [Fact]
    public async Task RegisterKeepsConcurrentEntriesAndIgnoresAnIdenticalRetry()
    {
        DirectoryInfo directory = Directory.CreateTempSubdirectory("ShellKrypt.Tests-");

        try
        {
            var first = new VaultRegistryEntry
            {
                VaultId = Guid.NewGuid(),
                VaultPath = Path.Combine(directory.FullName, "personal.skvault")
            };
            var second = new VaultRegistryEntry
            {
                VaultId = Guid.NewGuid(),
                VaultPath = Path.Combine(directory.FullName, "work.skvault")
            };

            CancellationToken cancellationToken = TestContext.Current.CancellationToken;
            await Task.WhenAll(
                Task.Run(() => new VaultRegistryStore(directory.FullName).Register(first), cancellationToken),
                Task.Run(() => new VaultRegistryStore(directory.FullName).Register(second), cancellationToken));

            var store = new VaultRegistryStore(directory.FullName);
            store.Register(first);
            List<VaultRegistryEntry> entries = store.Load();

            Assert.Equal(2, entries.Count);
            Assert.Contains(entries, entry => entry.VaultId == first.VaultId && entry.VaultPath == first.VaultPath);
            Assert.Contains(entries, entry => entry.VaultId == second.VaultId && entry.VaultPath == second.VaultPath);
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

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

    [Theory]
    [InlineData("")]
    [InlineData("{")]
    [InlineData("{}")]
    [InlineData("[{}]")]
    [InlineData("""[{"vault_id":"abc","vault_path":"unused"}]""")]
    public void LoadRejectsInvalidJsonWithoutChangingFile(string json)
    {
        DirectoryInfo directory = Directory.CreateTempSubdirectory("ShellKrypt.Tests-");

        try
        {
            string filePath = Path.Combine(directory.FullName, "vaults.json");

            File.WriteAllText(filePath, json);

            var store = new VaultRegistryStore(directory.FullName);

            Assert.Throws<JsonException>(() => store.Load());

            Assert.Equal(json, File.ReadAllText(filePath));
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    [Theory]
    [InlineData("00000000-0000-0000-0000-000000000000")]
    [InlineData("00112233-4455-7677-8899-aabbccddeeff")]
    [InlineData("00112233-4455-4677-0899-aabbccddeeff")]
    public void LoadRejectsInvalidVaultIdentityWithoutChangingFile(string vaultId)
    {
        DirectoryInfo directory = Directory.CreateTempSubdirectory("ShellKrypt.Tests-");

        try
        {
            string filePath = Path.Combine(directory.FullName, "vaults.json");
            string vaultPath = Path.Combine(directory.FullName, "personal.skvault");

            string json = JsonSerializer.Serialize(new[]
            {
            new { vault_id = vaultId, vault_path = vaultPath }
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

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void LoadOrEmptyReturnsEmptyListWhenRegistryIsMissing(bool directoryExists)
    {
        DirectoryInfo directory = Directory.CreateTempSubdirectory("ShellKrypt.Tests-");

        try
        {
            string dataDirectory = Path.Combine(directory.FullName, "app-data");

            if (directoryExists)
            {
                Directory.CreateDirectory(dataDirectory);
            }

            var store = new VaultRegistryStore(dataDirectory);

            List<VaultRegistryEntry> entries = store.LoadOrEmpty();

            Assert.Empty(entries);
            Assert.False(File.Exists(Path.Combine(dataDirectory, "vaults.json")));
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    [Fact]
    public void SaveCreatesRegistryAndPersistsEntry()
    {
        DirectoryInfo directory = Directory.CreateTempSubdirectory("ShellKrypt.Tests-");

        try
        {
            string dataDirectory = Path.Combine(directory.FullName, "app-data");

            var expected = new VaultRegistryEntry
            {
                VaultId = Guid.Parse("00112233-4455-4677-8899-aabbccddeeff"),
                VaultPath = Path.Combine(directory.FullName, "personal.skvault")
            };

            var store = new VaultRegistryStore(dataDirectory);
            store.Save([expected]);

            var anotherStore = new VaultRegistryStore(dataDirectory);
            VaultRegistryEntry loaded = Assert.Single(anotherStore.Load());

            Assert.Equal(expected.VaultId, loaded.VaultId);
            Assert.Equal(expected.VaultPath, loaded.VaultPath);
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    [Fact]
    public void SaveReplacesExistingRegistryContents()
    {
        DirectoryInfo directory = Directory.CreateTempSubdirectory("ShellKrypt.Tests-");

        try
        {
            Guid vaultId = Guid.NewGuid();

            var original = new VaultRegistryEntry
            {
                VaultId = vaultId,
                VaultPath = Path.Combine(directory.FullName, "personal.skvault")
            };

            var updated = new VaultRegistryEntry
            {
                VaultId = vaultId,
                VaultPath = Path.Combine(directory.FullName, "moved", "personal.skvault")
            };

            var store = new VaultRegistryStore(directory.FullName);

            store.Save([original]);
            store.Save([updated]);

            VaultRegistryEntry loaded = Assert.Single(store.Load());

            Assert.Equal(vaultId, loaded.VaultId);
            Assert.Equal(updated.VaultPath, loaded.VaultPath);
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }
}
