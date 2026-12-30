using System.Text.Json;
using ShellKrypt.Vault.Identity;
using Xunit;

namespace ShellKrypt.Tests.Vault.Identity;

public sealed class DeviceIdentityStoreTests
{
    [Fact]
    public void LoadReturnsIdentityFromExistingFile()
    {
        DirectoryInfo directory = Directory.CreateTempSubdirectory("ShellKrypt.Tests-");

        try
        {
            Guid expectedId = Guid.Parse("00112233-4455-4677-8899-aabbccddeeff");

            string filePath = Path.Combine(directory.FullName, "device.json");

            File.WriteAllText(filePath, """
                {
                  "device_id": "00112233-4455-4677-8899-aabbccddeeff"
                }
                """);

            var store = new DeviceIdentityStore(directory.FullName);

            DeviceIdentityEntry identity = store.Load();

            Assert.Equal(expectedId, identity.DeviceId);
        }

        finally
        {
            directory.Delete(recursive: true);
        }
    }

    [Fact]
    public void LoadThrowsWhenFileDoesNotExist()
    {
        DirectoryInfo directory = Directory.CreateTempSubdirectory("ShellKrypt.Tests-");

        try
        {
            var store = new DeviceIdentityStore(directory.FullName);

            Assert.Throws<FileNotFoundException>(() => store.Load());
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
    [InlineData("[]")]
    [InlineData("""{"device_id":"abc"}""")]
    public void LoadRejectsInvalidJsonWithoutChangingFile(string json)
    {
        DirectoryInfo directory = Directory.CreateTempSubdirectory("ShellKrypt.Tests-");

        try
        {
            string filePath = Path.Combine(directory.FullName, "device.json");
            File.WriteAllText(filePath, json);

            var store = new DeviceIdentityStore(directory.FullName);

            Assert.Throws<JsonException>(() => store.Load());
            Assert.Equal(json, File.ReadAllText(filePath));
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    [Theory]
    [InlineData("null")]
    [InlineData("""{"device_id":"00000000-0000-0000-0000-000000000000"}""")]
    [InlineData("""{"device_id":"00112233-4455-7677-8899-aabbccddeeff"}""")]
    [InlineData("""{"device_id":"00112233-4455-4677-0899-aabbccddeeff"}""")]
    public void LoadRejectsInvalidIdentityWithoutChangingFile(string json)
    {
        DirectoryInfo directory = Directory.CreateTempSubdirectory("ShellKrypt.Tests-");

        try
        {
            string filePath = Path.Combine(directory.FullName, "device.json");
            File.WriteAllText(filePath, json);

            var store = new DeviceIdentityStore(directory.FullName);

            Assert.Throws<InvalidDataException>(() => store.Load());
            Assert.Equal(json, File.ReadAllText(filePath));
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    [Fact]
    public void CreatePersistsIdentityAndCreatesMissingDirectory()
    {
        DirectoryInfo directory = Directory.CreateTempSubdirectory("ShellKrypt.Tests-");

        try
        {
            string dataDirectory = Path.Combine(directory.FullName, "app-data");

            var store = new DeviceIdentityStore(dataDirectory);

            DeviceIdentityEntry created = store.Create();

            var anotherStore = new DeviceIdentityStore(dataDirectory);
            DeviceIdentityEntry loaded = anotherStore.Load();

            Assert.NotEqual(Guid.Empty, created.DeviceId);
            Assert.Equal(created.DeviceId, loaded.DeviceId);
            Assert.Empty(Directory.GetFiles(dataDirectory, "device.*.tmp"));
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    [Theory]
    [InlineData("")]
    [InlineData("{")]
    [InlineData("""{"device_id":"00112233-4455-4677-8899-aabbccddeeff"}""")]
    public void CreateDoesNotOverwriteExistingFile(string originalContents)
    {
        DirectoryInfo directory = Directory.CreateTempSubdirectory("ShellKrypt.Tests-");

        try
        {
            string filePath = Path.Combine(directory.FullName, "device.json");
            File.WriteAllText(filePath, originalContents);

            var store = new DeviceIdentityStore(directory.FullName);

            Assert.Throws<IOException>(() => store.Create());
            Assert.Equal(originalContents, File.ReadAllText(filePath));
            Assert.Empty(Directory.GetFiles(directory.FullName, "device.*.tmp"));
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    [Fact]
    public void LoadOrCreatePersistsAndReusesIdentity()
    {
        DirectoryInfo directory = Directory.CreateTempSubdirectory("ShellKrypt.Tests-");

        try
        {
            string dataDirectory = Path.Combine(directory.FullName, "app-data");

            var firstStore = new DeviceIdentityStore(dataDirectory);
            DeviceIdentityEntry first = firstStore.LoadOrCreate();

            string filePath = Path.Combine(dataDirectory, "device.json");
            string originalContents = File.ReadAllText(filePath);

            var secondStore = new DeviceIdentityStore(dataDirectory);
            DeviceIdentityEntry second = secondStore.LoadOrCreate();

            Assert.NotEqual(Guid.Empty, first.DeviceId);
            Assert.Equal(first.DeviceId, second.DeviceId);
            Assert.Equal(originalContents, File.ReadAllText(filePath));
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    [Theory]
    [InlineData("")]
    [InlineData("{")]
    public void LoadOrCreateRejectsInvalidJsonWithoutReplacingFile(string json)
    {
        DirectoryInfo directory = Directory.CreateTempSubdirectory("ShellKrypt.Tests-");

        try
        {
            string filePath = Path.Combine(directory.FullName, "device.json");
            File.WriteAllText(filePath, json);

            var store = new DeviceIdentityStore(directory.FullName);

            Assert.Throws<JsonException>(() => store.LoadOrCreate());
            Assert.Equal(json, File.ReadAllText(filePath));
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    [Fact]
    public void ConcurrentFirstLoadsReturnTheSamePersistedIdentity()
    {
        DirectoryInfo directory = Directory.CreateTempSubdirectory("ShellKrypt.Tests-");

        try
        {
            Guid[] ids = new Guid[8];
            Parallel.For(0, ids.Length, index =>
            {
                ids[index] = new DeviceIdentityStore(directory.FullName).LoadOrCreate().DeviceId;
            });

            Guid savedId = new DeviceIdentityStore(directory.FullName).Load().DeviceId;
            Assert.All(ids, id => Assert.Equal(savedId, id));
            Assert.Equal(Path.Combine(directory.FullName, "device.json"),
                Assert.Single(Directory.EnumerateFileSystemEntries(directory.FullName)));
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    [Theory]
    [InlineData("null")]
    [InlineData("""{"device_id":"00000000-0000-0000-0000-000000000000"}""")]
    public void LoadOrCreateRejectsInvalidIdentityWithoutReplacingFile(string json)
    {
        DirectoryInfo directory = Directory.CreateTempSubdirectory("ShellKrypt.Tests-");

        try
        {
            string filePath = Path.Combine(directory.FullName, "device.json");
            File.WriteAllText(filePath, json);

            var store = new DeviceIdentityStore(directory.FullName);

            Assert.Throws<InvalidDataException>(() => store.LoadOrCreate());
            Assert.Equal(json, File.ReadAllText(filePath));
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }
}
