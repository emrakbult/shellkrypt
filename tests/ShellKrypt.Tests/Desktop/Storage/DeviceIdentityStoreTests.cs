using ShellKrypt.Desktop.Storage;
using Xunit;
using System.Text.Json;

namespace ShellKrypt.Tests.Desktop.Storage;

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

            DeviceIdentity identity = store.Load();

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
        DirectoryInfo directory =
            Directory.CreateTempSubdirectory("ShellKrypt.Tests-");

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
        DirectoryInfo directory =
            Directory.CreateTempSubdirectory("ShellKrypt.Tests-");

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
        DirectoryInfo directory =
            Directory.CreateTempSubdirectory("ShellKrypt.Tests-");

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
        DirectoryInfo directory =
            Directory.CreateTempSubdirectory("ShellKrypt.Tests-");

        try
        {
            string dataDirectory =
                Path.Combine(directory.FullName, "app-data");

            var store = new DeviceIdentityStore(dataDirectory);

            DeviceIdentity created = store.Create();

            var anotherStore = new DeviceIdentityStore(dataDirectory);
            DeviceIdentity loaded = anotherStore.Load();

            Assert.NotEqual(Guid.Empty, created.DeviceId);
            Assert.Equal(created.DeviceId, loaded.DeviceId);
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
        DirectoryInfo directory =
            Directory.CreateTempSubdirectory("ShellKrypt.Tests-");

        try
        {
            string filePath = Path.Combine(directory.FullName, "device.json");
            File.WriteAllText(filePath, originalContents);

            var store = new DeviceIdentityStore(directory.FullName);

            Assert.Throws<IOException>(() => store.Create());

            Assert.Equal(originalContents, File.ReadAllText(filePath));
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }
}
