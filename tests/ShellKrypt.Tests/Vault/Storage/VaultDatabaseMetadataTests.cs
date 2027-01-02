using ShellKrypt.Vault.Storage;
using SQLitePCL;
using Xunit;

namespace ShellKrypt.Tests.Vault.Storage;

public sealed class VaultDatabaseMetadataTests
{
    [Fact]
    public void ReadReturnsInitializedIdAndSchemaVersionAfterReopening()
    {
        try
        {
            _ = SqlCipherRuntime.GetVersion();
        }
        catch (DllNotFoundException)
        {
            Assert.Skip("The native SQLCipher library is required for this test.");
        }

        DirectoryInfo directory =
            Directory.CreateTempSubdirectory("ShellKrypt.Tests-");

        try
        {
            string path = Path.Combine(directory.FullName, "test.db");
            byte[] key = "0123456789abcdef0123456789abcdef"u8.ToArray();
            Guid expectedId = Guid.Parse("00112233-4455-4677-8899-aabbccddeeff");

            using (sqlite3 database = SqlCipherRuntime.OpenDatabase(
                path, key, createIfMissing: true))
            {
                VaultDatabaseSchema.Initialize(database, expectedId);
            }

            using sqlite3 reopened = SqlCipherRuntime.OpenDatabase(path, key);
            Assert.Equal((expectedId, 2u), VaultDatabaseMetadata.Read(reopened));
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    [Fact]
    public void ReadRejectsMultipleMetadataRows()
    {
        try
        {
            _ = SqlCipherRuntime.GetVersion();
        }
        catch (DllNotFoundException)
        {
            Assert.Skip("The native SQLCipher library is required for this test.");
        }

        byte[] key = "0123456789abcdef0123456789abcdef"u8.ToArray();
        using sqlite3 database = SqlCipherRuntime.OpenDatabase(
            ":memory:", key, createIfMissing: true);

        int result = raw.sqlite3_exec(database, """
            CREATE TABLE vault_metadata (singleton, vault_id, schema_version);
            INSERT INTO vault_metadata VALUES
                (1, X'00112233445546778899AABBCCDDEEFF', 2),
                (1, X'00112233445546778899AABBCCDDEE00', 2);
            """);
        Assert.Equal(raw.SQLITE_OK, result);

        Assert.Throws<InvalidDataException>(() => VaultDatabaseMetadata.Read(database));
    }
}
