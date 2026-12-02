using ShellKrypt.Vault.Storage;
using SQLitePCL;
using Xunit;

namespace ShellKrypt.Tests.Vault.Storage;

public sealed class VaultDatabaseMetadataTests
{
    [Fact]
    public void ReadVaultIdReturnsInitializedIdAfterReopening()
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
                VaultDatabaseMetadata.Initialize(database, expectedId);
            }

            using sqlite3 reopened = SqlCipherRuntime.OpenDatabase(path, key);
            Guid actualId = VaultDatabaseMetadata.ReadVaultId(reopened);

            Assert.Equal(expectedId, actualId);
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    [Fact]
    public void ReadVaultIdRejectsMultipleVaultIds()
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

        Guid vaultId = Guid.Parse("00112233-4455-4677-8899-aabbccddeeff");
        VaultDatabaseMetadata.Initialize(database, vaultId);

        int result = raw.sqlite3_exec(database, """
        INSERT INTO vault_metadata (vault_id)
        VALUES (X'00112233445546778899AABBCCDDEE00');
        """);

        Assert.Equal(raw.SQLITE_OK, result);

        Assert.Throws<InvalidDataException>(() =>
        {
            _ = VaultDatabaseMetadata.ReadVaultId(database);
        });
    }
}