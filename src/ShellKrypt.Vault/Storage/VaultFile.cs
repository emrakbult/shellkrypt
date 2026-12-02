using System.Security.Cryptography;
using ShellKrypt.Vault.Cryptography;
using ShellKrypt.Vault.Format;
using SQLitePCL;

namespace ShellKrypt.Vault.Storage;

public static class VaultFile
{
    private const uint SupportedSchemaVersion = 1;

    public static sqlite3 Open(string path, byte[] passwordBytes)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        ArgumentNullException.ThrowIfNull(passwordBytes);

        VaultPublicMetadata metadata = VaultHeaderFormat.ReadPublicMetadataFromFile(path);

        if (metadata.SchemaVersion != SupportedSchemaVersion)
        {
            throw new NotSupportedException(
                $"Vault schema version {metadata.SchemaVersion} is not supported.");
        }

        byte[] vaultKey = VaultKeyWrapper.UnwrapWithPassword(
            metadata.WrappedVaultKey, passwordBytes, metadata.KdfParameters);

        byte[] sqlCipherKey;
        try
        {
            sqlCipherKey = VaultKeyDerivation.DeriveSqlCipherKey(vaultKey);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(vaultKey);
        }

        sqlite3 database;
        try
        {
            database = SqlCipherRuntime.OpenDatabase(path, sqlCipherKey, vfsName: "shellkrypt");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(sqlCipherKey);
        }

        try
        {
            Guid databaseVaultId = VaultDatabaseMetadata.ReadVaultId(database);

            if (databaseVaultId != metadata.VaultId)
            {
                throw new InvalidDataException(
                    "The vault ID in the public header does not match the database.");
            }

            return database;
        }
        catch
        {
            database.Dispose();
            throw;
        }
    }
}