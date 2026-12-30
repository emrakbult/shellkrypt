using System.Security.Cryptography;
using ShellKrypt.Vault.Cryptography;
using ShellKrypt.Vault.Format;
using SQLitePCL;

namespace ShellKrypt.Vault.Storage;

public static class VaultFile
{
    private const uint SupportedSchemaVersion = 1;

    public static Guid Create(
        string path,
        string name,
        byte[] passwordBytes,
        uint memoryCostKiB = 64 * 1024,
        uint iterations = 3,
        uint parallelism = 4,
        string description = "")
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        ArgumentNullException.ThrowIfNull(name);
        ArgumentNullException.ThrowIfNull(passwordBytes);
        ArgumentNullException.ThrowIfNull(description);

        string fullPath = Path.GetFullPath(path);
        ArgumentException.ThrowIfNullOrWhiteSpace(Path.GetFileName(fullPath), nameof(path));

        var parameters = new Argon2idParameters
        {
            Salt = RandomNumberGenerator.GetBytes(16),
            MemoryCostKiB = memoryCostKiB,
            Iterations = iterations,
            Parallelism = parallelism
        };

        Guid vaultId = Guid.NewGuid();
        byte[] vaultKey = RandomNumberGenerator.GetBytes(32);
        byte[] header;
        byte[] sqlCipherKey;

        try
        {
            var metadata = new VaultPublicMetadata
            {
                VaultId = vaultId,
                SchemaVersion = SupportedSchemaVersion,
                Name = name,
                Description = description,
                KdfParameters = parameters,
                KeyWrapAlgorithm = "AES-256-KWP",
                WrappedVaultKey = VaultKeyWrapper.WrapWithPassword(
                    vaultKey, passwordBytes, parameters)
            };

            header = VaultHeaderFormat.CreateHeader(metadata);
            sqlCipherKey = VaultKeyDerivation.DeriveSqlCipherKey(vaultKey);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(vaultKey);
        }

        try
        {
            WriteNewVaultFile(fullPath, header, sqlCipherKey, vaultId);
            return vaultId;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(sqlCipherKey);
        }
    }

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

    public static void Delete(string path)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        File.Delete(path);
    }

    private static void WriteNewVaultFile(
    string path, byte[] header, ReadOnlySpan<byte> sqlCipherKey, Guid vaultId)
    {
        string temporaryPath = Path.Combine(
            Path.GetDirectoryName(path)!,
            $".shellkrypt-{Guid.NewGuid():N}.tmp");

        var stream = new FileStream(
            temporaryPath, FileMode.CreateNew, FileAccess.Write, FileShare.None);

        try
        {
            using (stream)
            {
                stream.Write(header);
                stream.Flush(flushToDisk: true);
            }

            using (sqlite3 database = SqlCipherRuntime.OpenDatabase(
                temporaryPath, sqlCipherKey, vfsName: "shellkrypt"))
            {
                int result = raw.sqlite3_exec(database, "PRAGMA journal_mode = DELETE;");
                if (result != raw.SQLITE_OK)
                {
                    throw new InvalidOperationException(
                        $"Could not set the vault journal mode. SQLite result: {result}.");
                }

                VaultDatabaseMetadata.Initialize(database, vaultId);
            }

            File.Move(temporaryPath, path, overwrite: false);
        }
        finally
        {
            File.Delete(temporaryPath);
            File.Delete(temporaryPath + "-journal");
        }
    }
}
