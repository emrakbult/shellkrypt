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

        VaultPublicMetadata metadata = DecodeSupportedMetadata(VaultHeaderFormat.ReadMetadataFromFile(path));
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
            if (VaultDatabaseMetadata.ReadVaultId(database) != metadata.VaultId)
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

    /// <summary>Changes the master password of a closed vault.</summary>
    /// <remarks>The caller must keep the vault closed to other operations until the file is replaced.</remarks>
    public static void ChangePassword(string path, byte[] currentPassword, byte[] newPassword)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        ArgumentNullException.ThrowIfNull(currentPassword);
        ArgumentNullException.ThrowIfNull(newPassword);
        ArgumentOutOfRangeException.ThrowIfZero(newPassword.Length, nameof(newPassword));

        string fullPath = Path.GetFullPath(path);
        EnsureNoDatabaseSidecars(fullPath);
        string temporaryPath = GetTemporaryVaultPath(fullPath);
        bool temporaryFileCreated = false;

        try
        {
            using (FileStream source = File.Open(fullPath, FileMode.Open, FileAccess.Read, FileShare.None))
            {
                byte[] oldHeader = new byte[VaultHeaderFormat.HeaderSize];
                source.ReadExactly(oldHeader);
                VaultPublicMetadata metadata = DecodeSupportedMetadata(
                    VaultHeaderFormat.ReadMetadata(oldHeader).ToArray());
                byte[] vaultKey = VaultKeyWrapper.UnwrapWithPassword(
                    metadata.WrappedVaultKey, currentPassword, metadata.KdfParameters);

                byte[] newHeader;
                try
                {
                    newHeader = CreateRewrappedHeader(metadata, vaultKey, newPassword);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(vaultKey);
                }

                var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write };
                if (!OperatingSystem.IsWindows())
                {
                    options.UnixCreateMode = File.GetUnixFileMode(source.SafeFileHandle);
                }

                using (var replacement = new FileStream(temporaryPath, options))
                {
                    temporaryFileCreated = true;
                    replacement.Write(newHeader);
                    source.Position = VaultHeaderFormat.HeaderSize;
                    source.CopyTo(replacement);
                    replacement.Flush(flushToDisk: true);
                }

                using sqlite3 verified = Open(temporaryPath, newPassword);
            }

            EnsureNoDatabaseSidecars(fullPath);
            EnsureNoDatabaseSidecars(temporaryPath);
            File.Replace(temporaryPath, fullPath, destinationBackupFileName: null);
            temporaryFileCreated = false;
        }
        finally
        {
            if (temporaryFileCreated)
            {
                File.Delete(temporaryPath);
                File.Delete(temporaryPath + "-journal");
                File.Delete(temporaryPath + "-wal");
                File.Delete(temporaryPath + "-shm");
            }
        }
    }

    public static void Delete(string path)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        File.Delete(path);
    }

    private static VaultPublicMetadata DecodeSupportedMetadata(ReadOnlyMemory<byte> metadataBytes)
    {
        VaultPublicMetadata metadata = VaultMetadataCodec.Decode(metadataBytes);
        if (metadata.SchemaVersion != SupportedSchemaVersion)
        {
            throw new NotSupportedException(
                $"Vault schema version {metadata.SchemaVersion} is not supported.");
        }

        return metadata;
    }

    private static byte[] CreateRewrappedHeader(
        VaultPublicMetadata metadata, ReadOnlySpan<byte> vaultKey, byte[] newPassword)
    {
        var parameters = new Argon2idParameters
        {
            Salt = RandomNumberGenerator.GetBytes(16),
            MemoryCostKiB = metadata.KdfParameters.MemoryCostKiB,
            Iterations = metadata.KdfParameters.Iterations,
            Parallelism = metadata.KdfParameters.Parallelism
        };

        return VaultHeaderFormat.CreateHeader(new VaultPublicMetadata
        {
            VaultId = metadata.VaultId,
            SchemaVersion = metadata.SchemaVersion,
            Name = metadata.Name,
            Description = metadata.Description,
            KdfParameters = parameters,
            KeyWrapAlgorithm = metadata.KeyWrapAlgorithm,
            WrappedVaultKey = VaultKeyWrapper.WrapWithPassword(vaultKey, newPassword, parameters)
        });
    }

    private static void EnsureNoDatabaseSidecars(string path)
    {
        if (File.Exists(path + "-journal") || File.Exists(path + "-wal") || File.Exists(path + "-shm"))
        {
            throw new IOException("Open and lock the vault to finish SQLite recovery before changing the password.");
        }
    }

    private static string GetTemporaryVaultPath(string path)
        => Path.Combine(Path.GetDirectoryName(path)!, $".shellkrypt-{Guid.NewGuid():N}.tmp");

    private static void WriteNewVaultFile(
        string path, byte[] header, ReadOnlySpan<byte> sqlCipherKey, Guid vaultId)
    {
        string temporaryPath = GetTemporaryVaultPath(path);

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
