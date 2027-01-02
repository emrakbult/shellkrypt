using System.Security.Cryptography;
using ShellKrypt.Vault.Cryptography;
using ShellKrypt.Vault.Format;
using SQLitePCL;

namespace ShellKrypt.Vault.Storage;

public static class VaultFile
{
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
                SchemaVersion = VaultDatabaseSchema.Version,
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
            using var access = new VaultFileAccess(path);
            WriteNewVaultFile(access, header, sqlCipherKey, vaultId);
            return vaultId;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(sqlCipherKey);
        }
    }

    public static VaultPublicMetadata ReadPublicMetadata(string path)
    {
        using var access = new VaultFileAccess(path);
        using VaultFileAccess.FileLease file = access.LockFile();
        return VaultMetadataCodec.Decode(file.ReadMetadata());
    }

    public static VaultSession Open(string path, byte[] passwordBytes)
    {
        ArgumentNullException.ThrowIfNull(passwordBytes);

        using var access = new VaultFileAccess(path);
        VaultFileAccess.FileLease file = access.LockFile();
        try
        {
            byte[] metadata = file.ReadMetadata();
            access.VerifyPath(file);
            sqlite3 database = OpenVerifiedDatabase(access.Path, metadata, passwordBytes);
            try
            {
                access.VerifyPath(file);
                return new VaultSession(database, file, metadata);
            }
            catch
            {
                database.Dispose();
                throw;
            }
        }
        catch
        {
            file.Dispose();
            throw;
        }
    }

    private static sqlite3 OpenVerifiedDatabase(string path, byte[] metadataBytes, byte[] passwordBytes)
    {
        VaultPublicMetadata metadata = DecodeSupportedMetadata(metadataBytes);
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
            (Guid databaseVaultId, uint databaseSchemaVersion) = VaultDatabaseMetadata.Read(database);
            if (databaseSchemaVersion != metadata.SchemaVersion)
            {
                throw new InvalidDataException(
                    $"Vault schema version {metadata.SchemaVersion} in the public header does not match " +
                    $"the encrypted database schema version {databaseSchemaVersion}.");
            }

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

    /// <summary>Changes the master password of a closed vault.</summary>
    public static void ChangePassword(string path, byte[] currentPassword, byte[] newPassword)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        ArgumentNullException.ThrowIfNull(currentPassword);
        ArgumentNullException.ThrowIfNull(newPassword);
        ArgumentOutOfRangeException.ThrowIfZero(newPassword.Length, nameof(newPassword));

        using var access = new VaultFileAccess(path);
        using VaultFileAccess.FileLease source = access.LockFile();
        EnsureNoDatabaseSidecars(access.Path);
        string temporaryPath = GetTemporaryVaultPath(access.Path);
        bool temporaryFileCreated = false;

        try
        {
            VaultPublicMetadata metadata = DecodeSupportedMetadata(source.ReadMetadata());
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
                options.UnixCreateMode = File.GetUnixFileMode(source.Handle);
            }

            using (var replacement = new FileStream(temporaryPath, options))
            {
                temporaryFileCreated = true;
                replacement.Write(newHeader);
                byte[] buffer = new byte[81920];
                long offset = VaultHeaderFormat.HeaderSize;
                int read;
                while ((read = RandomAccess.Read(source.Handle, buffer, offset)) != 0)
                {
                    replacement.Write(buffer.AsSpan(0, read));
                    offset += read;
                }

                replacement.Flush(flushToDisk: true);
            }

            // The staged file has a private path and is still covered by the directory lock.
            byte[] stagedMetadata;
            using (FileStream staged = File.OpenRead(temporaryPath))
            {
                byte[] header = new byte[VaultHeaderFormat.HeaderSize];
                staged.ReadExactly(header);
                stagedMetadata = VaultHeaderFormat.ReadMetadata(header).ToArray();
            }

            using (OpenVerifiedDatabase(temporaryPath, stagedMetadata, newPassword))
            {
            }

            EnsureNoDatabaseSidecars(access.Path);
            EnsureNoDatabaseSidecars(temporaryPath);
            access.VerifyPath(source);
            File.Replace(temporaryPath, access.Path, destinationBackupFileName: null);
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
        using var access = new VaultFileAccess(path);
        try
        {
            using VaultFileAccess.FileLease file = access.LockFile();
            EnsureNoDatabaseSidecars(access.Path);
            access.VerifyPath(file);
            File.Delete(access.Path);
        }
        catch (FileNotFoundException)
        {
            // Deleting an already absent vault is idempotent.
        }
    }

    private static VaultPublicMetadata DecodeSupportedMetadata(ReadOnlyMemory<byte> metadataBytes)
    {
        VaultPublicMetadata metadata = VaultMetadataCodec.Decode(metadataBytes);
        if (metadata.SchemaVersion != VaultDatabaseSchema.Version)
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
            throw new IOException("Open and lock the vault to finish SQLite recovery before modifying the vault file.");
        }
    }

    private static string GetTemporaryVaultPath(string path)
        => Path.Combine(Path.GetDirectoryName(path)!, $".shellkrypt-{Guid.NewGuid():N}.tmp");

    internal static void WriteNewVaultFile(
        VaultFileAccess access, byte[] header, ReadOnlySpan<byte> sqlCipherKey, Guid vaultId)
    {
        string path = access.Path;
        EnsureNoDatabaseSidecars(path);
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

                VaultDatabaseSchema.Initialize(database, vaultId);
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
