using ShellKrypt.Vault.Cryptography;
using ShellKrypt.Vault.Format;
using ShellKrypt.Vault.Storage;
using SQLitePCL;
using Xunit;

namespace ShellKrypt.Tests.Vault.Storage;

public sealed class VaultFileTests
{
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void OpenChecksVaultIdsWithCorrectPassword(bool vaultIdsMatch)
    {
        DirectoryInfo directory =
            Directory.CreateTempSubdirectory("ShellKrypt.Tests-");

        try
        {
            string path = Path.Combine(directory.FullName, "test.skvault");
            Guid vaultId = Guid.NewGuid();
            byte[] password = "ShellKrypt test password"u8.ToArray();
            byte[] vaultKey = "0123456789abcdef0123456789abcdef"u8.ToArray();

            var parameters = new Argon2idParameters
            {
                Salt = "0123456789abcdef"u8.ToArray(),
                MemoryCostKiB = 1024,
                Iterations = 3,
                Parallelism = 2
            };

            var metadata = new VaultPublicMetadata
            {
                VaultId = vaultId,
                SchemaVersion = 1,
                Name = "Test vault",
                KdfParameters = parameters,
                KeyWrapAlgorithm = "AES-256-KWP",
                WrappedVaultKey = VaultKeyWrapper.WrapWithPassword(
                    vaultKey, password, parameters)
            };

            File.WriteAllBytes(path, VaultHeaderFormat.CreateHeader(metadata));

            byte[] sqlCipherKey = VaultKeyDerivation.DeriveSqlCipherKey(vaultKey);
            using (sqlite3 database = SqlCipherRuntime.OpenDatabase(
                path, sqlCipherKey, vfsName: "shellkrypt"))
            {
                Guid databaseVaultId = vaultIdsMatch ? vaultId : Guid.NewGuid();
                VaultDatabaseMetadata.Initialize(database, databaseVaultId);
            }

            if (!vaultIdsMatch)
            {
                Assert.Throws<InvalidDataException>(() =>
                {
                    using sqlite3 unexpected = VaultFile.Open(path, password);
                });

                return;
            }

            using sqlite3 opened = VaultFile.Open(path, password);

            Assert.Equal(vaultId, VaultDatabaseMetadata.ReadVaultId(opened));
        }
        catch (DllNotFoundException)
        {
            Assert.Skip("The native SQLCipher and ShellKrypt VFS libraries are required.");
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    [Fact]
    public void CreateWritesVaultThatCanBeReopened()
    {
        DirectoryInfo directory =
            Directory.CreateTempSubdirectory("ShellKrypt.Tests-");

        try
        {
            string path = Path.Combine(directory.FullName, "test.skvault");
            byte[] password = "ShellKrypt test password"u8.ToArray();

            Guid vaultId = VaultFile.Create(
                path, "Test vault", password,
                memoryCostKiB: 1024, iterations: 3, parallelism: 2);

            VaultPublicMetadata metadata =
                VaultHeaderFormat.ReadPublicMetadataFromFile(path);

            Assert.Equal(vaultId, metadata.VaultId);

            using (sqlite3 database = VaultFile.Open(path, password))
            {
                Assert.Equal(vaultId, VaultDatabaseMetadata.ReadVaultId(database));
            }

            Assert.Equal(path, Assert.Single(
                Directory.EnumerateFileSystemEntries(directory.FullName)));
        }
        catch (DllNotFoundException)
        {
            Assert.Skip("The native SQLCipher and ShellKrypt VFS libraries are required.");
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    [Fact]
    public void CreateDoesNotOverwriteExistingVault()
    {
        DirectoryInfo directory =
            Directory.CreateTempSubdirectory("ShellKrypt.Tests-");

        try
        {
            string path = Path.Combine(directory.FullName, "test.skvault");
            byte[] password = "ShellKrypt test password"u8.ToArray();

            VaultFile.Create(
                path, "Original vault", password,
                memoryCostKiB: 1024, iterations: 3, parallelism: 2);

            byte[] originalContents = File.ReadAllBytes(path);

            Assert.Throws<IOException>(() =>
            {
                VaultFile.Create(
                    path, "Second vault", password,
                    memoryCostKiB: 1024, iterations: 3, parallelism: 2);
            });

            Assert.Equal(originalContents, File.ReadAllBytes(path));
            Assert.Equal(path, Assert.Single(
                Directory.EnumerateFileSystemEntries(directory.FullName)));
        }
        catch (DllNotFoundException)
        {
            Assert.Skip("The native SQLCipher and ShellKrypt VFS libraries are required.");
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }
}