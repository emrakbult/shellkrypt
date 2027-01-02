using ShellKrypt.Vault.Cryptography;
using System.Security.Cryptography;
using ShellKrypt.Vault.Format;
using ShellKrypt.Vault.Storage;
using Xunit;

namespace ShellKrypt.Tests.Vault.Cryptography;

public sealed class VaultKeyWrapperTests
{
    [Fact]
    public void UnwrapRestoresVaultKeyWithMatchingKek()
    {
        byte[] vaultKey = Convert.FromHexString(
            "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F");

        byte[] kek = Convert.FromHexString(
            "202122232425262728292A2B2C2D2E2F303132333435363738393A3B3C3D3E3F");

        byte[] wrappedVaultKey = VaultKeyWrapper.Wrap(vaultKey, kek);
        byte[] restoredVaultKey = VaultKeyWrapper.Unwrap(wrappedVaultKey, kek);

        Assert.Equal(40, wrappedVaultKey.Length);
        Assert.Equal(vaultKey, restoredVaultKey);
    }

    [Fact]
    public void UnwrapRejectsWrongKek()
    {
        byte[] vaultKey = new byte[32];
        byte[] correctKek = new byte[32];
        byte[] wrongKek = new byte[32];
        wrongKek[0] = 1;

        byte[] wrappedVaultKey = VaultKeyWrapper.Wrap(vaultKey, correctKek);

        Assert.Throws<CryptographicException>(
            () => VaultKeyWrapper.Unwrap(wrappedVaultKey, wrongKek));
    }

    [Fact]
    public void UnwrapWithPasswordRestoresVaultKeyFromFileHeader()
    {
        DirectoryInfo directory =
            Directory.CreateTempSubdirectory("ShellKrypt.Tests-");

        try
        {
            string path = Path.Combine(directory.FullName, "test.skvault");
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
                VaultId = Guid.NewGuid(),
                SchemaVersion = 1,
                Name = "Test vault",
                KdfParameters = parameters,
                KeyWrapAlgorithm = "AES-256-KWP",
                WrappedVaultKey = VaultKeyWrapper.WrapWithPassword(
                    vaultKey, password, parameters)
            };

            File.WriteAllBytes(path, VaultHeaderFormat.CreateHeader(metadata));

            VaultPublicMetadata loaded = VaultFile.ReadPublicMetadata(path);

            byte[] restoredVaultKey = VaultKeyWrapper.UnwrapWithPassword(
                loaded.WrappedVaultKey, password, loaded.KdfParameters);

            Assert.Equal(vaultKey, restoredVaultKey);
        }
        catch (Exception exception) when (exception is DllNotFoundException or PlatformNotSupportedException)
        {
            Assert.Skip("Native vault file access is required.");
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }
}