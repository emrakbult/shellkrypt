using ShellKrypt.Vault.Cryptography;
using System.Security.Cryptography;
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
}