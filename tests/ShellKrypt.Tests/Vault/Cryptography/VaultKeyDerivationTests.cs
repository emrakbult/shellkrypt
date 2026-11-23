using ShellKrypt.Vault.Cryptography;
using Xunit;

namespace ShellKrypt.Tests.Vault.Cryptography;

public sealed class VaultKeyDerivationTests
{
    [Fact]
    public void DeriveKekMatchesV1TestVector()
    {
        byte[] argon2Output = Convert.FromHexString(
            "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F");

        byte[] expected = Convert.FromHexString(
            "DA3C0B319F7420FADC396D2DB984ADF18D46512313BA5C4A32A21518103EA702");

        byte[] actual = VaultKeyDerivation.DeriveKek(argon2Output);

        Assert.Equal(expected, actual);
    }

    [Fact]
    public void DeriveSqlCipherKeyMatchesV1TestVector()
    {
        byte[] vaultKey = Convert.FromHexString(
            "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F");

        byte[] expected = Convert.FromHexString(
            "485E9FA1F2A201B9F12725015731A51DDC77CFDB6B2C3474EEAED1CC066CE453");

        byte[] actual = VaultKeyDerivation.DeriveSqlCipherKey(vaultKey);

        Assert.Equal(expected, actual);
    }
}