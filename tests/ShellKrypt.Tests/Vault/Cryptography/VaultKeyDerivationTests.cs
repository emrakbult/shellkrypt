using ShellKrypt.Vault.Cryptography;
using ShellKrypt.Vault.Format;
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

    [Fact]
    public void DeriveArgon2idMatchesV1TestVector()
    {
        byte[] password = "ShellKrypt test password"u8.ToArray();

        var parameters = new Argon2idParameters
        {
            Salt = "0123456789abcdef"u8.ToArray(),
            MemoryCostKiB = 1024,
            Iterations = 3,
            Parallelism = 2
        };

        byte[] expected = Convert.FromHexString(
            "83BE6F06B558DBF0AA0B19BE57FF93EA9A8A14E1A3A03358822A0B1DBD178D2C");

        byte[] actual = VaultKeyDerivation.DeriveArgon2id(password, parameters);

        Assert.Equal(expected, actual);
    }

    [Fact]
    public void DeriveKekFromPasswordMatchesV1TestVector()
    {
        byte[] password = "ShellKrypt test password"u8.ToArray();

        var parameters = new Argon2idParameters
        {
            Salt = "0123456789abcdef"u8.ToArray(),
            MemoryCostKiB = 1024,
            Iterations = 3,
            Parallelism = 2
        };

        byte[] expected = Convert.FromHexString(
            "F3C3620CF66915EB6132FFE359C160596F49A120708DBB6D44E2A88151761BA2");

        byte[] actual = VaultKeyDerivation.DeriveKekFromPassword(password, parameters);

        Assert.Equal(expected, actual);
    }
}