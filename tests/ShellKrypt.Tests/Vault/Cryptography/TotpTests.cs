using ShellKrypt.Vault.Cryptography;
using Xunit;

namespace ShellKrypt.Tests.Vault.Cryptography;

public sealed class TotpTests
{
    private const string Sha1Secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    private const string Sha256Secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA====";
    private const string Sha512Secret = Sha1Secret + Sha1Secret + Sha1Secret + "GEZDGNA=";

    [Theory]
    [InlineData("SHA1", Sha1Secret, 59, "94287082")]
    [InlineData("SHA256", Sha256Secret, 59, "46119246")]
    [InlineData("SHA512", Sha512Secret, 59, "90693936")]
    [InlineData("SHA1", Sha1Secret, 1_111_111_109, "07081804")]
    [InlineData("SHA1", Sha1Secret, 20_000_000_000, "65353130")]
    public void GenerateMatchesRfc6238(string algorithm, string secret, long seconds, string expected)
    {
        (string code, _) = Totp.Generate(secret, DateTimeOffset.FromUnixTimeSeconds(seconds), algorithm, digits: 8);

        Assert.Equal(expected, code);
    }

    [Fact]
    public void GenerateChangesCodeAtPeriodBoundary()
    {
        string secret = Sha1Secret.ToLowerInvariant().Insert(16, " ");
        (string before, int beforeRemaining) = Totp.Generate(secret, DateTimeOffset.FromUnixTimeSeconds(59));
        (string after, int afterRemaining) = Totp.Generate(secret, DateTimeOffset.FromUnixTimeSeconds(60));

        Assert.Equal("287082", before);
        Assert.Equal(1, beforeRemaining);
        Assert.Equal("359152", after);
        Assert.Equal(30, afterRemaining);
    }

    [Theory]
    [InlineData("AA!")]
    [InlineData("MZXW7===")]
    [InlineData("MZXW6==")]
    public void GenerateRejectsInvalidBase32Secret(string secret)
        => Assert.Throws<FormatException>(() => Totp.Generate(secret, DateTimeOffset.UnixEpoch));
}
