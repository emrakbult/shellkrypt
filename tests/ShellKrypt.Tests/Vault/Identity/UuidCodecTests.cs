using ShellKrypt.Vault.Identity;
using Xunit;

namespace ShellKrypt.Tests.Vault.Identity;

public sealed class UuidCodecTests
{
    [Fact]
    public void ToBytesUsesRfc9562ByteOrder()
    {
        Guid value = Guid.Parse("00112233-4455-4677-8899-aabbccddeeff");

        byte[] result = UuidCodec.ToBytes(value);

        byte[] expected = Convert.FromHexString("00112233445546778899AABBCCDDEEFF");
        
        Assert.Equal(expected, result);
    }

    [Fact]
    public void FromBytesRestoresOriginalUuid()
    {
        Guid original = Guid.NewGuid();

        byte[] bytes = UuidCodec.ToBytes(original);
        Guid restored = UuidCodec.FromBytes(bytes);

        Assert.Equal(original, restored);
    }

    [Theory]
    [InlineData(15)]
    [InlineData(17)]
    public void FromBytesRejectsIncorrectLength(int length)
    {
        byte[] bytes = new byte[length];

        Assert.Throws<ArgumentException>(() => UuidCodec.FromBytes(bytes));
    }
}