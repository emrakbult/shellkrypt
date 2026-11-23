using ShellKrypt.Vault.Format;
using Xunit;

namespace ShellKrypt.Tests.Vault.Format;

public sealed class VaultMetadataCodecTests
{
    [Fact]
    public void DecodeRestoresEncodedMetadata()
    {
        var expected = new VaultPublicMetadata
        {
            VaultId = Guid.Parse("00112233-4455-4677-8899-aabbccddeeff"),
            SchemaVersion = 1,
            Name = "Kişisel Kasa",
            Description = "Yerel deneme kasası",
            KdfParameters = new Argon2idParameters
            {
                Salt = Convert.FromHexString("000102030405060708090A0B0C0D0E0F"),
                MemoryCostKiB = 65536,
                Iterations = 3,
                Parallelism = 2
            },
            KeyWrapAlgorithm = "AES-256-KWP",
            WrappedVaultKey = Convert.FromHexString(
                "101112131415161718191A1B1C1D1E1F" +
                "202122232425262728292A2B2C2D2E2F" +
                "3031323334353637")
        };

        byte[] encoded = VaultMetadataCodec.Encode(expected);
        VaultPublicMetadata decoded = VaultMetadataCodec.Decode(encoded);

        Assert.Equal(expected.VaultId, decoded.VaultId);
        Assert.Equal(expected.SchemaVersion, decoded.SchemaVersion);
        Assert.Equal(expected.Name, decoded.Name);
        Assert.Equal(expected.Description, decoded.Description);
        Assert.Equal(expected.KdfParameters.Salt, decoded.KdfParameters.Salt);
        Assert.Equal(expected.KdfParameters.MemoryCostKiB, decoded.KdfParameters.MemoryCostKiB);
        Assert.Equal(expected.KdfParameters.Iterations, decoded.KdfParameters.Iterations);
        Assert.Equal(expected.KdfParameters.Parallelism, decoded.KdfParameters.Parallelism);
        Assert.Equal(expected.KeyWrapAlgorithm, decoded.KeyWrapAlgorithm);
        Assert.Equal(expected.WrappedVaultKey, decoded.WrappedVaultKey);
    }

    [Theory]
    [InlineData("AA64")]
    [InlineData("01")]
    public void DecodeWrapsCborReadFailures(string hex)
    {
        byte[] bytes = Convert.FromHexString(hex);

        var exception = Assert.Throws<InvalidDataException>(
            () => VaultMetadataCodec.Decode(bytes));

        Assert.NotNull(exception.InnerException);
    }

    [Theory]
    [InlineData(15, 65536u, 3u, 2u)] // Salt kısa
    [InlineData(16, 65536u, 0u, 2u)] // Tur sayısı sıfır
    [InlineData(16, 65536u, 3u, 0u)] // Paralel kol sayısı sıfır
    [InlineData(16, 15u, 3u, 2u)]    // İki kol için en az 16 KiB gerekli
    public void EncodeRejectsInvalidKdfParameters(
    int saltLength, uint memoryCostKiB, uint iterations, uint parallelism)
    {
        var metadata = new VaultPublicMetadata
        {
            VaultId = Guid.Parse("00112233-4455-4677-8899-aabbccddeeff"),
            SchemaVersion = 1,
            Name = "Test vault",
            KdfParameters = new Argon2idParameters
            {
                Salt = new byte[saltLength],
                MemoryCostKiB = memoryCostKiB,
                Iterations = iterations,
                Parallelism = parallelism
            },
            KeyWrapAlgorithm = "AES-256-KWP",
            WrappedVaultKey = new byte[40]
        };

        Assert.Throws<ArgumentException>(
            () => VaultMetadataCodec.Encode(metadata));
    }
}